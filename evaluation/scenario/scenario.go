package scenario

import (
	"io"
	nethttp "net/http"
	"net/http/httptrace"
	"sync"
	"time"

	"github.com/sktylr/kubequic/evaluation/distribution"
	"github.com/sktylr/kubequic/evaluation/http"
)

// Scenario captures a specific situation the server should be tested against.
type Scenario struct {
	ScenarioRequest
	Pool              *http.ConnPool
	Arrival           distribution.Arrival
	Duration          time.Duration
	ConcurrentWorkers int
	PayloadDist       distribution.PayloadDistribution
}

// ScenarioRequest defines the request that should be made against the server.
type ScenarioRequest struct {
	// URL is the URL the [Scenario] should target.
	URL string
	// Method is the HTTP method the request should use.
	Method string
	// Body should return an [io.Reader] given a sampled byte-array. If no body
	// should be included in a request, it may return nil. Body is not invoked
	// if the [ScenarioRequest.Method] is "GET". The time taken to construct
	// the returned [io.Reader] is not included in telemetry. The second return
	// value should reflect the total number of bytes included in the HTTP
	// payload.
	Body func(sample []byte) (io.Reader, int)
}

// RunResult records the result of [Scenario.Run].
type RunResult struct {
	Samples []Sample
	Errors  []ErrSample
}

type Sample struct {
	sample
	Status int
}

type ErrSample struct {
	sample
	Error error
}

type sample struct {
	// Scheduled is the time at which the request was scheduled to be
	// performed. It is used to calculate queue saturation to ensure the
	// benchmarking is trustworthy.
	Scheduled time.Time
	// Start denotes the time at which the request was initiated from the
	// client. This may not correlate with when the actual network connection
	// was written to, and is used to understand how the benchmarking tool
	// handles its queues.
	Start time.Time
	// FirstWrite records when the headers have been written to the connection.
	// This is interpreted as the first action that the server can react to.
	FirstWrite time.Time
	// FirstResponseByte records when the first response byte is received from
	// the server.
	FirstResponseByte time.Time
	// End indicates the time at which the client closes the response body.
	End time.Time
	// Size records the total number of bytes included in the request payload.
	// It does not account for HTTP headers or any QUIC, UDP, IP, etc. related
	// bytes.
	Size int
}

type job struct {
	Scheduled time.Time
}

type workerStats RunResult

// Run executes the given scenario.
func (s *Scenario) Run() RunResult {
	jobs := make(chan job, 1024)
	workers := make([]*workerStats, s.ConcurrentWorkers)

	for i := range s.ConcurrentWorkers {
		workers[i] = &workerStats{
			// We pre-allocated based on estimates to avoid re-allocs where
			// possible.
			Samples: make([]Sample, 0, 1024),
			Errors:  make([]ErrSample, 0, 102),
		}
	}

	var wg sync.WaitGroup
	wg.Add(s.ConcurrentWorkers)

	for i := range s.ConcurrentWorkers {
		go func() {
			defer wg.Done()
			for job := range jobs {
				s.doRequest(job, workers[i])
			}
		}()
	}

	stop := time.Now().Add(s.Duration)

	for {
		t := s.Arrival.Next()
		if t.After(stop) {
			break
		}

		time.Sleep(time.Until(t))
		jobs <- job{Scheduled: t}
	}

	close(jobs)
	wg.Wait()

	return mergeResults(workers)
}

// doRequest executes a single request, adding an [ErrSample] or [Sample] to
// the given [workerStats].
func (s *Scenario) doRequest(job job, ws *workerStats) {
	sample := sample{Scheduled: job.Scheduled}
	cl := s.Pool.Next()

	var body io.Reader = nil
	if s.Method != "GET" {
		body, sample.Size = s.Body(s.PayloadDist.Sample())
	}
	req, _ := nethttp.NewRequest(s.Method, s.URL, body)
	sample.Start = time.Now()

	trace := &httptrace.ClientTrace{
		WroteHeaders: func() {
			sample.FirstWrite = time.Now()
		},
		GotFirstResponseByte: func() {
			sample.FirstResponseByte = time.Now()
		},
	}
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))

	res, err := cl.Do(req)
	if err != nil {
		ws.Errors = append(ws.Errors, ErrSample{
			sample: sample,
			Error:  err,
		})
		return
	}

	io.Copy(io.Discard, res.Body)
	res.Body.Close()

	sample.End = time.Now()
	ws.Samples = append(ws.Samples, Sample{
		sample: sample,
		Status: res.StatusCode,
	})
}

// mergeResults combines the results from multiple workers into one result. The
// output is not guaranteed to be sorted.
func mergeResults(workers []*workerStats) RunResult {
	ns, ne := 0, 0

	for _, w := range workers {
		ns += len(w.Samples)
		ne += len(w.Errors)
	}

	res := RunResult{
		Samples: make([]Sample, 0, ns),
		Errors:  make([]ErrSample, 0, ne),
	}

	for _, w := range workers {
		res.Samples = append(res.Samples, w.Samples...)
		res.Errors = append(res.Errors, w.Errors...)
	}

	return res
}
