package scenario

import (
	"fmt"
	"io"
	"math/rand/v2"
	nethttp "net/http"
	"net/http/httptrace"
	"sync"
	"time"

	"github.com/sktylr/kubequic/evaluation/distribution"
	"github.com/sktylr/kubequic/evaluation/http"
)

const (
	CSVHeader = "method,url,scheduled,start,first_write,first_response_byte,end,request_payload_size,status,response_payload_size"
)

// Scenario captures a specific situation the server should be tested against.
type Scenario struct {
	Requests          []ScenarioRequest
	Pool              *http.ConnPool
	Arrival           distribution.Arrival
	Duration          time.Duration
	ConcurrentWorkers int
	RunTag            string
}

// ScenarioRequest defines the request that should be made against the server.
type ScenarioRequest struct {
	// URL is the URL the [Scenario] should target.
	URL string
	// Method is the HTTP method the request should use.
	Method string
	// Body should return an [io.Reader] representing the request body. If no
	// body should be included in a request, it may return (nil, 0). Body is
	// not invoked if the [ScenarioRequest.Method] is "GET". The time taken to
	// construct the returned [io.Reader] is not included in telemetry. The
	// second return value should reflect the total number of bytes included in
	// the HTTP payload.
	Body func() (io.Reader, int)
}

// RunResult records the result of [Scenario.Run].
type RunResult struct {
	Samples []Sample
	Errors  []ErrSample
}

type Sample struct {
	sample
	Status int
	// ResponsePayloadSize is the number of bytes in the HTTP response body. It
	// does not include any bytes relating to HTTP headers, QUIC, UDP or IP
	// packets.
	ResponsePayloadSize int64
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
	// RequestPayloadSize records the total number of bytes included in the
	// request payload. It does not account for HTTP headers or any QUIC, UDP,
	// IP, etc. related bytes.
	RequestPayloadSize int
	// Method is the HTTP method of the request used to generate the sample.
	Method string
	// URL is the URL of the request used to generate the sample.
	URL string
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
	sreq := s.Requests[rand.IntN(len(s.Requests))]
	if sreq.Method != "GET" {
		body, sample.RequestPayloadSize = sreq.Body()
	}
	sample.Method = sreq.Method
	sample.URL = sreq.URL
	req, _ := nethttp.NewRequest(sreq.Method, sreq.URL, body)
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

	written, _ := io.Copy(io.Discard, res.Body)
	res.Body.Close()

	sample.End = time.Now()
	ws.Samples = append(ws.Samples, Sample{
		sample:              sample,
		Status:              res.StatusCode,
		ResponsePayloadSize: written,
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

// CSV returns a comma-separate representation of the sample. The columns
// conform to the layout defined in [CSVHeader].
func (s Sample) CSV() string {
	return fmt.Sprintf(
		"%s,%s,%s,%s,%s,%s,%s,%d,%d,%d",
		s.Method,
		s.URL,
		s.Scheduled.Format(time.RFC3339Nano),
		s.Start.Format(time.RFC3339Nano),
		s.FirstWrite.Format(time.RFC3339Nano),
		s.FirstResponseByte.Format(time.RFC3339Nano),
		s.End.Format(time.RFC3339Nano),
		s.RequestPayloadSize,
		s.Status,
		s.ResponsePayloadSize,
	)
}

// Is2xx indicates whether the response code is between 200 and 299.
func (s Sample) Is2xx() bool {
	return s.isXxx(nethttp.StatusOK)
}

// Is3xx indicates whether the response code is between 300 and 399.
func (s Sample) Is3xx() bool {
	return s.isXxx(nethttp.StatusMultipleChoices)
}

// Is4xx indicates whether the response code is between 400 and 499.
func (s Sample) Is4xx() bool {
	return s.isXxx(nethttp.StatusBadRequest)
}

// Is5xx indicates whether the response code is between 500 and 599.
func (s Sample) Is5xx() bool {
	return s.isXxx(nethttp.StatusInternalServerError)
}

// isXxx indicates whether the response code is between low and low+99.
func (s Sample) isXxx(low int) bool {
	return s.Status >= low && s.Status < (low+100)
}
