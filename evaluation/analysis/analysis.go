package analysis

import (
	"fmt"
	"os"
	"path"
	"strings"
	"time"

	"github.com/sktylr/kubequic/evaluation/metrics"
	"github.com/sktylr/kubequic/evaluation/scenario"
)

type Analyser struct {
	s    *scenario.Scenario
	qhc  metrics.SampleConsumer[metrics.QueueHealth]
	lc   metrics.SampleConsumer[metrics.Latencies]
	rpsC metrics.SampleConsumer[metrics.RequestsPerSecond]
}

type runValidity struct {
	Status string
	Reason string
}

func NewAnalyser(s *scenario.Scenario) *Analyser {
	return &Analyser{
		s:    s,
		qhc:  metrics.NewQueueHealthConsumer(),
		lc:   metrics.NewLatencyConsumer(),
		rpsC: metrics.NewRPSConsumer(),
	}
}

// Do executes a [scenario.Scenario] and performs analysis on the results.
func (a *Analyser) Do() {
	if err := a.gatherMetrics(); err != nil {
		fmt.Fprintf(os.Stderr, "Error while gathering metrics: %s\n", err)
		return
	}
	a.analyse()
}

// gatherMetrics executes the [scenario.Scenario] and consumes the
// [scenario.Sample]s produced.
func (a *Analyser) gatherMetrics() error {
	now := time.Now()
	res := a.s.Run()

	dir := path.Join("tmp", now.Format(time.DateOnly), now.Format(time.TimeOnly))
	if _, err := os.Stat(dir); err != nil {
		os.MkdirAll(dir, 0755)
	}
	f, err := os.Create(path.Join(dir, a.s.RunTag+".csv"))
	if err != nil {
		return err
	}
	fmt.Fprintln(f, scenario.CSVHeader)

	if len(res.Errors) > 0 {
		fmt.Fprintln(os.Stderr, "------- Errors -------")
		for _, err := range res.Errors {
			fmt.Fprintln(os.Stderr, err)
		}
	}

	count := len(res.Samples)
	a.qhc.Allocate(count)
	a.lc.Allocate(count)
	a.rpsC.Allocate(count)

	for _, s := range res.Samples {
		fmt.Fprintln(f, s.CSV())
		if !s.Is2xx() {
			continue
		}

		a.qhc.On2xx(s)
		a.lc.On2xx(s)
		a.rpsC.On2xx(s)
	}

	return f.Close()
}

func (a *Analyser) analyse() {
	qh := a.qhc.Metrics(a.s)
	rv := calculateRunValidity(qh)
	fmt.Println(qh)
	fmt.Printf("Run validity: %s\n\n", rv)

	fmt.Println("Results:")
	rps := a.rpsC.Metrics(a.s)
	fmt.Println(rps)
	latencies := a.lc.Metrics(a.s)
	fmt.Print(latencies)
}

// calculateRunValidity determines the validity of the run given the
// [metrics.QueueHealth] for it. In particular, we want to avoid circumstances
// where the client is not able to keep up with the arrivals, leading to over-
// saturation or large delays. These do not give a representative view of the
// service under test.
func calculateRunValidity(qh metrics.QueueHealth) runValidity {
	rv := runValidity{Status: "OK"}

	if qh.GrowthRatio > 2.0 || qh.ConcurrentHealth.PinnedRatio > 0.20 {
		rv.Status = "INVALID"
		rv.Reason = "client cannot sustain arrival rate"
	} else if qh.GrowthRatio > 1.3 || qh.ConcurrentHealth.PinnedRatio > 0.05 {
		rv.Status = "WARN"
		rv.Reason = "client near saturation"
	}
	if rv.Status == "OK" {
		// These metrics are empirically selected for the test machine
		// (M1 MacOS).
		if qh.Delay.P95.GreaterThan(10 * time.Millisecond) {
			rv.Status = "WARN"
			rv.Reason = "high queue jitter"
		} else if qh.ArrivalSkew.Mean > 10*time.Millisecond {
			rv.Status = "WARN"
			rv.Reason = "high arrival skew"
		}
	}

	return rv
}

func (rv runValidity) String() string {
	var sb strings.Builder
	sb.WriteString(rv.Status)
	if rv.Reason != "" {
		fmt.Fprintf(&sb, " (%s)", rv.Reason)
	}
	return sb.String()
}
