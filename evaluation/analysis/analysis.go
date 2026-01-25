package analysis

import (
	"fmt"
	"os"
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
	a.gatherMetrics()
	a.analyse()
}

// gatherMetrics executes the [scenario.Scenario] and consumes the
// [scenario.Sample]s produced.
func (a *Analyser) gatherMetrics() {
	res := a.s.Run()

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
		if !s.Is2xx() {
			continue
		}

		a.qhc.On2xx(s)
		a.lc.On2xx(s)
		a.rpsC.On2xx(s)
	}
}

func (a *Analyser) analyse() {
	qh := a.qhc.Metrics(a.s)
	rv := calculateRunValidity(qh)
	fmt.Println(qh)
	fmt.Printf("Run validity: %s\n\n", rv)

	fmt.Println("------- Results -------")
	rps := a.rpsC.Metrics(a.s)
	fmt.Printf("\t- RPS: %.3f\n", rps.Average)
	fmt.Printf("\t- Peak RPS: %d\n", rps.Peak)
	latencies := a.lc.Metrics(a.s)
	fmt.Printf("\t- P50: %s\n", latencies.P50.String())
	fmt.Printf("\t- P90: %s\n", latencies.P90.String())
	fmt.Printf("\t- P95: %s\n", latencies.P95.String())
	fmt.Printf("\t- P99: %s\n", latencies.P99.String())
	fmt.Printf("\t- P999: %s\n", latencies.P999.String())
	fmt.Printf("\t- Mean: %s\n", latencies.Mean.String())
	fmt.Printf("\t- Max: %s\n", latencies.Max.String())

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
