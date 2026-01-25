package metrics

import "github.com/sktylr/kubequic/evaluation/scenario"

// SampleConsumer defines an interface for consuming samples.
type SampleConsumer[V any] interface {
	// Allocate can be used to pre-allocate slices to avoid re-sizing. It is
	// invoked before the samples are processed and is called with the total
	// number of samples.
	Allocate(size int)
	// On2xx is called whenever the sample has a response status code between
	// 200 and 299.
	On2xx(scenario.Sample)
	// Metrics computes the metrics from the consumer.
	Metrics(*scenario.Scenario) V
}
