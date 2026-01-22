package distribution

import "math/rand/v2"

// PayloadDistribution defines an interface for sampling request payload
// content.
type PayloadDistribution interface {
	// Sample samples the distribution, returning a byte-slice to be used in
	// the request payload.
	Sample() []byte
}

type weightedPayloadDist struct {
	Sizes   []int
	Weights []float64
	Total   float64
}

// NewWeightedPayloadDistribution
func NewWeightedPayloadDistribution(sizes []int, weights []float64) PayloadDistribution {
	if len(sizes) != len(weights) {
		panic("distribution: sizes and weights must have same length")
	}
	total := 0.0
	for _, w := range weights {
		total += w
	}
	return &weightedPayloadDist{Sizes: sizes, Weights: weights, Total: total}
}

func (p *weightedPayloadDist) Sample() []byte {
	r := rand.Float64() * p.Total
	acc := 0.0
	for i, w := range p.Weights {
		acc += w
		if r <= acc {
			return make([]byte, p.Sizes[i])
		}
	}
	return make([]byte, p.Sizes[len(p.Sizes)-1])
}
