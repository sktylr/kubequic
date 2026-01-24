package distribution

import (
	"math"
	"math/rand/v2"
	"time"
)

// Arrival defines an interface for modelling queue arrival times.
type Arrival interface {
	// Next defines when the next element should arrive in the queue.
	Next() time.Time
}

type deterministic struct {
	Interval time.Duration
	Curr     time.Time
}

type poisson struct {
	Lambda float64
	Curr   time.Time
}

type pareto struct {
	Alpha float64
	Xm    float64
	Curr  time.Time
}

// NewDeterministicArrival returns an [Arrival] instance that produces events
// over a fixed interval. The argument specifies the rate of events per second.
func NewDeterministicArrival(rps int) Arrival {
	return &deterministic{
		Interval: time.Second / time.Duration(rps),
		Curr:     time.Now(),
	}
}

// NewPoissonArrival returns an [Arrival] implementation that produces events
// according to a Poisson distribution with the given rate.
func NewPoissonArrival(lambda float64) Arrival {
	return &poisson{
		Lambda: lambda,
		Curr:   time.Now(),
	}
}

// NewParetoArrival returns an [Arrival] implementation that follows a Pareto
// distribution, which is a statistically self-similar distribution commonly
// used in modelling web traffic due to its bursts. The value for alpha
// commonly sits between 1.2 and 1.5 in web traffic.
func NewParetoArrival(alpha float64, rps int) Arrival {
	// mean = alpha * x_m / (alpha - 1) => x_m = mean * (alpha - 1) / alpha
	xm := (1.0 / float64(rps)) * (alpha - 1) / alpha
	return &pareto{
		Alpha: alpha,
		Xm:    xm,
		Curr:  time.Now(),
	}
}

func (d *deterministic) Next() time.Time {
	n := d.Curr
	d.Curr = d.Curr.Add(d.Interval)
	return n
}

func (p *poisson) Next() time.Time {
	k := rand.Float64()
	delta := time.Duration(-math.Log(1-k) / p.Lambda * float64(time.Second))
	p.Curr = p.Curr.Add(delta)
	return p.Curr
}

func (p *pareto) Next() time.Time {
	u := rand.Float64()
	x := p.Xm / math.Pow(u, 1.0/p.Alpha)
	delta := time.Duration(x * float64(time.Second))
	p.Curr = p.Curr.Add(delta)
	return p.Curr
}
