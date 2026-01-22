package metrics

import (
	"errors"
	"fmt"
	"math"
)

var ErrSampleSizeTooSmall = errors.New("metrics: sample size is too small for percentile")

var (
	p50  = 0.50
	p90  = 0.90
	p95  = 0.95
	p99  = 0.99
	p999 = 0.999
)

// percentileSamples defines the minimum number of samples needed for a given
// percentile to be of statistical relevance.
var percentileSamples = map[float64]int{
	p50:  20,
	p90:  50,
	p95:  100,
	p99:  1_000,
	p999: 10_000,
}

// Percentile50 calculates the 50th percentile of the given input. It expects
// that the data has been sorted. It returns [ErrSampleSizeTooSmall] when the
// sample size is too small to accurately compute a 50th percentile.
func Percentile50[V comparable](elems []V) (V, error) {
	return percentileN(elems, p50)
}

// Percentile90 calculates the 90th percentile of the given input. It expects
// that the data has been sorted. It returns [ErrSampleSizeTooSmall] when the
// sample size is too small to accurately compute a 90th percentile.
func Percentile90[V comparable](elems []V) (V, error) {
	return percentileN(elems, p90)
}

// Percentile95 calculates the 95th percentile of the given input. It expects
// that the data has been sorted. It returns [ErrSampleSizeTooSmall] when the
// sample size is too small to accurately compute a 95th percentile.
func Percentile95[V comparable](elems []V) (V, error) {
	return percentileN(elems, p95)
}

// Percentile99 calculates the 99th percentile of the given input. It expects
// that the data has been sorted. It returns [ErrSampleSizeTooSmall] when the
// sample size is too small to accurately compute a 99th percentile.
func Percentile99[V comparable](elems []V) (V, error) {
	return percentileN(elems, p99)
}

// Percentile999 calculates the 99.9th percentile of the given input. It
// expects that the data has been sorted. It returns [ErrSampleSizeTooSmall]
// when the sample size is too small to accurately compute a 99.9th percentile.
func Percentile999[V comparable](elems []V) (V, error) {
	return percentileN(elems, p999)
}

func percentileN[V comparable](elems []V, p float64) (V, error) {
	total := len(elems)
	if total < percentileSamples[p] {
		var v V
		return v, fmt.Errorf("%w: p=%.3f, sample=%d", ErrSampleSizeTooSmall, p*100.0, total)
	}

	i := int(math.Ceil(p*float64(total))) - 1
	return elems[i], nil
}
