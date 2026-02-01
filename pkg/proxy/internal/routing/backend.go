package routing

import "github.com/mroth/weightedrand/v2"

// ResolvedRoute is the routing context that the request has been resolved to.
type ResolvedRoute struct {
	// DestinationAddr is the target backend the request should be sent to,
	// typically in the form "service.namespace:port".
	DestinationAddr string
}

// backendResolver resolves to a single [ResolvedRoute]. Destinations may be
// selected from a pool of possible options, and may be weighted.
type backendResolver interface {
	Resolve() ResolvedRoute
}

// constantBackendResolver is a [backendResolver] that deterministically
// returns the same address each time.
type constantBackendResolver struct {
	Address string
}

// weightedBackendResolver is a [backendResolver] implementation that picks
// from a list of possible options to resolve the backend to. It performs a
// weighted random pick, meaning certain services can be constructed to be more
// likely to be picked.
type weightedBackendResolver struct {
	Chooser *weightedrand.Chooser[string, int32]
}

func (c *constantBackendResolver) Resolve() ResolvedRoute {
	return ResolvedRoute{DestinationAddr: c.Address}
}

func (w *weightedBackendResolver) Resolve() ResolvedRoute {
	return ResolvedRoute{DestinationAddr: w.Chooser.Pick()}
}
