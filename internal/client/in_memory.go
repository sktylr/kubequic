package client

import (
	"context"
	"errors"
	"fmt"
)

var ErrInMemoryClientFailure = errors.New("client: failed to make operation")

type inMemoryClient struct {
	r inMemoryReceiver
}

type inMemoryReceiver interface {
	// UpsertTLSPool should be used to atomically swap the data plane's TLS
	// configuration to the provided one. It should fail if the requested
	// version is not strictly greater than the version currently stored on the
	// data plane. The [context.Context] should be checked to ensure deadlines
	// are not exceeded.
	UpsertTLSPool(context.Context, UpsertTLSPoolRequest) error
}

// NewInMemoryClient creates a client that mutates the data plane directly. It
// is intended for situations where the control plane and data plane run within
// the same image and can directly share memory.
func NewInMemoryClient(r inMemoryReceiver) Client {
	return &inMemoryClient{r: r}
}

func (c *inMemoryClient) UpsertTLSPool(ctx context.Context, req UpsertTLSPoolRequest) (UpsertTLSPoolResponse, error) {
	if err := c.r.UpsertTLSPool(ctx, req); err != nil {
		err = fmt.Errorf("UpsertTLSPool: %w", err)
		return UpsertTLSPoolResponse{Success: false}, errors.Join(ErrInMemoryClientFailure, err)
	}

	return UpsertTLSPoolResponse{Success: true}, nil
}
