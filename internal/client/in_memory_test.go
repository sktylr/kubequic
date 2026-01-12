package client

import (
	"context"
	"errors"
	"testing"
)

type mockReceiver struct {
	upsertTLSPoolResponses []error
	upsertGatewayResponses []error
}

func (m *mockReceiver) UpsertTLSPool(ctx context.Context, req UpsertTLSPoolRequest) error {
	if len(m.upsertTLSPoolResponses) == 0 {
		return nil
	}

	next := m.upsertTLSPoolResponses[0]
	m.upsertTLSPoolResponses = m.upsertTLSPoolResponses[1:]
	return next
}

func (m *mockReceiver) UpsertGateway(ctx context.Context, req UpsertGatewayRequest) error {
	if len(m.upsertGatewayResponses) == 0 {
		return nil
	}

	next := m.upsertGatewayResponses[0]
	m.upsertGatewayResponses = m.upsertGatewayResponses[1:]
	return next
}

func TestInMemoryUpsertTLSPool(t *testing.T) {
	wantErr := errors.New("error")
	tests := []struct {
		name    string
		setup   func(*mockReceiver)
		wantErr error
	}{
		{
			name: "success",
		},
		{
			name: "receiver returns error",
			setup: func(mr *mockReceiver) {
				mr.upsertTLSPoolResponses = []error{wantErr}
			},
			wantErr: wantErr,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			receiver := &mockReceiver{}
			if tc.setup != nil {
				tc.setup(receiver)
			}
			client := NewInMemoryClient(receiver)

			res, err := client.UpsertTLSPool(t.Context(), UpsertTLSPoolRequest{})

			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf(`err = %+v, did not want error`, err)
				}
				if !res.Success {
					t.Error("got success = false, wanted true")
				}
			} else {
				if err == nil {
					t.Fatalf(`got nil error, wanted %+v`, tc.wantErr)
				}
				if !errors.Is(err, ErrInMemoryClientFailure) {
					t.Errorf(`err = %+v, wanted to contain %+v`, err, ErrInMemoryClientFailure)
				}
				if !errors.Is(err, tc.wantErr) {
					t.Errorf("err = %+v, wanted to contain %+v", err, tc.wantErr)
				}
				if res.Success {
					t.Fatal("got error response with success = true. This should never happen")
				}
			}
		})
	}
}

func TestInMemoryUpsertGateway(t *testing.T) {
	wantErr := errors.New("error")
	tests := []struct {
		name    string
		setup   func(*mockReceiver)
		wantErr error
	}{
		{
			name: "success",
		},
		{
			name: "receiver returns error",
			setup: func(mr *mockReceiver) {
				mr.upsertGatewayResponses = []error{wantErr}
			},
			wantErr: wantErr,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			receiver := &mockReceiver{}
			if tc.setup != nil {
				tc.setup(receiver)
			}
			client := NewInMemoryClient(receiver)

			res, err := client.UpsertGateway(t.Context(), UpsertGatewayRequest{})

			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf(`err = %+v, did not want error`, err)
				}
				if !res.Success {
					t.Error("got success = false, wanted true")
				}
			} else {
				if err == nil {
					t.Fatalf(`got nil error, wanted %+v`, tc.wantErr)
				}
				if !errors.Is(err, ErrInMemoryClientFailure) {
					t.Errorf(`err = %+v, wanted to contain %+v`, err, ErrInMemoryClientFailure)
				}
				if !errors.Is(err, tc.wantErr) {
					t.Errorf("err = %+v, wanted to contain %+v", err, tc.wantErr)
				}
				if res.Success {
					t.Fatal("got error response with success = true. This should never happen")
				}
			}
		})
	}
}
