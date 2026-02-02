package middleware

import (
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	ctx "github.com/sktylr/kubequic/pkg/proxy/internal/context"
	"github.com/sktylr/kubequic/pkg/proxy/internal/gateway"
)

type nextRecorder struct {
	called bool
}

type fakeSnapshot struct {
	Listener *gateway.Listener
	Err      error
}

func (n *nextRecorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	n.called = true
}

func (f *fakeSnapshot) ListenerForHost(host string) (*gateway.Listener, error) {
	return f.Listener, f.Err
}

func TestEnsureListenerMiddleware(t *testing.T) {
	tests := []struct {
		name       string
		snapshot   gateway.Snapshot
		wantStatus int
		wantNext   bool
	}{
		{
			name:       "gateway snapshot missing",
			snapshot:   nil,
			wantStatus: http.StatusServiceUnavailable,
			wantNext:   false,
		},
		{
			name:       "listener lookup fails",
			snapshot:   &fakeSnapshot{Err: errors.New("no listener")},
			wantStatus: http.StatusMisdirectedRequest,
			wantNext:   false,
		},
		{
			name:       "listener resolves successfully",
			snapshot:   &fakeSnapshot{Listener: &gateway.Listener{}},
			wantStatus: http.StatusOK,
			wantNext:   true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := t.Context()
			if tc.snapshot != nil {
				c = ctx.NewConnectionContext(c, tc.snapshot)
			}
			req := httptest.NewRequest(http.MethodGet, "https://example.com", nil)
			req = req.WithContext(c)
			req.TLS = &tls.ConnectionState{
				ServerName: "example.com",
			}
			rec := httptest.NewRecorder()
			next := &nextRecorder{}
			handler := ensureListenerMiddleware(next)

			handler.ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus {
				t.Fatalf("expected status %d, got %d", tc.wantStatus, rec.Code)
			}
			if next.called != tc.wantNext {
				t.Fatalf("expected next.called=%t, got %t", tc.wantNext, next.called)
			}
			if tc.wantNext {
				ln, err := ctx.SelectedListenerFromContext(req.Context())
				if err != nil {
					t.Fatalf("err while getting listener = %+v, wanted <nil>", err)
				}
				if ln != tc.snapshot.(*fakeSnapshot).Listener {
					t.Fatalf("got listener = %+v, wanted %+v", ln, tc.snapshot.(*fakeSnapshot).Listener)
				}
			}
		})
	}
}
