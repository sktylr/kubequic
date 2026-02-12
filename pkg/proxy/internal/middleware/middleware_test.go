package middleware

import (
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"

	ctx "github.com/sktylr/kubequic/pkg/proxy/internal/context"
	"github.com/sktylr/kubequic/pkg/proxy/internal/gateway"
	"github.com/sktylr/kubequic/pkg/proxy/internal/testutil"
)

type nextRecorder struct {
	called bool
	req    *http.Request
}

func (n *nextRecorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	n.called = true
	n.req = r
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
			snapshot:   testutil.NewFakeGatewaySnapshot(nil, errors.New("no listener")),
			wantStatus: http.StatusMisdirectedRequest,
			wantNext:   false,
		},
		{
			name:       "listener resolves successfully",
			snapshot:   testutil.NewFakeGatewaySnapshot(&gateway.Listener{}, nil),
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
				if ln == nil {
					t.Fatal("got nil listener")
				}
			}
		})
	}
}

func TestTraceRequestMiddleware(t *testing.T) {
	tests := []struct {
		name       string
		setup      func(*http.Request)
		validateID func(*testing.T, string)
	}{
		{
			name:  "generates new ID if not provided in request header",
			setup: func(r *http.Request) {},
			validateID: func(t *testing.T, s string) {
				p := `^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`
				re, err := regexp.Compile(p)
				if err != nil {
					t.Fatalf("failed to compile UUID regex: %+v", err)
				}
				if !re.MatchString(s) {
					t.Errorf("request ID = %s, wanted to be UUID", s)
				}
			},
		},
		{
			name: `uses value in "X-Request-Id" header if present`,
			setup: func(r *http.Request) {
				r.Header.Set("X-Request-Id", "use-this-id")
			},
			validateID: func(t *testing.T, s string) {
				if s != "use-this-id" {
					t.Errorf(`request ID = %s, wanted "use-this-id"`, s)
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://example.com", nil)
			req = req.WithContext(t.Context())
			req.Header.Add("User-Agent", "foo-agent")
			tc.setup(req)
			rec := httptest.NewRecorder()
			next := &nextRecorder{}
			handler := traceRequestMiddleware(next)

			handler.ServeHTTP(rec, req)

			if !next.called {
				t.Fatal("expected next middleware to be called")
			}
			rid := rec.Result().Header.Get("X-Request-Id")
			tc.validateID(t, rid)
			want := ctx.RequestIdentifiers{
				ID:         rid,
				Host:       "example.com",
				RemoteAddr: "192.0.2.1:1234",
				UserAgent:  "foo-agent",
			}
			if ids := ctx.RequestIdentifiersFromContext(next.req.Context()); ids != want {
				t.Errorf("ids = %+v, wanted %+v", ids, want)
			}
		})
	}
}
