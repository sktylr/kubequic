package tls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/sktylr/kubequic/internal/maps"
	"github.com/sktylr/kubequic/internal/sets"
	"github.com/sktylr/kubequic/internal/testdata"
)

func TestConfigForHostAndPort(t *testing.T) {
	tests := []struct {
		name       string
		hosts      Configs
		host       string
		port       string
		wantSN     string
		wantSource ConfigSource
	}{
		{
			name:       "empty hosts should return base",
			hosts:      Configs{},
			host:       "example.com",
			port:       "443",
			wantSource: ConfigSourceBase,
		},
		{
			name: "multiple hosts but no match should return base",
			hosts: Configs{
				"example.com": {Default: Config{ServerName: "example.com"}},
				"foo.bar":     {Default: Config{ServerName: "foo.bar"}},
			},
			host:       "other.example.com",
			port:       "443",
			wantSource: ConfigSourceBase,
		},
		{
			name: "valid host should return custom",
			hosts: Configs{
				"example.com": {Default: Config{ServerName: "example.com"}},
			},
			host:       "example.com",
			port:       "80",
			wantSN:     "example.com",
			wantSource: ConfigSourceHostDefault,
		},
		{
			name: "should use specific port when available",
			hosts: Configs{
				"example.com": {
					Default: Config{ServerName: "example.com"},
					Ports: map[uint16]Config{
						80: {ServerName: "80.example.com"},
					},
				},
			},
			host:       "example.com",
			port:       "80",
			wantSN:     "80.example.com",
			wantSource: ConfigSourcePort,
		},
		{
			name: "should use base when host has non-matching ports but no default",
			hosts: Configs{
				"example.com": {
					Ports: map[uint16]Config{
						80: {ServerName: "80.example.com"},
					},
				},
			},
			host:       "example.com",
			port:       "443",
			wantSource: ConfigSourceBase,
		},
		{
			name: "should return invalid source when default config is invalid and no port specific exists",
			hosts: Configs{
				"example.com": {
					Default: Config{Invalid: true},
				},
			},
			host:       "example.com",
			port:       "443",
			wantSource: ConfigSourceInvalid,
		},
		{
			name: "should return invalid source when port specific is invalid",
			hosts: Configs{
				"example.com": {
					Ports: map[uint16]Config{
						443: {Invalid: true},
					},
				},
			},
			host:       "example.com",
			port:       "443",
			wantSource: ConfigSourceInvalid,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			base := &tls.Config{}
			pool := NewPool(base)
			if _, err := pool.CompareAndSwapHosts(t.Context(), tc.hosts, 1); err != nil {
				t.Fatalf("CompareAndSwapHosts = %+v, did not expect error", err)
			}

			conf, source := pool.ConfigForHostAndPort(tc.host, tc.port)

			if conf == nil {
				t.Fatal("config was nil when it should not be")
			}
			if &conf == &base {
				t.Fatalf(`config @ %x was not cloned`, &conf)
			}
			if conf.ServerName != tc.wantSN {
				t.Errorf(`ServerName = %s, wanted %s`, conf.ServerName, tc.wantSN)
			}
			if source != tc.wantSource {
				t.Errorf("source = %v, wanted %v", source, tc.wantSource)
			}
		})
	}
}

func TestPoolCompareAndSwap(t *testing.T) {
	tests := []struct {
		name        string
		initial     *versionedHostMap
		nextVersion uint64
		nextHosts   Configs
		ctx         func(context.Context) context.Context
		wantErr     error
		wantVersion uint64
		wantChanged sets.Set[string]
	}{
		{
			name:        "nil base",
			initial:     nil,
			nextVersion: 1,
			wantVersion: 1,
		},
		{
			name:        "same version",
			initial:     &versionedHostMap{version: 3},
			nextVersion: 3,
			wantVersion: 3,
			wantErr:     ErrVersionAlreadyApplied,
		},
		{
			name:        "lower version",
			initial:     &versionedHostMap{version: 2},
			nextVersion: 1,
			wantVersion: 2,
			wantErr:     ErrVersionAlreadyApplied,
		},
		{
			name: "higher version",
			initial: &versionedHostMap{
				version: 3,
				m: maps.NewReadonlyMap(map[string]hostConfig{
					"foo.bar": {Default: Config{ServerName: "foo.bar"}},
					"bar.baz": {Default: Config{ServerName: "bar.baz"}},
					"baz.qux": {Default: Config{SubjectAltNames: sets.NewSimpleSetOf("baz.qux", "baz.qux.local")}},
				}),
			},
			nextHosts: Configs{
				"foo.bar": {Default: Config{ServerName: "foo.bar.baz"}},
				"bar.baz": {Default: Config{ServerName: "bar.baz"}},
				"baz.qux": {Default: Config{SubjectAltNames: sets.NewSimpleSetOf("baz.qux", "baz.qux.local")}},
			},
			nextVersion: 5,
			wantVersion: 5,
			wantChanged: sets.NewSimpleSetOf("foo.bar"),
		},
		{
			name: "included in changeset when deleted",
			initial: &versionedHostMap{
				version: 0,
				m: maps.NewReadonlyMap(map[string]hostConfig{
					"foo.bar": {Default: Config{ServerName: "foo.bar"}},
				}),
			},
			nextHosts:   Configs{},
			nextVersion: 1,
			wantVersion: 1,
			wantChanged: sets.NewSimpleSetOf("foo.bar"),
		},
		{
			name: "included in changeset when created from empty",
			initial: &versionedHostMap{
				version: 0,
				m:       maps.NewReadonlyMap(map[string]hostConfig{}),
			},
			nextHosts: Configs{
				"foo.bar": {Default: Config{ServerName: "foo.bar"}},
			},
			nextVersion: 1,
			wantVersion: 1,
			wantChanged: sets.NewSimpleSetOf("foo.bar"),
		},
		{
			name: "included in changeset when created from non-empty",
			initial: &versionedHostMap{
				version: 0,
				m: maps.NewReadonlyMap(map[string]hostConfig{
					"foo.bar": {Default: Config{ServerName: "foo.bar"}},
				}),
			},
			nextHosts: Configs{
				"foo.bar": {Default: Config{ServerName: "foo.bar"}},
				"bar.baz": {Default: Config{ServerName: "bar.baz"}},
			},
			nextVersion: 1,
			wantVersion: 1,
			wantChanged: sets.NewSimpleSetOf("bar.baz"),
		},
		{
			name:        "expired context",
			initial:     &versionedHostMap{version: 0},
			nextVersion: 1,
			ctx: func(ctx context.Context) context.Context {
				next, cancel := context.WithCancel(ctx)
				defer cancel()
				return next
			},
			wantErr: context.Canceled,
		},
		{
			name: "higher version but content unchanged content",
			initial: &versionedHostMap{
				version: 0,
				m: maps.NewReadonlyMap(map[string]hostConfig{
					"foo.bar": {
						Default: Config{
							ServerName:      "foo.bar",
							SubjectAltNames: sets.NewSimpleSetOf("foo.bar", "foo.bar.default"),
							CAPool: func() *x509.CertPool {
								p := x509.NewCertPool()
								p.AppendCertsFromPEM(testdata.CACertificatePEM)
								return p
							}(),
						},
					},
					"baz.bar": {
						Ports: map[string]Config{
							"443": {
								ServerName:      "baz.bar",
								SubjectAltNames: sets.NewSimpleSetOf("baz.bar", "baz.bar.default"),
								CAPool: func() *x509.CertPool {
									p := x509.NewCertPool()
									p.AppendCertsFromPEM(testdata.CACertificatePEM)
									return p
								}(),
							},
						},
					},
				}),
			},
			nextVersion: 1,
			nextHosts: Configs{
				"foo.bar": {
					Default: Config{
						ServerName:      "foo.bar",
						SubjectAltNames: sets.NewSimpleSetOf("foo.bar", "foo.bar.default"),
						CAPool: func() *x509.CertPool {
							p := x509.NewCertPool()
							p.AppendCertsFromPEM(testdata.CACertificatePEM)
							return p
						}(),
					},
				},
				"baz.bar": {
					Ports: map[uint16]Config{
						443: {
							ServerName:      "baz.bar",
							SubjectAltNames: sets.NewSimpleSetOf("baz.bar", "baz.bar.default"),
							CAPool: func() *x509.CertPool {
								p := x509.NewCertPool()
								p.AppendCertsFromPEM(testdata.CACertificatePEM)
								return p
							}(),
						},
					},
				},
			},
			wantVersion: 1,
			wantChanged: sets.NewSimpleSet[string](),
		},
		{
			name: "higher version but content unchanged, using system cert pool",
			initial: &versionedHostMap{
				version: 0,
				m: maps.NewReadonlyMap(map[string]hostConfig{
					"foo.bar": {
						Default: Config{
							ServerName:      "foo.bar",
							SubjectAltNames: sets.NewSimpleSetOf("foo.bar", "foo.bar.default"),
							CAPool: func() *x509.CertPool {
								pool, err := x509.SystemCertPool()
								if err != nil {
									t.Fatalf("failed to load system cert pool: %+v", err)
								}
								return pool
							}(),
						},
					},
				}),
			},
			nextVersion: 1,
			nextHosts: Configs{
				"foo.bar": {
					Default: Config{
						ServerName:      "foo.bar",
						SubjectAltNames: sets.NewSimpleSetOf("foo.bar", "foo.bar.default"),
						CAPool: func() *x509.CertPool {
							pool, err := x509.SystemCertPool()
							if err != nil {
								t.Fatalf("failed to load system cert pool: %+v", err)
							}
							return pool
						}(),
					},
				},
			},
			wantVersion: 1,
			wantChanged: sets.NewSimpleSet[string](),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pool := NewPool(nil)
			pool.hosts.Store(tc.initial)

			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}

			changed, err := pool.CompareAndSwapHosts(ctx, tc.nextHosts, tc.nextVersion)

			if err != nil {
				if tc.wantErr == nil {
					t.Fatalf(`got error = %v when not expected`, err)
				}
				if !errors.Is(err, tc.wantErr) {
					t.Errorf("err = %v, wanted %v", err, tc.wantErr)
				}
			} else if tc.wantErr != nil {
				t.Fatal("expected error, got none")
			}

			version := pool.hosts.Load().version
			if version != tc.wantVersion {
				t.Errorf(`version = %d, wanted %d`, version, tc.wantVersion)
			}
			if !sets.Equal(changed, tc.wantChanged) {
				t.Errorf(`changed = %+v, wanted %+v`, changed, tc.wantChanged)
			}
		})
	}
}
