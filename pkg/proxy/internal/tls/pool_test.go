package tls

import (
	"context"
	"crypto/tls"
	"testing"

	"github.com/sktylr/kubequic/internal/maps"
)

func TestConfigForHost(t *testing.T) {
	tests := []struct {
		name       string
		hosts      map[string]Config
		host       string
		wantSN     string
		wantCustom bool
	}{
		{
			name:  "empty hosts should return base",
			hosts: map[string]Config{},
			host:  "example.com:443",
		},
		{
			name: "multiple hosts but no match should return base",
			hosts: map[string]Config{
				"example.com:80": {ServerName: "example.com"},
			},
			host: "example.com:443",
		},
		{
			name: "valid host should return custom",
			hosts: map[string]Config{
				"example.com:80": {ServerName: "example.com"},
			},
			host:       "example.com:80",
			wantSN:     "example.com",
			wantCustom: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			base := &tls.Config{}
			pool := NewPool(base)
			pool.hosts.Store(&versionedHostMap{m: maps.NewReadonlyMap(tc.hosts), version: 1})

			conf, usedCustom := pool.ConfigForHost(tc.host)

			if conf == nil {
				t.Fatal("config was nil when it should not be")
			}
			if &conf == &base {
				t.Fatalf(`config @ %x was not cloned`, &conf)
			}
			if conf.ServerName != tc.wantSN {
				t.Errorf(`ServerName = %s, wanted %s`, conf.ServerName, tc.wantSN)
			}
			if usedCustom != tc.wantCustom {
				t.Errorf(`used custom config = %t, wanted %t`, usedCustom, tc.wantCustom)
			}
		})
	}
}

func TestPoolCompareAndSwap(t *testing.T) {
	tests := []struct {
		name        string
		initial     *versionedHostMap
		nextVersion uint64
		ctx         func(context.Context) context.Context
		wantErr     bool
		wantVersion uint64
	}{
		{
			name:        "nil base",
			initial:     nil,
			nextVersion: 1,
			wantErr:     false,
			wantVersion: 1,
		},
		{
			name:        "same version",
			initial:     &versionedHostMap{version: 3},
			nextVersion: 3,
			wantErr:     false,
			wantVersion: 3,
		},
		{
			name:        "lower version",
			initial:     &versionedHostMap{version: 2},
			nextVersion: 1,
			wantErr:     false,
			wantVersion: 2,
		},
		{
			name:        "higher version",
			initial:     &versionedHostMap{version: 3},
			nextVersion: 5,
			wantErr:     false,
			wantVersion: 5,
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
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pool := NewPool(nil)
			pool.hosts.Store(tc.initial)
			// We don't actually care about the contents of the map
			nextHosts := map[string]Config{}

			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}

			err := pool.CompareAndSwapHosts(ctx, nextHosts, tc.nextVersion)

			if (err != nil) != tc.wantErr {
				t.Errorf(`err = %v, wanted? = %t`, err, tc.wantErr)
			}
			version := pool.hosts.Load().version
			if version != tc.wantVersion {
				t.Errorf(`version = %d, wanted %d`, version, tc.wantVersion)
			}
		})
	}
}
