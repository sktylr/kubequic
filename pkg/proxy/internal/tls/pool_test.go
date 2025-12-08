package tls

import (
	"crypto/tls"
	"testing"

	"github.com/sktylr/kubequic/internal/maps"
)

func TestConfigForHost(t *testing.T) {
	tests := []struct {
		name   string
		hosts  map[string]Config
		host   string
		wantSN string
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
			host:   "example.com:80",
			wantSN: "example.com",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			base := &tls.Config{}
			pool := NewPool(base)
			pool.hosts.Store(maps.NewReadonlyMap(tc.hosts))

			conf := pool.ConfigForHost(tc.host)

			if conf == nil {
				t.Fatal("config was nil when it should not be")
			}
			if &conf == &base {
				t.Fatalf(`config @ %x was not cloned`, &conf)
			}
			if conf.ServerName != tc.wantSN {
				t.Errorf(`ServerName = %s, wanted %s`, conf.ServerName, tc.wantSN)
			}
		})
	}
}
