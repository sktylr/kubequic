package tls

import (
	"maps"
	"testing"
)

func TestConfigs_toInternalConfig(t *testing.T) {
	tests := []struct {
		name string
		in   Configs
		want map[string]hostConfig
	}{
		{
			name: "empty config",
			in:   Configs{},
			want: map[string]hostConfig{},
		},
		{
			name: "no ports",
			in: Configs{
				"example.com":       {Default: Config{ServerName: "example.com"}},
				"other.example.com": {Default: Config{ServerName: "other.example.com"}},
			},
			want: map[string]hostConfig{
				"example.com":       {Default: Config{ServerName: "example.com"}},
				"other.example.com": {Default: Config{ServerName: "other.example.com"}},
			},
		},
		{
			name: "ports, no default",
			in: Configs{
				"example.com": {Ports: map[uint16]Config{
					80: {ServerName: "example.com:80"},
				}},
				"other.com": {Ports: map[uint16]Config{
					443:  {ServerName: "443.other.com"},
					8443: {ServerName: "8443.other.com"},
				}},
			},
			want: map[string]hostConfig{
				"example.com": {Ports: map[string]Config{
					"80": {ServerName: "example.com:80"},
				}},
				"other.com": {Ports: map[string]Config{
					"443":  {ServerName: "443.other.com"},
					"8443": {ServerName: "8443.other.com"},
				}},
			},
		},
		{
			name: "ports and default",
			in: Configs{
				"example.com": {
					Default: Config{ServerName: "default.example.com"},
					Ports: map[uint16]Config{
						80: {ServerName: "example.com:80"},
					},
				},
				"other.com": {
					Default: Config{ServerName: "default.other.com"},
					Ports: map[uint16]Config{
						443:  {ServerName: "443.other.com"},
						8443: {ServerName: "8443.other.com"},
					},
				},
			},
			want: map[string]hostConfig{
				"example.com": {
					Default: Config{ServerName: "default.example.com"},
					Ports: map[string]Config{
						"80": {ServerName: "example.com:80"},
					},
				},
				"other.com": {
					Default: Config{ServerName: "default.other.com"},
					Ports: map[string]Config{
						"443":  {ServerName: "443.other.com"},
						"8443": {ServerName: "8443.other.com"},
					},
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out := tc.in.toInternalConfig()

			if !maps.EqualFunc(out, tc.want, hostConfig.Equal) {
				t.Errorf(`toInternalConfig() = %+v, wanted %+v`, out, tc.want)
			}
		})
	}
}
