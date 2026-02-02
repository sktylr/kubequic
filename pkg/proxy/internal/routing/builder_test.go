package routing

import (
	"testing"
	"time"

	"github.com/sktylr/kubequic/internal/client"
)

func TestBuildRuleSet(t *testing.T) {
	now := time.Now()
	tests := []struct {
		name   string
		in     client.Route
		verify func(t *testing.T, rs *RuleSet)
	}{
		{
			name: "copies metadata correctly",
			in: client.Route{
				Name:      "route-1",
				Namespace: "default",
				CreatedAt: now,
			},
			verify: func(t *testing.T, rs *RuleSet) {
				if rs.Name != "route-1" {
					t.Errorf(`name = %+s, wanted "route-1"`, rs.Name)
				}
				if rs.Namespace != "default" {
					t.Errorf(`namespace = %+s, wanted "default"`, rs.Namespace)
				}
				if !rs.CreatedAt.Equal(now) {
					t.Errorf("created at = %+v, wanted %+v", rs.CreatedAt, now)
				}
				if rs.Hostnames.Size() != 0 {
					t.Error("expected 0 hostnames")
				}
				if len(rs.rules) != 0 {
					t.Error("expected 0 rules")
				}
			},
		},
		{
			name: "handles exact hostnames",
			in: client.Route{
				Hostnames: []string{"example.com", "foo.bar", "host.org"},
			},
			verify: func(t *testing.T, rs *RuleSet) {
				for _, hn := range []string{"example.com", "foo.bar", "host.org"} {
					if !rs.MatchesHost(hn) {
						t.Errorf("expected hostname %+s to match", hn)
					}
				}
				for _, hn := range []string{"foo.example.com", "hello.org", "youtube.com"} {
					if rs.MatchesHost(hn) {
						t.Errorf("did not expect hostname %+s to match", hn)
					}
				}
			},
		},
		{
			name: "handles wildcard hostnames",
			in: client.Route{
				Hostnames: []string{"exact.com", "*.wildcard.com", "*card.com"},
			},
			verify: func(t *testing.T, rs *RuleSet) {
				for _, hn := range []string{"exact.com", "*card.com", "test.wildcard.com", "long.test.wildcard.com"} {
					if !rs.MatchesHost(hn) {
						t.Errorf("expected hostname %+s to match", hn)
					}
				}
				for _, hn := range []string{"hello.card.com", "not.exact.com", "wildcard.com"} {
					if rs.MatchesHost(hn) {
						t.Errorf("did not expect hostname %+s to match", hn)
					}
				}
			},
		},
		{
			name: "stores path matching",
			in: client.Route{
				Rules: []client.RouteRule{
					{
						BackendRefs: []client.RouteRuleBackendRef{
							{
								Name:      "svc-1",
								Namespace: "default",
								Port:      8443,
							},
						},
						Matches: []client.RouteRuleMatch{
							{
								Path: client.RouteRuleMatchPath{Exact: "/this/is/exact"},
							},
						},
					},
					{
						BackendRefs: []client.RouteRuleBackendRef{
							{
								Name:      "svc-2",
								Namespace: "default",
								Port:      443,
							},
						},
						Matches: []client.RouteRuleMatch{
							{
								Path: client.RouteRuleMatchPath{Prefix: "/prefix"},
							},
						},
					},
					{
						BackendRefs: []client.RouteRuleBackendRef{
							{
								Name:      "svc-3",
								Namespace: "default",
								Port:      8080,
							},
						},
						Matches: []client.RouteRuleMatch{
							{
								Path: client.RouteRuleMatchPath{Regex: `^/use/regex/here$`},
							},
						},
					},
					{
						BackendRefs: []client.RouteRuleBackendRef{
							{
								Name:      "svc-4",
								Namespace: "default",
								Port:      8081,
							},
						},
						Matches: []client.RouteRuleMatch{
							{
								Path: client.RouteRuleMatchPath{Exact: "/"},
							},
						},
					},
					{
						BackendRefs: []client.RouteRuleBackendRef{
							{
								Name:      "svc-5",
								Namespace: "default",
								Port:      8081,
							},
						},
						Matches: []client.RouteRuleMatch{
							{
								Path: client.RouteRuleMatchPath{Prefix: "/"},
							},
						},
					},
				},
			},
			verify: func(t *testing.T, rs *RuleSet) {
				if len(rs.rules) != 5 {
					t.Fatalf("expected 5 rules, got = %+v", rs.rules)
				}

				verify := func(rule *rule, in string, want string) {
					t.Helper()
					rc := routingContext{PathContext: pathContextFromRaw(in)}
					_, ok := rule.BestMatch(rc)
					if !ok {
						t.Error("expected match to be found")
					}
					if rule.Backends.Resolve().DestinationAddr != want {
						t.Errorf("backend = %+v, wanted %+s", rule.Backends.Resolve(), want)
					}
				}

				verify(rs.rules[0], "/this/is/exact", "svc-1.default:8443")
				verify(rs.rules[1], "/prefix/match", "svc-2.default:443")
				verify(rs.rules[2], "/use/regex/here", "svc-3.default:8080")
				verify(rs.rules[3], "/", "svc-4.default:8081")
				verify(rs.rules[3], "", "svc-4.default:8081")
				verify(rs.rules[4], "/", "svc-5.default:8081")
				verify(rs.rules[4], "", "svc-5.default:8081")
				verify(rs.rules[4], "/path/with/segments", "svc-5.default:8081")
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := BuildRuleSet(tc.in)
			tc.verify(t, got)
		})
	}
}
