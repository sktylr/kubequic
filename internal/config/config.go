package config

var (
	// K8s internals
	Namespace        = "kubequic"
	LeaderElectionID = "kubequic-controller"
	ControllerName   = "github.com/sktylr/kubequic-controller"

	// Networking internals
	ProxyPort             = 8443
	ControllerMetricsPort = 8080

	// Transport configs
	TransportHTTP3      transportOption = 0
	TransportHTTP2      transportOption = 1
	TransportHTTP2Clear transportOption = 2
	TransportHTTP1      transportOption = 3
	TransportHTTP1Clear transportOption = 4
	TransportOption     transportOption = TransportHTTP3

	// Public HTTP headers
	ResponseHeaderRequestID           = "X-Request-Id"
	RequestHeaderRequestID            = ResponseHeaderRequestID
	ResponseHeaderUpstreamServiceTime = "X-Kubequic-Upstream-Service-Time"
)

type transportOption uint8

func (o transportOption) String() string {
	switch o {
	case TransportHTTP1:
		return "http1"
	case TransportHTTP1Clear:
		return "http1c"
	case TransportHTTP2:
		return "http2"
	case TransportHTTP2Clear:
		return "http2c"
	case TransportHTTP3:
		return "http3"
	default:
		return "<unknown>"
	}
}
