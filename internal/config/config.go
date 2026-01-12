package config

var (
	// K8s internals
	Namespace        = "kubequic"
	LeaderElectionID = "kubequic-controller"
	ControllerName   = "github.com/sktylr/kubequic-controller"

	// Networking internals
	ProxyPort             = 8443
	ControllerMetricsPort = 8080
)
