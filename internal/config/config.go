package config

var (
	// K8s internals
	Namespace        = "kubequic"
	LeaderElectionID = "kubequic-controller"

	// Networking internals
	ProxyPort             = 8443
	ControllerMetricsPort = 8080
)
