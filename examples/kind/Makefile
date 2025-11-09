.PHONY: cluster-up cluster-down apply-crd

KIND_CLUSTER := kubequic-kind

cluster-up:
	kind create cluster --name $(KIND_CLUSTER) --config k8s/cluster/cluster.yaml

cluster-down:
	kind delete cluster --name $(KIND_CLUSTER)

apply-crd:
	kubectl apply -k "github.com/kubernetes-sigs/gateway-api/config/crd"

### backend-service specific targets

.PHONY: backend-build backend-load backend-deploy backend-undeploy backend-restart backend-port-forward

backend-build:
	docker build -t backend-service:latest services/go

backend-load: backend-build
	kind load docker-image backend-service:latest --name $(KIND_CLUSTER)

backend-deploy: backend-load
	kubectl apply -f k8s/manifests/backend-deployment.yaml
	kubectl apply -f k8s/manifests/backend-service.yaml

backend-undeploy:
	kubectl delete -f k8s/manifests/backend-deployment.yaml --ignore-not-found
	kubectl delete -f k8s/manifests/backend-service.yaml --ignore-not-found

backend-restart:
	kubectl rollout restart deployment/backend-service

backend-port-forward:
	kubectl relay service/backend-service 8443:8443@udp

### END backend-service specific targets
