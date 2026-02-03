.PHONY: cluster-up cluster-down apply-crd ca tls rotate-tls

KIND_CLUSTER := kubequic-kind

cluster-up:
	kind create cluster --name $(KIND_CLUSTER) --config k8s/cluster/cluster.yaml

cluster-down:
	kind delete cluster --name $(KIND_CLUSTER)

apply-crd:
	kubectl apply -k "github.com/kubernetes-sigs/gateway-api/config/crd"
	kubectl apply -k "github.com/kubernetes-sigs/gateway-api/config/crd/experimental"

ca:
	kubectl create secret generic rotated-ca-cert \
		--from-file=ca.crt=certs/old-ca.crt \
		-n default \
		--dry-run=client -o yaml | kubectl apply -f -
	kubectl create secret generic ca-cert \
		--from-file=certs/ca.crt \
		-n default \
		--dry-run=client -o yaml | kubectl apply -f -

tls: backend-tls mtls-tls ca kubequic-tls

rotate-tls:
	$(MAKE) -C certs refresh
	$(MAKE) tls

### kubequic specific targets

.PHONY: kubequic-build kubequic-load kubequic-deploy kubequic-undeploy kubequic-restart kubequic-port-forward kubequic-tls

kubequic-build:
	$(MAKE) -C ../../ image-build

kubequic-load: kubequic-build
	kind load docker-image kubequic:latest --name $(KIND_CLUSTER)

kubequic-deploy: kubequic-load kubequic-tls
	kubectl apply -f ../../k8s/namespace.yaml
	kubectl apply -f ../../k8s/service-account.yaml
	kubectl apply -f ../../k8s/cluster-role.yaml
	kubectl apply -f ../../k8s/cluster-role-binding.yaml
	kubectl apply -f ../../k8s/deployment.yaml
	kubectl apply -f ../../k8s/service.yaml
	kubectl apply -f k8s/manifests/gatewayclass.yaml
	kubectl apply -f k8s/manifests/gateway.yaml
	kubectl apply -f k8s/manifests/http-route.yaml

kubequic-undeploy:
	kubectl delete -f ../../k8s/namespace.yaml --ignore-not-found
	kubectl delete -f ../../k8s/service-account.yaml --ignore-not-found
	kubectl delete -f ../../k8s/cluster-role.yaml --ignore-not-found
	kubectl delete -f ../../k8s/cluster-role-binding.yaml --ignore-not-found
	kubectl delete -f ../../k8s/deployment.yaml --ignore-not-found
	kubectl delete -f ../../k8s/service.yaml --ignore-not-found
	kubectl delete -f k8s/manifests/gatewayclass.yaml --ignore-not-found
	kubectl delete -f k8s/manifests/gateway.yaml --ignore-not-found
	kubectl delete -f k8s/manifests/http-route.yaml --ignore-not-found
	kubectl delete secret gw-tls --ignore-not-found

kubequic-restart:
	kubectl rollout restart deployment/kubequic -n kubequic

kubequic-port-forward:
	kubectl relay -n kubequic service/kubequic 8443:8443@udp

kubequic-tls:
	kubectl create secret tls gw-tls \
		--cert=certs/gw.crt \
		--key=certs/gw.key \
		-n default --dry-run=client -o yaml | kubectl apply -f -
	kubectl create secret tls gw-internal-tls \
		--cert=certs/gw-internal.crt \
		--key=certs/gw-internal.key \
		-n default --dry-run=client -o yaml | kubectl apply -f -

### END kubequic specific targets

### backend-service specific targets

.PHONY: backend-build backend-load backend-tls backend-deploy backend-undeploy backend-restart backend-port-forward

backend-build:
	docker build -t backend-service:latest services/go

backend-load: backend-build
	kind load docker-image backend-service:latest --name $(KIND_CLUSTER)

backend-tls:
	kubectl create secret tls backend-service-tls \
		--cert=certs/backend-service.crt \
		--key=certs/backend-service.key \
		-n default --dry-run=client -o yaml | kubectl apply -f -
	kubectl apply -f k8s/manifests/backend-tls-policy.yaml

backend-deploy: backend-load backend-tls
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

### mtls-service specific targets

.PHONY: mtls-tls mtls-deploy mtls-undeploy mtls-restart mtls-port-forward

mtls-tls:
	kubectl create secret tls mtls-service-tls \
		--cert=certs/mtls-service.crt \
		--key=certs/mtls-service.key \
		-n default --dry-run=client -o yaml | kubectl apply -f -
	kubectl apply -f k8s/manifests/mtls-tls-policy.yaml

mtls-deploy: backend-load mtls-tls
	kubectl apply -f k8s/manifests/mtls-deployment.yaml
	kubectl apply -f k8s/manifests/mtls-service.yaml

mtls-undeploy:
	kubectl delete -f k8s/manifests/mtls-deployment.yaml --ignore-not-found
	kubectl delete -f k8s/manifests/mtls-service.yaml --ignore-not-found

mtls-restart:
	kubectl rollout restart deployment/mtls-service

mtls-port-forward:
	kubectl relay service/mtls-service 8443:8443@udp

### END mtls-service specific targets
