.PHONY: cluster-up cluster-down apply-crd assets deploy

NAMESPACE ?= default
CLUSTER := kubequic-web

cluster-up:
	@echo "Creating kind cluster: $(CLUSTER)"
	@PROJECT_ROOT=$$(pwd); \
	CLUSTER_NAME=$(CLUSTER) scripts/cluster.sh $$PROJECT_ROOT/assets

cluster-down:
	kind delete cluster --name $(CLUSTER)

apply-crd:
	kubectl apply -k "github.com/kubernetes-sigs/gateway-api/config/crd"

assets:
	kubectl apply -f k8s/assets/

deploy: services

### service specific targets

services: service-load \
	assets-cloudflare-com-deploy \
	blog-google-com-deploy \
	challenges-cloudflare-com-deploy \
	cloudflare-com-deploy \
	fonts-googleapis-com-deploy \
	fonts-gstatic-com-deploy \
	scontent-whatsapp-net-deploy \
	static-whatsapp-net-deploy \
	storage-googleapis-com-deploy \
	whatsapp-com-deploy \
	www-gstatic-com-deploy

service-build:
	docker build -f docker/Dockerfile.nginx -t github.com/sktylr/kubequic/examples/nginx3 nginx

service-load: service-build
	kind load docker-image github.com/sktylr/kubequic/examples/nginx3:latest --name $(CLUSTER)

%-tls:
	@SERVICE=$*-service; \
	TLS_SECRET=$${SERVICE}-tls; \
	CERT_PATH=certs/private/$${SERVICE}.crt; \
	KEY_PATH=certs/private/$${SERVICE}.key; \
	MANIFEST=k8s/$${SERVICE}/tls.yaml; \
	echo "Creating TLS secret for $$SERVICE"; \
	kubectl create secret tls $$TLS_SECRET \
		--cert=$$CERT_PATH \
		--key=$$KEY_PATH \
		-n $(NAMESPACE) --dry-run=client -o yaml | kubectl apply -f - ; \
	kubectl apply -f $$MANIFEST

%-deploy:
	@SERVICE=$*-service; \
	$(MAKE) $*-tls; \
	MANIFEST_DIR=k8s/$${SERVICE}; \
	echo "Deploying $$SERVICE"; \
	kubectl apply -f $$MANIFEST_DIR/deployment.yaml; \
	kubectl apply -f $$MANIFEST_DIR/service.yaml

%-undeploy:
	@SERVICE=$*-service; \
	MANIFEST_DIR=k8s/$${SERVICE}; \
	echo "Undeploying $$SERVICE"; \
	kubectl delete -f $$MANIFEST_DIR/deployment.yaml --ignore-not-found ; \
	kubectl delete -f $$MANIFEST_DIR/service.yaml --ignore-not-found

%-restart:
	@DEPLOYMENT=$*; \
	echo "Restarting $$SERVICE"; \
	kubectl rollout restart deployment/$$SERVICE -n $(NAMESPACE)

%-port-forward:
	@SERVICE=$*-service; \
	echo "Port-forwarding $$SERVICE"; \
	kubectl relay service/$$SERVICE 8443:443@udp -n $(NAMESPACE)

### END service specific targets
