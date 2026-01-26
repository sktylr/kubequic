.PHONY: cluster-up cluster-down apply-crd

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

### service specific targets

%-tls:
	@SERVICE=$*; \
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

### END service specific targets
