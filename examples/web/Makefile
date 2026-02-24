.PHONY: cluster-up cluster-down apply-crd assets deploy

NAMESPACE ?= default
CLUSTER := kubequic-web

cluster-up:
	@echo "Creating kind cluster: $(CLUSTER)"
	@PROJECT_ROOT=$$(pwd); \
	CLUSTER_NAME=$(CLUSTER) scripts/cluster.sh $$PROJECT_ROOT

cluster-down:
	kind delete cluster --name $(CLUSTER)

apply-crd:
	kubectl apply -k "github.com/kubernetes-sigs/gateway-api/config/crd"

assets:
	kubectl apply -f k8s/assets/

deploy: kubequic-deploy services

### TLS specific targets

.PHONY: ca public-tls

ca:
	kubectl create secret generic rotated-ca-cert \
		--from-file=ca.crt=certs/private/old-ca.crt \
		-n $(NAMESPACE) \
		--dry-run=client -o yaml | kubectl apply -f -
	kubectl create secret generic ca-cert \
		--from-file=certs/private/ca.crt \
		-n $(NAMESPACE) \
		--dry-run=client -o yaml | kubectl apply -f -

public-tls:
	kubectl create secret tls blog-google-com-public-tls \
		--cert=certs/public/blog.google.com.crt \
		--key=certs/public/blog.google.com.key \
		-n $(NAMESPACE) --dry-run=client -o yaml | kubectl apply -f - ; \
	kubectl create secret tls challenges-cloudflare-com-public-tls \
		--cert=certs/public/challenges.cloudflare.com.crt \
		--key=certs/public/challenges.cloudflare.com.key \
		-n $(NAMESPACE) --dry-run=client -o yaml | kubectl apply -f - ; \
	kubectl create secret tls cloudflare-com-public-tls \
		--cert=certs/public/cloudflare.com.crt \
		--key=certs/public/cloudflare.com.key \
		-n $(NAMESPACE) --dry-run=client -o yaml | kubectl apply -f - ; \
	kubectl create secret tls i-ytimg-com-public-tls \
		--cert=certs/public/i.ytimg.com.crt \
		--key=certs/public/i.ytimg.com.key \
		-n $(NAMESPACE) --dry-run=client -o yaml | kubectl apply -f - ; \
	kubectl create secret tls googleapis-com-public-tls \
		--cert=certs/public/googleapis.com.crt \
		--key=certs/public/googleapis.com.key \
		-n $(NAMESPACE) --dry-run=client -o yaml | kubectl apply -f - ; \
	kubectl create secret tls gstatic-com-public-tls \
		--cert=certs/public/gstatic.com.crt \
		--key=certs/public/gstatic.com.key \
		-n $(NAMESPACE) --dry-run=client -o yaml | kubectl apply -f - ; \
	kubectl create secret tls file-ie-public-tls \
		--cert=certs/public/file.ie.crt \
		--key=certs/public/file.ie.key \
		-n $(NAMESPACE) --dry-run=client -o yaml | kubectl apply -f - ; \
	kubectl create secret tls whatsapp-com-public-tls \
		--cert=certs/public/whatsapp.com.crt \
		--key=certs/public/whatsapp.com.key \
		-n $(NAMESPACE) --dry-run=client -o yaml | kubectl apply -f - ; \
	kubectl create secret tls whatsapp-net-public-tls \
		--cert=certs/public/whatsapp.net.crt \
		--key=certs/public/whatsapp.net.key \
		-n $(NAMESPACE) --dry-run=client -o yaml | kubectl apply -f - ; \
	kubectl create secret tls www-cloudflare-com-public-tls \
		--cert=certs/public/www.cloudflare.com.crt \
		--key=certs/public/www.cloudflare.com.key \
		-n $(NAMESPACE) --dry-run=client -o yaml | kubectl apply -f - ;

### END TLS specific targets

### tracing specific targets

.PHONY: trace-install trace

trace-install:
	docker pull dockersec/tcpdump:latest
	kubectl krew install sniff

trace: out ?= "trace.pcap"
trace:
	@pod=$$(kubectl get pods -n kubequic -o name | awk -F/ '{ print $$2 }'); \
	kubectl sniff $$pod -o $(out) -n kubequic -c tcpdump

### END tracing specific targets

### kubequic specific targets

.PHONY: kubequic-build kubequic-load kubequic-deploy kubequic-undeploy kubequic-restart kubequic-port-forward kubequic-master-port-forward

kubequic-build:
	$(MAKE) -C ../../ image-build

kubequic-load: kubequic-build
	kind load docker-image kubequic:latest --name $(CLUSTER)

kubequic-deploy: kubequic-load
	kubectl apply -f ../../k8s/namespace.yaml
	kubectl apply -f ../../k8s/service-account.yaml
	kubectl apply -f ../../k8s/cluster-role.yaml
	kubectl apply -f ../../k8s/cluster-role-binding.yaml
	kubectl apply -f k8s/kubequic-deployment.yaml
	kubectl apply -f ../../k8s/service.yaml
	kubectl apply -f k8s/gatewayclass.yaml
	kubectl apply -f k8s/gateway.yaml
	kubectl apply -f k8s/routing/

kubequic-undeploy:
	kubectl delete -f ../../k8s/namespace.yaml --ignore-not-found
	kubectl delete -f ../../k8s/service-account.yaml --ignore-not-found
	kubectl delete -f ../../k8s/cluster-role.yaml --ignore-not-found
	kubectl delete -f ../../k8s/cluster-role-binding.yaml --ignore-not-found
	kubectl delete -f k8s/kubequic-deployment.yaml --ignore-not-found
	kubectl delete -f ../../k8s/service.yaml --ignore-not-found
	kubectl delete -f k8s/gatewayclass.yaml --ignore-not-found
	kubectl delete -f k8s/gateway.yaml --ignore-not-found
	kubectl delete -f k8s/routing/ --ignore-not-found

kubequic-restart:
	kubectl rollout restart deployment/kubequic -n kubequic

kubequic-port-forward:
	kubectl relay --address 0.0.0.0 -n kubequic service/kubequic 8443:8443@udp

kubequic-master-port-forward:
	sudo kubectl relay --address 0.0.0.0 -n kubequic service/kubequic 443:8443@udp

### END kubequic specific targets

### service specific targets

services: service-load \
	file-load \
	assets-cloudflare-com-deploy \
	blog-google-com-deploy \
	challenges-cloudflare-com-deploy \
	cloudflare-com-deploy \
	fonts-googleapis-com-deploy \
	fonts-gstatic-com-deploy \
	i-ytimg-com-deploy \
	large-file-ie-deploy \
	medium-file-ie-deploy \
	ot-www-cloudflare-com-deploy \
	scontent-whatsapp-net-deploy \
	static-whatsapp-net-deploy \
	storage-googleapis-com-deploy \
	whatsapp-com-deploy \
	www-gstatic-com-deploy

service-build:
	docker build -f docker/Dockerfile.nginx -t github.com/sktylr/kubequic/examples/nginx3 nginx

service-load: service-build
	kind load docker-image github.com/sktylr/kubequic/examples/nginx3:latest --name $(CLUSTER)

file-build:
	docker build -t file-service:latest services/file

file-load: file-build
	kind load docker-image file-service:latest --name $(CLUSTER)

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

large-file-ie-port-forward:
	echo "Port-forwarding large-file-ie-service"; \
	kubectl relay service/large-file-ie-service 8443:8443@udp -n $(NAMESPACE)

### END service specific targets
