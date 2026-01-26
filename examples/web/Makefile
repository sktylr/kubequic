NAMESPACE ?= default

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
