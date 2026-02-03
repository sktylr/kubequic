.PHONY: ca backend-service mtls-service gw gw-internal refresh clean

ca:
	mv ca.key old-ca.key
	mv ca.crt old-ca.crt
	openssl req -x509 -nodes -days 365 \
		-newkey rsa:2048 \
		-keyout ca.key \
		-out ca.crt \
		-subj "/CN=kubequic Kind Example CA"

backend-service:
	openssl req -new -nodes \
		-newkey rsa:2048 \
		-keyout backend-service.key \
		-subj "/CN=backend-service/O=backend-service" \
		-addext "subjectAltName=DNS:backend-service,DNS:backend-service.default,DNS:backend-service.default.svc,DNS:backend-service.default.svc.cluster.local" \
	| openssl x509 -req \
		-CA ca.crt \
		-CAkey ca.key \
		-CAcreateserial \
		-out backend-service.crt \
		-days 365 \
		-sha256 \
		-copy_extensions copy

mtls-service:
	openssl req -new -nodes \
		-newkey rsa:2048 \
		-keyout mtls-service.key \
		-subj "/CN=mtls-service/O=mtls-service" \
		-addext "subjectAltName=DNS:mtls-service,DNS:mtls-service.default,DNS:mtls-service.default.svc,DNS:mtls-service.default.svc.cluster.local" \
	| openssl x509 -req \
		-CA ca.crt \
		-CAkey ca.key \
		-CAcreateserial \
		-out mtls-service.crt \
		-days 365 \
		-sha256 \
		-copy_extensions copy

gw:
	openssl req -new -nodes \
		-newkey rsa:2048 \
		-keyout gw.key \
		-subj "/CN=localhost,/O=kubequic" \
		-addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
	| openssl x509 -req \
		-CA ca.crt \
		-CAkey ca.key \
		-CAcreateserial \
		-out gw.crt \
		-days 365 \
		-sha256 \
		-copy_extensions copy

gw-internal:
	openssl req -new -nodes \
		-newkey rsa:2048 \
		-keyout gw-internal.key \
		-subj "/CN=gateway-internal/O=kubequic-gateway" \
		-addext "keyUsage = digitalSignature,keyEncipherment" \
		-addext "extendedKeyUsage = clientAuth" \
	| openssl x509 -req \
		-CA ca.crt \
		-CAkey ca.key \
		-CAcreateserial \
		-out gw-internal.crt \
		-days 365 \
		-sha256 \
		-copy_extensions copy

refresh: ca backend-service mtls-service gw gw-internal clean

clean:
	rm -rf *.csr *.srl
