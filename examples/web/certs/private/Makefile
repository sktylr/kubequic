.PHONY: ca refresh clean

define GEN_CERT
openssl req -new -nodes \
    -newkey rsa:2048 \
    -keyout $(1).key \
    -subj "/CN=$(1)/O=$(1)" \
    -addext "subjectAltName=DNS:$(1),DNS:$(1).default,DNS:$(1).default.svc,DNS:$(1).default.svc.cluster.local" \
| openssl x509 -req \
    -CA ca.crt \
    -CAkey ca.key \
    -CAcreateserial \
    -out $(1).crt \
    -days 365 \
    -sha256 \
    -copy_extensions copy
endef

ca:
	mv ca.key old-ca.key
	mv ca.crt old-ca.crt
	openssl req -x509 -nodes -days 365 \
		-newkey rsa:2048 \
		-keyout ca.key \
		-out ca.crt \
		-subj "/CN=kubequic Web Example Internal CA"

%-service:
	$(call GEN_CERT,$@)

refresh: \
	ca \
	blog-google-com-service \
	assets-cloudflare-com-service \
	challenges-cloudflare-com-service \
	cloudflare-com-service \
	fonts-googleapis-com-service \
	fonts-gstatic-com-service \
	i-ytimg-com-service \
	large-file-ie-service \
	medium-file-ie-service \
	ot-www-cloudflare-com-service \
	scontent-whatsapp-net-service \
	static-whatsapp-net-service \
	storage-googleapis-com-service \
	whatsapp-com-service \
	www-gstatic-com-service \
	clean

clean:
	rm -rf *.csr *.srl
