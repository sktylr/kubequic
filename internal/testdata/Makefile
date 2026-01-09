.PHONY: ca leaf clean

ca:
	openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 365 \
		-keyout ca.key -out ca.pem \
		-subj "/C=US/ST=California/L=San Francisco/O=Test CA/OU=Test/CN=Test CA"

leaf:
	openssl req -x509 -newkey rsa:2048 -nodes \
		-keyout leaf.key \
		-out leaf.pem \
		-days 365 \
		-subj "/CN=test.local" \
		-addext "basicConstraints=CA:FALSE" \
		-addext "keyUsage=digitalSignature,keyEncipherment" \
		-addext "extendedKeyUsage=serverAuth,clientAuth" \
		-addext "subjectAltName=DNS:test.local,DNS:localhost,IP:127.0.0.1"

clean:
	rm -rf ca.*
	rm -rf leaf.*
