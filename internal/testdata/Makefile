.PHONY: cert clean

cert:
	openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 365 \
		-keyout ca.key -out ca.pem \
		-subj "/C=US/ST=California/L=San Francisco/O=Test CA/OU=Test/CN=Test CA"

clean:
	rm -rf ca.*
