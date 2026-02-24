.PHONY: ca blog.google.com challenges.cloudflare.com cloudflare.com googleapis.com gstatic.com file.ie i.ytimg.com whatsapp.com whatsapp.net www.cloudflare.com refresh clean

ca:
	openssl req -x509 -nodes -days 365 \
		-newkey rsa:2048 \
		-keyout ca.key \
		-out ca.crt \
		-subj "/CN=kubequic Web Example Public CA"

blog.google.com:
	openssl req -new -nodes \
		-newkey rsa:2048 \
		-keyout blog.google.com.key \
		-subj "/CN=blog.google.com,/O=google" \
		-addext "subjectAltName=DNS:blog.google.com" \
	| openssl x509 -req \
		-CA ca.crt \
		-CAkey ca.key \
		-CAcreateserial \
		-out blog.google.com.crt \
		-days 365 \
		-sha256 \
		-copy_extensions copy

challenges.cloudflare.com:
	openssl req -new -nodes \
		-newkey rsa:2048 \
		-keyout challenges.cloudflare.com.key \
		-subj "/CN=challenges.cloudflare.com,/O=challenges-cloudflare" \
		-addext "subjectAltName=DNS:challenges.cloudflare.com" \
	| openssl x509 -req \
		-CA ca.crt \
		-CAkey ca.key \
		-CAcreateserial \
		-out challenges.cloudflare.com.crt \
		-days 365 \
		-sha256 \
		-copy_extensions copy

cloudflare.com:
	openssl req -new -nodes \
		-newkey rsa:2048 \
		-keyout cloudflare.com.key \
		-subj "/CN=cloudflare.com,/O=cloudflare" \
		-addext "subjectAltName=DNS:cloudflare.com" \
	| openssl x509 -req \
		-CA ca.crt \
		-CAkey ca.key \
		-CAcreateserial \
		-out cloudflare.com.crt \
		-days 365 \
		-sha256 \
		-copy_extensions copy

googleapis.com:
	openssl req -new -nodes \
		-newkey rsa:2048 \
		-keyout googleapis.com.key \
		-subj "/CN=googleapis.com,/O=googleapis" \
		-addext "subjectAltName=DNS:fonts.googleapis.com,DNS:storage.googleapis.com" \
	| openssl x509 -req \
		-CA ca.crt \
		-CAkey ca.key \
		-CAcreateserial \
		-out googleapis.com.crt \
		-days 365 \
		-sha256 \
		-copy_extensions copy

gstatic.com:
	openssl req -new -nodes \
		-newkey rsa:2048 \
		-keyout gstatic.com.key \
		-subj "/CN=gstatic.com,/O=gstatic" \
		-addext "subjectAltName=DNS:fonts.gstatic.com,DNS:www.gstatic.com" \
	| openssl x509 -req \
		-CA ca.crt \
		-CAkey ca.key \
		-CAcreateserial \
		-out gstatic.com.crt \
		-days 365 \
		-sha256 \
		-copy_extensions copy

file.ie:
	openssl req -new -nodes \
		-newkey rsa:2048 \
		-keyout file.ie.key \
		-subj "/CN=file.ie,/O=file" \
		-addext "subjectAltName=DNS:large.file.ie,DNS:medium.file.ie" \
	| openssl x509 -req \
		-CA ca.crt \
		-CAkey ca.key \
		-CAcreateserial \
		-out file.ie.crt \
		-days 365 \
		-sha256 \
		-copy_extensions copy

i.ytimg.com:
	openssl req -new -nodes \
		-newkey rsa:2048 \
		-keyout i.ytimg.com.key \
		-subj "/CN=i.ytimg.com,/O=ytimg" \
		-addext "subjectAltName=DNS:i.ytimg.com" \
	| openssl x509 -req \
		-CA ca.crt \
		-CAkey ca.key \
		-CAcreateserial \
		-out i.ytimg.com.crt \
		-days 365 \
		-sha256 \
		-copy_extensions copy

whatsapp.com:
	openssl req -new -nodes \
		-newkey rsa:2048 \
		-keyout whatsapp.com.key \
		-subj "/CN=whatsapp.com,/O=whatsapp" \
		-addext "subjectAltName=DNS:whatsapp.com" \
	| openssl x509 -req \
		-CA ca.crt \
		-CAkey ca.key \
		-CAcreateserial \
		-out whatsapp.com.crt \
		-days 365 \
		-sha256 \
		-copy_extensions copy

whatsapp.net:
	openssl req -new -nodes \
		-newkey rsa:2048 \
		-keyout whatsapp.net.key \
		-subj "/CN=whatsapp.net,/O=whatsapp" \
		-addext "subjectAltName=DNS:scontent.whatsapp.net,DNS:static.whatsapp.net" \
	| openssl x509 -req \
		-CA ca.crt \
		-CAkey ca.key \
		-CAcreateserial \
		-out whatsapp.net.crt \
		-days 365 \
		-sha256 \
		-copy_extensions copy

www.cloudflare.com:
	openssl req -new -nodes \
		-newkey rsa:2048 \
		-keyout www.cloudflare.com.key \
		-subj "/CN=www.cloudflare.com,/O=www-cloudflare" \
		-addext "subjectAltName=DNS:cf-assets.www.cloudflare.com,DNS:ot.www.cloudflare.com" \
	| openssl x509 -req \
		-CA ca.crt \
		-CAkey ca.key \
		-CAcreateserial \
		-out www.cloudflare.com.crt \
		-days 365 \
		-sha256 \
		-copy_extensions copy

refresh: ca blog.google.com challenges.cloudflare.com cloudflare.com googleapis.com gstatic.com file.ie i.ytimg.com whatsapp.com whatsapp.net www.cloudflare.com clean

clean:
	rm -rf *.csr *.srl
