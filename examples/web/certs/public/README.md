### examples/web/certs/public

This directory contains the certificates that the gateway presents to clients outside the cluster.
Certificates are grouped together by "domain group" - so `fonts.googleapis.com` and `storage.googleapis.com` both use the same certificate.

The certificates can be refreshed using `make refresh`, or an individual certificate can be re-generated using `make <certificate-name>` (e.g. `make blog.google.com`).
