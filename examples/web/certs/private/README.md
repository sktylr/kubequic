### examples/web/certs/private

This directory contains certificates used by the services within the cluster.
They are not intended to be used outside of the cluster.
Each service has its own (cert, key) pair signed by the given CA.
To support naive rotations there are two CA certs - the current ([`ca.crt`](ca.crt)), and the previous ([`old-ca.crt`](old-ca.crt)).

The certs can be refreshed using `make refresh`.
