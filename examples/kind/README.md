### examples/kind

This example cluster is developed locally using [kind](https://kind.sigs.k8s.io/).
The table below shows the required dependencies to run this example, alongside the version of the dependency the example was developed with.

| Tool      | Version | Documentation                                 |
| --------- | ------- | --------------------------------------------- |
| `docker`  | 28.4.0  | https://www.docker.com/                       |
| `kind`    | 0.30.0  | https://kind.sigs.k8s.io/                     |
| `kubectl` | 1.32.2  | https://kubernetes.io/docs/reference/kubectl/ |
| `krelay`  | 0.1.3   | https://github.com/knight42/krelay            |

### Quickstart

```shell
# Create the local kind cluster
$ make cluster-up

# Apply the Gateway API CRD's
$ make apply-crd

# Deploy the backend-service
$ make backend-deploy

# Port-forward the backend-service
## This forwards traffic from the local port 8443 to the backend-service's
## 8443/UDP port. Remember that HTTP/3 happens over QUIC, which uses UDP
## datagrams for transport.
##
## Example usage after forwarding:
## $ curl --http3-only https://localhost:8443/hello -ki
##
$ make backend-port-forward
```

### TLS

TLS manifests in two places in this example:
- At the gateway edge
- Gateway<>service communication

The certificates are found in [`certs`](./certs/), where we have a Certificate Authority cert alongside one (certificate, key) pair each for the gateway and backend service.
The gateway certificate ([`certs/gw.crt`](./certs/gw.crt)) is presented to the client when it contacts the kubequic gateway, while the backend certificate ([`certs/backend-service.crt`](./certs/backend-service.crt)) is presented to the kubequic gateway when it attempts to establish a connection with the backend service once it has routed the request.
Both certificates are signed by the CA, though in practice they would likely be signed by separate CA's (a public one for the gateway cert and a private one for the internal-only backend service).
Below is an example of how the kubequic gateway can be contacted with proper certificate verification in the TLS handshake.

```shell
# Make sure the latest artifacts are on the cluster
$ make ca
$ make backend-tls
$ make kubequic-deploy

# Configure port forwarding to the kubequic gateway
$ make kubequic-port-forward

# Contact the gateway, verifying its certificate using the CA
$ curl --http3-only https://localhost:8443/hello --cacert certs/ca.crt
```

#### Rotations

The example cluster supports a naive CA certificate rotation mechanism.
Before a CA cert is renewed, we copy it and attach both versions - new and old - to the backend-service's TLS policy.
This allows for a period of time where the backend-service's cert has been renewed but it has not yet been picked up by service runtime.
This is common during demonstrations, since the kubelet typically takes ~1 minute to check a secret's status to understand whether it has changed when mounted to a container.
As a result, there is a period of ~1 minute where the backend-service has not picked up the new cert.
`make rotate-tls` will renew the CA certificate and renew all certs against it, as well as pushing the updated certs to the K8s cluster.
