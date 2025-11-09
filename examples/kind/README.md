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
