### examples/web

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
# Create the kind cluster
$ make cluster-up

# Apply Gateway API CRD's
$ make apply-crd

# Configure static assets
$ make assets

# Setup TLS
$ make ca
$ make public-tls

# Deploy services
$ make deploy

# Enable port forwarding on the gateway entrypoint
## This will open up a listener on 8443/UDP that will forward
## packets to the internal gateway
$ make kubequic-port-forward
## This will open up a listener on 443/UDP that will forward
## packets to the internal gateway and requires sudo privileges
$ make kubequic-master-port-forward
```

### DNS

The cluster is not intended to be accessed using the `localhost` (or equivalent) hostname directly.
Instead, it is intended to act as the hostname(s) whose assets it is serving.
See [`scripts/dev`](./scripts/dev/README.md) for some useful scripts to enable testing, specifically with respect to DNS resolution.
