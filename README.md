## kubequic

kubequic is an end-to-end [HTTP/3](https://rfc-editor.org/rfc/rfc9114.html) implementation of the [Gateway API](https://gateway-api.sigs.k8s.io/) developed as parts of my Master's degree which investigated the performance of HTTP/3 in the context of upstream routing within Kubernetes.

### Supported Features

kubequic supports the following Gateway API resources:
- [`GatewayClass`](https://gateway-api.sigs.k8s.io/api-types/gatewayclass/). Use `"github.com/sktylr/kubequic-controller"` as the controller name.
- [`Gateway`](https://gateway-api.sigs.k8s.io/api-types/gateway/). Multiple Gateway objects can be created, though they are combined for runtime configuration. Each listener across all Gateways must have a unique host name. mTLS between the entry point and upstream services is supported using [experimental CRDs](https://gateway-api.sigs.k8s.io/reference/spec/#gatewaybackendtls)
- [`HTTPRoute`](https://gateway-api.sigs.k8s.io/api-types/httproute/). Only path- and host-based matching is supported.
- [`BackendTLSPolicy`](https://gateway-api.sigs.k8s.io/api-types/backendtlspolicy/). This is mandatory for kubequic, otherwise upstream connections to services will be aborted.

### Getting Started

A Makefile is supplied with appropriate targets to make working with kubequic easier.

```shell
## Building
### This target builds the latest version of the Docker image.
make image-build

## Testing
### This target runs all unit tests
make unit-test

### This target generates a coverage report and outputs it to stdout
make coverage

### This target generates a HTML coverage report for interactive browsing
make coverage-report

## Linting
### This target lints the project using https://golangci-lint.run/
make lint

### This target attempts to fix linting issues
make lint-fix

## Containers
### kubequic can be run as a container on its own for simple testing
make container-run

### This target tears down the container created using make container-run
make container-clean

### This target removes all Docker-related assets for kubequic
make clean
```

Simple Kubernetes manifests are provided in [`k8s`](./k8s/), which provides the necessary Service and Deployment resources alongside access control etc. to install kubequic to a cluster.
The Docker image is not yet published to Docker Hub, so would need to be made available to a registry used by the relevant Kubernetes environment.

### Examples

Check out [`examples`](./examples) for mock projects using kubequic.
