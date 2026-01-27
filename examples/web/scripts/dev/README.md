### examples/web/scripts/dev

This directory contains scripts for developing against the cluster defined in this example.
These scripts relate to DNS configurations within this example cluster.
As a pre-requisite, `make kubequic-master-port-forward` should be running.

`chrome.sh`

Running `chrome.sh` configures a development version of Chrome using specific flags to allow the hosts in [`hosts.list`](./hosts.list) to map to the local cluster.
Additionally, we instruct Chrome to always attempt HTTP/3 over QUIC when contacting these addresses.
The trusted CA store is not configured in this script, so upon opening Chrome for the first time, visit [`chrome://certificate-manager/localcerts/usercerts`](chrome://certificate-manager/localcerts/usercerts) to install the CA cert, using [`certs/public/ca.crt`](../../certs/public/ca.crt).
There is no need to install the internal CA certs.

`curl.sh`

This wrapper around cURL configures DNS mapping for the hosts defined in [`hosts.list`](./hosts.list) to map to the local cluster.
By default it only sends requests over HTTP/3.
Regular cURL arguments can be attached after invocation and they will be passed directly to the cURL command invoked within the script.
To correctly validate the certificate presented by the server, use `--cacert`.

```shell
$ ./curl.sh https://whatsapp.com/1/2/3 --cacert ../../certs/public/ca.crt
```

`hosts.list`

This file is a list of hosts managed by the cluster.
It can be re-generated using `make hosts`.
Note that it does not necessarily map directly to the public TLS certificates mounted to the cluster, as some hosts share certs.
