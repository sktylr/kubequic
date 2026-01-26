### examples/web/docker

This directory contains docker-related content for this example Kubernetes cluster.
The [NGINX Dockerfile](Dockerfile.nginx) is based on [mcabre/nginx-http3](https://hub.docker.com/r/macbre/nginx-http3), with minor modifications by Dr. Stefan Weber to support additional networking telemetry tools, such as tcpdump.
It was further modified for this example to remove certain dependencies, such as NJS.
