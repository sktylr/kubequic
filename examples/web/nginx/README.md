### examples/web/nginx

This directory contains nginx configs for the backend services.
Each service (asset group) uses the same nginx image and config, but the content (i.e. static assets and TLS keys) are mounted using volumes so are expected to be different per-service.
The configs here were largely produced by Dr. Stefan Weber in combination with a number of online tutorials, which are referenced in the config files they influenced.
