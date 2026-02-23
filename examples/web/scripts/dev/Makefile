.PHONY: hosts

hosts:
	@{ \
		find ../../k8s -mindepth 1 -maxdepth 1 -type d \
			-not -name assets -not -name routing \
			-exec basename {} \; \
		| sed 's/-service$$//' | sed 's/-/./g'; \
		find ../../assets -mindepth 1 -maxdepth 1 -type d \
			-exec basename {} \; ; \
	} | sort -u > hosts.list
	@echo "generated hosts.list"
