.PHONY: image-build container-run lint clean

CONTAINER_NAME := kubequic
IMAGE_NAME := "$(CONTAINER_NAME):latest"
PORT := 8443

image-build:
	docker build -t $(IMAGE_NAME) . -f docker/Dockerfile

container-run:
	docker run --name $(CONTAINER_NAME) -p "$(PORT):$(PORT)/udp" $(IMAGE_NAME)

lint:
	golangci-lint run --timeout=5m

clean:
	docker rm -f $(CONTAINER_NAME) || true
    docker images -q $(IMAGE_NAME) | xargs -r docker rmi -f
