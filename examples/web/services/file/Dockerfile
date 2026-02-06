FROM golang:1.25.4 AS builder

WORKDIR /app

COPY go.mod go.sum ./

RUN go mod download

COPY main.go .

RUN go build -o file-service main.go

FROM debian:bookworm-slim

WORKDIR /app

COPY --from=builder /app/file-service .

EXPOSE 8443
EXPOSE 8080

ENTRYPOINT ["./file-service"]
