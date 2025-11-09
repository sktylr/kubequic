FROM golang:1.25.4 AS builder

WORKDIR /app

COPY go.mod go.sum ./

RUN go mod download

COPY main.go .

RUN go build -o backend-service main.go

FROM debian:bookworm-slim

WORKDIR /app

COPY --from=builder /app/backend-service .

EXPOSE 8443

CMD ["./backend-service"]
