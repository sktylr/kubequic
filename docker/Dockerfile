ARG GO_VERSION=1.25.4

FROM golang:${GO_VERSION} AS builder

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o kubequic ./cmd/kubequic/main.go

FROM gcr.io/distroless/base-debian11

WORKDIR /app

COPY --from=builder /app/kubequic .

EXPOSE 8443

USER 1000:1000

ENTRYPOINT ["./kubequic"]
