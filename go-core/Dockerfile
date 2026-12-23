FROM golang:1.22-alpine AS builder

WORKDIR /src/go-core
COPY go-core/go.mod go-core/go.sum ./
RUN go mod download

COPY go-core/ ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/ops-daemon ./cmd/ops-daemon

FROM alpine:3.20
RUN adduser -D -H -s /sbin/nologin opspilot
WORKDIR /app
COPY --from=builder /out/ops-daemon /app/ops-daemon
USER opspilot

EXPOSE 50051
ENTRYPOINT ["/app/ops-daemon", "-port", "50051"]
