# syntax=docker/dockerfile:1

FROM golang:1.26-bookworm AS build
WORKDIR /src

# Cache modules first.
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/unsealer ./cmd/unsealer

FROM gcr.io/distroless/static:nonroot
COPY --from=build /out/unsealer /usr/local/bin/unsealer
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/unsealer"]
