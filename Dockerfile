# syntax=docker/dockerfile:1

FROM golang:1.25-alpine AS build

WORKDIR /src

# Cache dependencies independently of the source tree.
COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG VERSION=dev
ARG COMMIT=none
ARG DATE=unknown

RUN CGO_ENABLED=0 GOOS=linux go build \
      -trimpath \
      -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${DATE}" \
      -o /out/openbao-plugin-kms-yc \
      ./cmd/openbao-plugin-kms-yc

FROM alpine:3.22

RUN apk add --no-cache ca-certificates && update-ca-certificates

COPY --from=build /out/openbao-plugin-kms-yc /openbao-plugin-kms-yc

# The image is used in two ways:
#   * as an OCI plugin image or init container that installs the binary with
#     `-install /openbao/plugins` (needs write access to that directory), and
#   * as a directly executed plugin (runs as the OpenBao child process user).
# No USER is set so the init-container pattern can write into root-owned
# emptyDir volumes; the process itself needs no privileges.
ENTRYPOINT ["/openbao-plugin-kms-yc"]
