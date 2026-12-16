# Static, stdlib-only binary on scratch: no shell, no package manager, non-root.
# The pinned compiler supplies the standard library shipped in the binary.
# Go 1.26.12 fixes CVE-2026-97044, -97047, -97048, -97049 and -97053, which the
# image gate reports on 1.26.11.
FROM --platform=${BUILDPLATFORM} golang:1.26.12-alpine@sha256:d34389256c71ba781b9caf896befc399bc5327885fe91de8d3edf449a6c04b2c AS builder
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod ./
COPY main.go ./
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/ip-anonymizer .

FROM scratch
COPY --from=builder /out/ip-anonymizer /ip-anonymizer
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/ip-anonymizer"]
