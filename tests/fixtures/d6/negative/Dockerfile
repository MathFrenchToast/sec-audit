FROM node:20-alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef AS builder
RUN curl -fsSL https://example.invalid/tool.tar.gz -o /tmp/tool.tar.gz && sha256sum -c /tmp/checksums.txt
FROM scratch
COPY --from=builder /app /app
