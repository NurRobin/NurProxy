# Pinned by version and index digest. Bump both together.
FROM alpine:3.23.8@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2
RUN apk add --no-cache ca-certificates
COPY nurproxy /usr/local/bin/nurproxy
EXPOSE 8080
VOLUME /data
ENTRYPOINT ["nurproxy"]
CMD ["--data-dir", "/data", "--port", "8080"]
