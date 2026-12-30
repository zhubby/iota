# Build context contains only the statically linked Linux binary.
ARG BASE=alpine:3.23
FROM ${BASE} AS tools
FROM scratch
COPY --from=tools /bin/busybox /bin/busybox
COPY --from=tools /lib/ld-musl-*.so.1 /lib/
COPY --from=tools /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --chmod=0555 iota /bin/iota
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s --retries=3 CMD ["/bin/busybox","wget","-q","-O","/dev/null","http://127.0.0.1:8080/healthz"]
ENTRYPOINT ["/bin/busybox","sh","-ec","read -r IOTA_ADMIN_TOKEN < /run/secrets/admin && read -r IOTA_DUTY_TOKEN < /run/secrets/duty && export IOTA_ADMIN_TOKEN IOTA_DUTY_TOKEN && exec /bin/iota serve --config /etc/iota/site.toml"]
