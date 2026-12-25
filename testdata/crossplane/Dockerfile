# Crossplane publishes no CLI image (its core image has no `render`), so wrap the
# official static binary.
FROM alpine:3.25 AS dl
ARG TARGETARCH
ARG CROSSPLANE_VERSION=v2.5.0
RUN wget -qO /crossplane "https://cli.crossplane.io/stable/${CROSSPLANE_VERSION}/bin/linux_${TARGETARCH}/crossplane" && chmod +x /crossplane

FROM gcr.io/distroless/static-debian12
COPY --from=dl /crossplane /usr/local/bin/crossplane
ENTRYPOINT ["crossplane"]
