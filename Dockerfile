FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS runtime
RUN apk upgrade --no-cache \
    && apk add --no-cache python3 bash lighttpd \
    && adduser -D -H -u 10001 -s /sbin/nologin cortex-lab
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /opt/cortex-detection-image

FROM runtime AS checked
COPY app/ app/
COPY tests/ tests/
COPY fixtures/ fixtures/
COPY www/ www/
RUN python3 -m unittest discover -s tests -v

FROM runtime
ARG REVISION=uncommitted
LABEL org.opencontainers.image.title="Cortex Detection Image" \
      org.opencontainers.image.description="Unofficial, benign Linux capability simulations. Cortex detection unverified." \
      org.opencontainers.image.version="0.1.0-preview.1" \
      org.opencontainers.image.revision=$REVISION
COPY --from=checked /opt/cortex-detection-image/app/ app/
COPY --from=checked /opt/cortex-detection-image/fixtures/ fixtures/
COPY --from=checked /opt/cortex-detection-image/www/ www/
COPY README.md ./
COPY docs/ docs/
RUN cp fixtures/shadow.synthetic /etc/shadow \
    && chmod 0600 /etc/shadow \
    && chmod 0555 www/probe.sh \
    && printf '%s\n' 'cortex-detection-image' > .image-marker \
    && python3 app/runner.py list
USER 10001:10001
ENTRYPOINT ["python3", "-I", "/opt/cortex-detection-image/app/runner.py"]
