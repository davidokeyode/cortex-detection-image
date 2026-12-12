FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS runtime
RUN apk upgrade --no-cache \
    && apk add --no-cache python3 bash lighttpd util-linux-misc \
    && adduser -D -H -u 10001 -s /sbin/nologin cortex-lab
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /opt/cortex-detection-image

FROM runtime AS checked
COPY app/ app/
COPY tests/ tests/
COPY fixtures/ fixtures/
COPY www/ www/
RUN apk add --no-cache build-base \
    && cc -O2 -Wall -Wextra -Werror -fPIE -pie -Wl,-z,relro,-z,now \
       -o fixtures/elf-marker fixtures/elf_marker.c \
    && cp fixtures/elf-marker fixtures/c01_report_ptkutkyuqwertyuiopasdfghjklzxcvbnm1234567890 \
    && python3 -m unittest discover -s tests -v

FROM runtime
ARG REVISION=uncommitted
ARG VERSION=0.1.0-preview.3
LABEL org.opencontainers.image.title="Cortex Detection Image" \
      org.opencontainers.image.description="Unofficial benign Cortex Linux controls. Correlate every run with agent and cloud evidence." \
      org.opencontainers.image.version=$VERSION \
      org.opencontainers.image.revision=$REVISION
COPY --from=checked /opt/cortex-detection-image/app/ app/
COPY --from=checked /opt/cortex-detection-image/fixtures/ fixtures/
COPY --from=checked /opt/cortex-detection-image/www/ www/
COPY README.md ./
COPY docs/ docs/
RUN cp fixtures/shadow.synthetic /etc/shadow \
    && chmod 0600 /etc/shadow \
    && chmod 0555 www/probe.sh www/inert-php.sh www/synthetic-shadow.sh \
       fixtures/elf-marker fixtures/c01_report_ptkutkyuqwertyuiopasdfghjklzxcvbnm1234567890 \
    && printf '%s\n' 'cortex-detection-image' > .image-marker \
    && python3 app/runner.py list
USER 10001:10001
ENTRYPOINT ["python3", "-I", "/opt/cortex-detection-image/app/runner.py"]
