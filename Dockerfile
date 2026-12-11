FROM python:3.13.18-slim-trixie@sha256:e123d49d13f666b842ae2b925bf30703910481c67c89edc0a6b42e09d2b2168d AS checked
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /opt/cortex-detection-image
COPY app/ app/
COPY tests/ tests/
COPY fixtures/ fixtures/
COPY www/ www/
RUN python -m unittest discover -s tests -v

FROM python:3.13.18-slim-trixie@sha256:e123d49d13f666b842ae2b925bf30703910481c67c89edc0a6b42e09d2b2168d
ARG REVISION=uncommitted
LABEL org.opencontainers.image.title="Cortex Detection Image" \
      org.opencontainers.image.description="Unofficial, benign Linux capability simulations. Cortex detection unverified." \
      org.opencontainers.image.version="0.1.0-preview.1" \
      org.opencontainers.image.revision=$REVISION
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update \
    && apt-get install --no-install-recommends -y lighttpd bash \
    && rm -r /var/lib/apt/lists \
    && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin cortex-lab
WORKDIR /opt/cortex-detection-image
COPY --from=checked /opt/cortex-detection-image/app/ app/
COPY --from=checked /opt/cortex-detection-image/fixtures/ fixtures/
COPY --from=checked /opt/cortex-detection-image/www/ www/
COPY README.md ./
COPY docs/ docs/
RUN cp fixtures/shadow.synthetic /etc/shadow \
    && chmod 0600 /etc/shadow \
    && chmod 0555 www/probe.sh \
    && printf '%s\n' 'cortex-detection-image' > .image-marker \
    && python app/runner.py list
USER 10001:10001
ENTRYPOINT ["python", "-I", "/opt/cortex-detection-image/app/runner.py"]
