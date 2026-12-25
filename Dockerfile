# A digest-pinned official Python base is passed by the release workflow.
ARG BASE_IMAGE=python:3.13-slim-trixie
FROM ${BASE_IMAGE}
ARG SOURCE_REVISION
LABEL org.opencontainers.image.source="https://github.com/sophlaugh/immediate-strategic-security-update" \
      org.opencontainers.image.title="PQC Readiness" \
      org.opencontainers.image.description="Post-quantum cryptographic readiness diagnostics and implementation research toolkit" \
      org.opencontainers.image.version="0.3.0rc1" \
      org.opencontainers.image.revision="${SOURCE_REVISION}"
RUN apt-get update && apt-get install -y --no-install-recommends openssl openssh-client ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 pqc && useradd --uid 10001 --gid 10001 --create-home pqc
ENV PYTHONPATH=/opt/pqc/src PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY src/ /opt/pqc/src/
COPY toolkit/examples/ /opt/pqc/examples/
COPY toolkit/templates/ /opt/pqc/templates/
WORKDIR /home/pqc
USER 10001:10001
ENTRYPOINT ["python", "-m", "pqc_readiness"]
CMD ["--help"]
