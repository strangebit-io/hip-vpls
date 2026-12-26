FROM debian:bookworm-slim

COPY deploy.sh /opt/hip-vpls/deploy.sh
RUN bash /opt/hip-vpls/deploy.sh --install && rm -rf /var/lib/apt/lists/*

ENV HIP_VPLS_MODE=threads \
    HIP_VPLS_LOG_LEVEL=INFO \
    PATH="/opt/hip-vpls-venv/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1
WORKDIR /lab
ENTRYPOINT ["bash", "/opt/hip-vpls/deploy.sh", "--docker"]
