FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# ca-certificates — для TLS к узлам, curl — чтобы скачать ядро sing-box ниже.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Ядро sing-box (Linux, под архитектуру образа) — им проверяются узлы через
# настоящий прокси-запрос. Локальный бинарь в tools/ собран под macOS и в образ
# не попадает (см. .dockerignore), поэтому ставим актуальный релиз с GitHub.
RUN set -eux; \
    arch="$(dpkg --print-architecture)"; \
    ver="$(curl -fsSIL -o /dev/null -w '%{url_effective}' https://github.com/SagerNet/sing-box/releases/latest | sed 's#.*/tag/v##')"; \
    curl -fsSL "https://github.com/SagerNet/sing-box/releases/download/v${ver}/sing-box-${ver}-linux-${arch}.tar.gz" -o /tmp/sing-box.tar.gz; \
    tar -xzf /tmp/sing-box.tar.gz -C /tmp; \
    find /tmp -type f -name sing-box -exec mv {} /usr/local/bin/sing-box \; ; \
    chmod +x /usr/local/bin/sing-box; \
    rm -rf /tmp/sing-box.tar.gz /tmp/sing-box-*; \
    sing-box version

COPY . .

CMD ["python", "bot.py"]
