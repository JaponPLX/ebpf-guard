# Punto de partida para empaquetar ebpf-guard. Construir desde la raiz del proyecto:
#   docker build -f deploy/Dockerfile -t ebpf-guard:1.0.0 .
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 python3-pip python3-yaml python3-psutil python3-rich \
        python3-bpfcc bpfcc-tools ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md ./
COPY ebpf_guard ./ebpf_guard
RUN pip install --no-cache-dir --break-system-packages --no-deps .

# Datos persistentes (base SQLite, alertas, politica y usuarios) en un volumen
ENV PYTHONUNBUFFERED=1
VOLUME /data
EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/', timeout=3)" || exit 1

ENTRYPOINT ["python3", "-m", "ebpf_guard"]
CMD ["ui", "--host", "0.0.0.0", "--port", "8765", "--mode", "procmon", \
     "--db", "/data/ebpf_guard.db", "--log", "/data/alerts.jsonl", \
     "--policy", "/data/policy.yaml", "--users", "/data/users.yaml"]
