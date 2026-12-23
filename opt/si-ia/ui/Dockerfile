# Interface de gestion de la station IA (si-ia-gestion). Construite localement par l'étape 75.
# Image de base figeable : UI_BASE_IMAGE dans /etc/si-ia/si-ia.env (ex. python:3.12-slim@sha256:…).
ARG BASE_IMAGE=python:3.12-slim
FROM ${BASE_IMAGE}
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-compile -r requirements.txt
COPY app.py ./
COPY templates ./templates
COPY static ./static
# L'utilisateur réel (compte de la station, groupe si-ia) est imposé par le compose ; à défaut : nobody
USER 65534:65534
CMD ["sh", "-c", "exec python -m uvicorn app:app --host \"${UI_BIND:-127.0.0.1}\" --port \"${UI_PORT:-8090}\" --no-server-header --limit-concurrency 32 --timeout-keep-alive 5"]
