# Environnement Python ISOLÉ du « Code Interpreter » d'Open WebUI (étape 64, docs/production.md §4).
# Image officielle Jupyter Docker Stacks figée par empreinte (JUPYTER_IMAGE dans /etc/si-ia/si-ia.env) + bibliothèques
# de production de documents. Construite par l'étape 64. Le conteneur tourne en root DANS le conteneur (apt, pip ;
# capacités réduites, jamais privileged), sans réseau (network_mode: none) ou avec le réseau filtré si-bacs selon
# JUPYTER_INTERNET / JUPYTER_RESEAU_INTERNE (docs/production.md §4.4).
ARG JUPYTER_IMAGE=quay.io/jupyter/scipy-notebook:2026-10-19@sha256:5d35c495b8544caa2b6bcf6634493e6003004a6b6388019533c6dca32c35658e
FROM ${JUPYTER_IMAGE}
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONDONTWRITEBYTECODE=1
COPY requirements.txt /tmp/si-ia-requirements.txt
# pandas, numpy, matplotlib, openpyxl : déjà dans scipy-notebook ; ajout : Word, PowerPoint, PDF (reportlab)
RUN pip install --no-compile -r /tmp/si-ia-requirements.txt \
 && python -c "import pandas, numpy, matplotlib, openpyxl, docx, pptx, reportlab" \
 && pip freeze > /opt/conda/si-ia-pip-freeze.txt
COPY si_ia_config.py /etc/jupyter/si_ia_config.py
# Pas de start.sh (pas de bascule d'utilisateur, pas d'écriture dans /etc/passwd) : tini + serveur Jupyter seul
ENTRYPOINT ["tini", "-g", "--"]
CMD ["jupyter", "server", "--config=/etc/jupyter/si_ia_config.py"]
