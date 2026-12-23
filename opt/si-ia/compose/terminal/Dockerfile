# Terminal isolé « Open Terminal » pour Open WebUI (étape 69, docs/terminal.md).
# Image construite localement : base Python officielle (TERMINAL_BASE_IMAGE, à figer en @sha256) + outils de base +
# serveur open-terminal (PyPI, projet officiel github.com/open-webui/open-terminal ; version OPEN_TERMINAL_VERSION à figer).
# Choix : pas l'image ghcr.io/open-webui/open-terminal (sudo pour son utilisateur) ; ici l'IA est ROOT DANS le conteneur
# (apt, pip, compilation, capture), sans sudo : le lancement (compose) limite les capacités (CHOWN DAC_OVERRIDE FOWNER
# SETUID SETGID KILL NET_RAW), garde no-new-privileges, seccomp/AppArmor par défaut et n'est jamais privilégié.
ARG BASE_IMAGE=python:3.12-slim
FROM ${BASE_IMAGE}
ARG OPEN_TERMINAL_VERSION=
ARG TERMINAL_UID=30030
# (TERMINAL_UID : conservé pour compatibilité ; le terminal tourne désormais en root DANS le conteneur)
ENV DEBIAN_FRONTEND=noninteractive PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONDONTWRITEBYTECODE=1 \
    LANG=C.UTF-8 TZ=Europe/Paris
# Outils de base (python3 fourni par l'image) + outils « terminal » de docs/outils-complementaires.md ; socat = relais
RUN apt-get update \
 && apt-get install -y --no-install-recommends git curl ca-certificates jq yq less nano vim-tiny procps tree file \
      unzip zip xz-utils ripgrep fd-find fzf bat tmux ncdu httpie socat bash-completion tzdata \
      iputils-ping iproute2 dnsutils netcat-openbsd tcpdump traceroute build-essential \
 && ln -s /usr/bin/fdfind /usr/local/bin/fd && ln -s /usr/bin/batcat /usr/local/bin/bat \
 && rm -rf /var/lib/apt/lists/*
RUN pip install "open-terminal${OPEN_TERMINAL_VERSION:+==${OPEN_TERMINAL_VERSION}}" \
 && command -v open-terminal >/dev/null
# Pas de sudo ; bits setuid retirés (défense en profondeur : rien à gagner pour un processus non root du conteneur)
RUN if command -v sudo; then echo "sudo présent : refusé" >&2; exit 1; fi; \
    find / -xdev -perm /6000 -type f -exec chmod a-s {} + 2>/dev/null; true
# Le relais (même image) tourne en nobody (65534) ; le terminal en root (compose : user "0:0")
WORKDIR /root
EXPOSE 8000
# Jeton : variable OPEN_TERMINAL_API_KEY (fichier root 600 côté hôte), jamais en argument (visible par ps sur l'hôte).
CMD ["open-terminal", "run", "--host", "0.0.0.0", "--port", "8000"]
