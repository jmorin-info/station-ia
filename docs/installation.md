# Installation

Il n'existe pas d'installateur unique : la station d'origine a été construite par étapes. Ce guide décrit une
démarche générique pour reconstruire un ensemble fonctionnel à partir de ce dépôt. Il suppose une bonne pratique de
Linux, systemd et Docker. Relire chaque fichier avant de le copier : le code date de la station d'origine et peut
citer des chemins absents d'ici.

## 1. Système

- Ubuntu récent, accès root, Docker et le greffon Compose, Python 3.12 ou plus, `git`, `jq`.
- Pilote graphique et Ollama installés et fonctionnels (`ollama run` d'un petit modèle).
- Comptes système :

```bash
sudo groupadd --system si-ia
sudo useradd --system --gid si-ia --home-dir /var/lib/si-ia --shell /usr/sbin/nologin si-ia
sudo useradd --system --gid si-ia --home-dir /var/lib/si-agent --shell /usr/sbin/nologin si-agent
sudo useradd --system --gid si-ia --home-dir /var/lib/si-connecteurs --shell /usr/sbin/nologin si-connecteurs
sudo install -d -o root -g si-ia -m 0750 /opt/si-ia /etc/si-ia /var/lib/si-ia
```

Créer aussi la racine de la base de connaissances (le code d'origine utilise `/srv/si-kb`) avec ses sous-dossiers
documentaires.

## 2. Code

Copier l'arborescence du dépôt aux mêmes emplacements (`opt/` vers `/opt/`, `usr/` vers `/usr/`, `etc/systemd/`
vers `/etc/systemd/`), puis créer les environnements virtuels :

```bash
python3 -m venv /opt/si-ia/venv
/opt/si-ia/venv/bin/pip install -r /opt/si-ia/kb/requirements.txt -r /opt/si-ia/kb/requirements-docs.txt
python3 -m venv /opt/si-ia/venv-router
/opt/si-ia/venv-router/bin/pip install 'litellm[proxy]'
```

D'autres environnements sont cités par les unités (`venv-mcpo`, `venv-pont`, `venv-rerank`…) : les créer selon les
unités que l'on active.

## 3. Configuration

Chaque fichier `etc/si-ia/**/*.example` est un modèle sans valeur secrète. Pour chacun :

```bash
sudo cp /etc/si-ia/si-ia.env.example /etc/si-ia/si-ia.env
sudo chown root:si-ia /etc/si-ia/si-ia.env && sudo chmod 0640 /etc/si-ia/si-ia.env
```

Points à adapter en priorité :

- `si-ia.env` : modèles des alias, ports, politique de routage, budget cloud ;
- `agent/politique.yaml`, `agent/n4.yaml` : niveaux, criticités, validateurs, TOTP, catalogue N4 ;
- `connecteurs/*.yaml` et `connecteurs/*.json` : URL des équipements, réseaux autorisés, comptes en lecture seule ;
- `router/regles.yaml` : règles du garde-fou cloud ;
- `mcpo/config.json`, `pont/mcp.json` : serveurs d'outils publiés à Open WebUI et au pont Claude.

Les secrets ne vont jamais dans ces fichiers : jetons en fichiers `0600` lus par `LoadCredential=`, secrets d'API des
équipements chiffrés par `systemd-creds` (`si-secret-importer`, `si-connecteurs secret <cible>`), clé d'API cloud
dans un coffre. Déclarer chaque secret à l'expurgation (`si-secret add`) pour qu'il soit masqué dans les sorties.

## 4. Conteneurs

Dans `/opt/si-ia/compose/`, démarrer d'abord le socle puis les modules utiles :

```bash
cd /opt/si-ia/compose
docker compose -f docker-compose.yml up -d            # Open WebUI, Qdrant
docker compose -f docker-compose.web.yml up -d        # SearXNG
docker compose -f docker-compose.team.yml up -d       # interface de gestion
docker compose -f docker-compose.supervision.yml up -d
```

Les fichiers `*.bacs.yml`, `docker-compose.terminal.yml` et `docker-compose.jupyter.yml` créent des bacs à sable
sur un réseau filtré par `si-bacs` ; Gitea, n8n et la voix sont optionnels.

## 5. Services

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now si-router si-agent si-connecteurs si-team-api si-mcpo si-web-passerelle
sudo systemctl enable --now si-ingest.timer si-drift.timer si-sante.timer
```

Activer ensuite les autres minuteurs au besoin (voir [exploitation](exploitation.md)). Les minuteurs de
planification (`si-planif-*`) et le superviseur sont livrés désactivés sur la station d'origine.

## 6. Clients

- **Claude Code / Codex** : déclarer les serveurs MCP voulus, par exemple `si-local` → `/usr/local/bin/si-mcp`,
  `si-graph` → `/usr/local/bin/si-mcp-graph`, `si-agent` → `/usr/local/bin/si-mcp-agent`. Ces lanceurs démarrent
  l'instance `claude` (restreinte) par défaut.
- **Open WebUI** : ajouter `si-mcpo` (`http://127.0.0.1:8097`) comme serveur d'outils, importer les fonctions et
  outils de `openwebui/`, et pointer la connexion OpenAI vers `si-router` (`http://127.0.0.1:4000/v1`).

## 7. Contrôles

```bash
si-team verifier                 # YAML, Ollama, modèles, Qdrant, recherche, droits
si-agent selftest                # politique, jetons, journal
/opt/si-ia/venv/bin/python -m pytest /opt/si-ia/kb/tests
```

Avant d'ouvrir l'agent à l'écriture : vérifier que les jetons des modèles ne permettent pas de valider, que le TOTP
est demandé pour les criticités hautes et que le fichier d'arrêt d'urgence fonctionne (`sudo si-agent arret`).
