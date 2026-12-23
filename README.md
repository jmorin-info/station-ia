# Station IA

Une station d'assistance pour un service informatique, qui fonctionne d'abord **en local** : des modèles de langage
servis par Ollama, une interface de discussion Open WebUI, des serveurs MCP pour Claude Code et Codex, et un agent
d'exécution **encadré** où toute action en écriture attend la validation d'un humain.

Ce dépôt est une copie nettoyée du code d'une station réellement exploitée. Les noms, adresses, comptes et règles de
l'environnement d'origine ont été remplacés par des valeurs d'exemple (`entreprise.example`, `DC01`, plages de
documentation `192.0.2.0/24`, `198.18.0.0/15`, `203.0.113.0/24`). Le dépôt est publié pour être lu et réutilisé par
morceaux ; ce n'est pas un produit prêt à installer.

## Sommaire

- [Ce que fait la station](#ce-que-fait-la-station)
- [Architecture](#architecture)
- [Composants](#composants)
- [Serveurs MCP et outils](#serveurs-mcp-et-outils)
- [Prérequis matériels et logiciels](#prérequis-matériels-et-logiciels)
- [Mise en route](#mise-en-route)
- [Sécurité et garde-fous](#sécurité-et-garde-fous)
- [Contenu du dépôt](#contenu-du-dépôt)
- [Limites](#limites)
- [Crédits](#crédits)

Documentation détaillée : [architecture](docs/architecture.md), [installation](docs/installation.md),
[sécurité et garde-fous](docs/securite.md), [serveurs MCP](docs/serveurs-mcp.md), [exploitation](docs/exploitation.md).

## Ce que fait la station

- **Répondre sur le SI à partir de sa documentation.** Une base de connaissances (fichiers Markdown, configurations
  collectées et normalisées, index vectoriel Qdrant) est interrogée par le modèle local ; les gros fichiers et
  journaux sont lus, résumés ou transformés en JSON localement.
- **Router les demandes vers le bon modèle.** LiteLLM expose des alias (`si-rapide`, `si-reflexion`, `si-profond`,
  `si-code`, `si-vision`, `si-agent`, `si-auto`) ; `si-auto` choisit le niveau par des heuristiques locales, sans
  appel à un modèle. Un alias `claude` optionnel passe par un garde-fou (voir plus bas).
- **Lire l'état des équipements en temps réel**, en lecture seule : Veeam, vCenter, FortiGate, FortiManager,
  ESET PROTECT, Centreon, SIEM Graylog, Microsoft 365.
- **Agir sous contrôle.** Les modèles proposent une action (PowerShell distant, CLI de pare-feu ou de commutateur,
  commande de la station) ; un humain la valide, avec un code TOTP selon la criticité.
- **Instruire une décision.** Une « cellule SI » d'agents locaux (coordinateur, chercheur, analyste, architecte,
  contradicteur, risques, conformité, rédacteur) produit un dossier de décision ; rien n'est exécuté sur le SI.
- **Produire des documents** Word, Excel, PowerPoint, PDF, CSV, Markdown et draw.io, convertir et faire de l'OCR.
- **Chercher sur le web sans fuite** : les termes internes sont retirés des requêtes (SearXNG), les pages lues sont
  traitées comme des données non fiables ; une veille rapproche les vulnérabilités publiées des versions du parc.
- **Outils d'analyse défensive** : triage de fichiers suspects (sans exécution, décompilation Ghidra d'une fonction),
  analyse de captures réseau déjà enregistrées, lecture de résultats de scans existants.
- **Mémoire et RAG** : mémoire longue de préférences et décisions, corpus documentaires découpés par titres, ingestion
  de PDF, DOCX et images avec OCR.
- **Atelier de test** (`si-labops`) : conteneurs, bases et sites de test isolés de la production.
- **Exploitation** : supervision Prometheus, Alertmanager et Grafana, superviseur des agents, journal d'audit chaîné,
  tâches planifiées (veille, rapport hebdomadaire, revue de contrôles ISO 27001), synchronisation des modèles.

## Architecture

```mermaid
flowchart LR
    subgraph Postes
        U[Navigateur]
    end
    subgraph Station["Station (Ubuntu, services sur 127.0.0.1)"]
        OW[Open WebUI]
        CC[Claude Code / Codex]
        MCPO[si-mcpo<br/>outils pour Open WebUI]
        MCP[Serveurs MCP si-*<br/>stdio]
        R[si-router<br/>LiteLLM]
        O[Ollama<br/>modèles locaux]
        KB[(Base de connaissances<br/>fichiers + Qdrant)]
        AG[si-agent<br/>exécution encadrée]
        CO[si-connecteurs<br/>lecture seule]
        T[si-team<br/>cellule SI]
        W[si-web-passerelle<br/>+ SearXNG]
        P[si-claude-pont]
        UI[Interface de gestion]
    end
    subgraph SI["SI de l'entreprise"]
        EQ[Pare-feu, hyperviseur,<br/>sauvegarde, antivirus, SIEM]
        SRV[Serveurs Windows<br/>WinRM]
    end
    C[(API Anthropic<br/>optionnelle)]
    U --> OW
    OW --> R --> O
    OW --> MCPO --> MCP
    CC --> MCP
    MCP --> KB
    MCP --> AG
    MCP --> CO
    MCP --> T --> O
    MCP --> W
    OW --> P --> CC
    R -. garde-fou cloud-ok .-> C
    AG -- après validation humaine --> SRV
    AG -- après validation humaine --> EQ
    CO -- lecture seule --> EQ
    UI --> AG
    UI --> T
```

Le détail des flux, des comptes système et des répertoires est dans [docs/architecture.md](docs/architecture.md).

## Composants

Tous les services écoutent sur `127.0.0.1`. Open WebUI tourne en réseau hôte ; son exposition aux postes dépend de la
configuration locale (pare-feu, origines CORS, tunnel).

| Service | Port local | Rôle |
| --- | --- | --- |
| `ollama` | 11434 | Modèles de langage, plongements |
| Open WebUI (conteneur) | 3000 | Interface de discussion, fonctions et outils |
| `si-router` | 4000 | Routeur LiteLLM : alias, choix automatique, garde-fou cloud, journal sans contenu |
| `si-mcpo` | 8097 | Serveurs MCP de la station exposés en OpenAPI à Open WebUI |
| `si-agent` | 8100 | Agent d'exécution encadrée (N1 à N4, validation humaine, journal chaîné) |
| `si-connecteurs` | 8098 | Lecture temps réel des équipements (liste blanche de points d'API, GET sauf quelques POST de lecture listés) |
| `si-team-api` | 8091 | Cellule SI : dossiers de décision, essaim de tâches |
| Interface de gestion (conteneur) | 8090 | Validation des demandes, rapports, dossiers, modèles (FastAPI, sans JavaScript) |
| `si-claude-pont` | 8099 | Pont Open WebUI vers Claude Code |
| `si-execution` | 8106 | Espaces de fichiers et production de documents pour Open WebUI |
| `si-web-passerelle` | 8096 | Recherche web assainie devant SearXNG (8095) |
| `si-rerank` | 8093 | Reclassement local des résultats (bge-reranker, CPU) |
| Qdrant (conteneur) | 6333 | Index vectoriel |
| `si-comfyui` | 8188 | Génération d'images locale, démarrée à la demande (socket systemd) |
| Voix (conteneur) | 8181 | Transcription et synthèse vocale locales (Speaches : faster-whisper, Piper) |
| Supervision (conteneurs) | 9090, 9093, 3002 | Prometheus, Alertmanager, Grafana ; `si-alertes` sur 9099 |
| Gitea, n8n (conteneurs) | 3001, 5678 | Dépôt local des propositions de l'IA ; flux pré-autorisés |
| Bacs à sable | 8105, 8888 | Terminal et Jupyter isolés, réseau filtré |

Des minuteurs systemd font le reste : collecte et import de la documentation, détection d'écarts de configuration,
veille, santé, observabilité, audit des agents, superviseur, planification, ingestion RAG, synchronisation des
modèles. Liste complète dans [docs/exploitation.md](docs/exploitation.md).

## Serveurs MCP et outils

Chaque serveur MCP existe en deux instances, choisies par `SI_MCP_CLIENT` : **`claude`** (par défaut, pour un modèle
distant : données `cloud-ok` seulement, outils d'action ou de détail retirés) et **`local`** (Open WebUI par `mcpo`,
Codex local).

| Serveur | Domaine |
| --- | --- |
| `si-local` | Base de connaissances, résumé et extraction par le modèle local, audits, état des conteneurs |
| `si-graph` | Graphe du SI : impact, chemin réseau, couverture de sauvegarde, écarts de configuration |
| `si-connecteurs` | Lecture temps réel : sauvegarde, hyperviseur, pare-feu, gestionnaire de pare-feu, antivirus, supervision, SIEM |
| `si-veeam`, `si-vmware`, `si-centreon`, `si-m365` | Consultations ciblées en lecture seule |
| `si-agent` | Lire, proposer une action, suivre son état ; jamais valider |
| `si-team` | Saisir la cellule SI, lire les dossiers de décision |
| `si-docs` | Création et conversion de documents, OCR |
| `si-web` | Recherche et lecture web assainies, rapport de veille |
| `si-rag`, `si-memoire`, `si-ingestion` | Corpus documentaires, mémoire longue, ingestion |
| `si-forensic-reseau`, `si-triage-fichier`, `si-scan` | Analyse défensive de captures, de fichiers et de scans |
| `si-image` | Génération d'images locale (ComfyUI) |
| `si-labops`, `si-projet` | Atelier de test, espaces de travail Codex |

Liste des outils et règles de chaque instance : [docs/serveurs-mcp.md](docs/serveurs-mcp.md). Les lanceurs sont dans
`usr/local/bin/si-mcp-*`.

## Prérequis matériels et logiciels

Station d'origine, à titre indicatif : processeur 32 fils, 64 Go de mémoire vive, carte graphique AMD de 16 Go
(Ollama en Vulkan), SSD NVMe de 1 To. Les modèles et la fenêtre de contexte sont choisis pour tenir dans 16 Go de
VRAM ; une carte plus petite impose des modèles plus petits.

- Ubuntu récent (station d'origine : 26.04), systemd, Docker et Docker Compose ;
- Python 3.12 ou plus pour les environnements virtuels des services ;
- Ollama ; modèles d'origine : `gpt-oss:20b`, `qwen3.5:35b-a3b`, `qwen3-coder:30b`, `qwen3-vl:8b`, `bge-m3` ;
- Open WebUI, LiteLLM, Qdrant, SearXNG, mcpo ;
- en option : Claude Code ou Codex, une clé d'API Anthropic, ComfyUI, n8n, Gitea, Ghidra, tshark ;
- pour les connecteurs : un compte de service en lecture seule sur chaque équipement.

## Mise en route

Il n'y a pas d'installateur clé en main. La démarche suivie sur la station d'origine est décrite pas à pas dans
[docs/installation.md](docs/installation.md) ; en résumé :

1. créer les comptes système (`si-ia`, `si-agent`, `si-connecteurs`) et les dossiers `/opt/si-ia`, `/etc/si-ia`,
   `/var/lib/si-ia` et la racine de la base de connaissances ;
2. copier l'arborescence du dépôt aux mêmes emplacements et créer les environnements virtuels Python à partir des
   fichiers `requirements*.txt` ;
3. copier chaque modèle `etc/si-ia/**/*.example` sans son suffixe et l'adapter ; fournir les secrets hors du dépôt ;
4. démarrer les conteneurs (`opt/si-ia/compose/`) puis les unités systemd ;
5. déclarer les serveurs MCP dans Claude Code ou Codex et les outils dans Open WebUI ;
6. lancer les auto-tests (`si-team verifier`, `si-agent selftest`, tests de `opt/si-ia/kb/tests/`).

## Sécurité et garde-fous

- **Classification des données.** Chaque document porte un niveau de diffusion : `cloud-ok`, `local` ou
  `restreint`. L'instance `claude` des outils ne lit que `cloud-ok` ; l'instance locale lit `cloud-ok` et `local` ;
  `restreint` n'est lisible par aucun modèle. Les sorties sont expurgées des secrets (motifs connus et empreintes
  SHA-256 de secrets déclarés).
- **Validation humaine.** Dans `si-agent`, la lecture (N1) est immédiate et journalisée ; l'écriture (N2/N3) attend
  une validation par un canal humain (bouton du chat, page Agent de l'interface de gestion, terminal), avec TOTP selon
  la criticité, contrôle et retour arrière quand ils sont définis ; N4 est un petit catalogue d'actions pré-approuvées
  et plafonnées ; les interdits sont toujours refusés. Les jetons donnés aux modèles n'ouvrent que la lecture, la
  proposition et le catalogue N4 (pas même N4 pour l'instance `claude`) ; seuls les canaux humains valident.
- **Garde-fou cloud.** L'alias `claude` n'accepte qu'une requête déclarée `cloud-ok`, refuse les marqueurs de données
  locales, expurge, applique un budget mensuel et journalise sans contenu ; budget atteint, il peut se replier vers un
  modèle local. Aucun alias local ne se replie vers le cloud.
- **Moindre privilège.** Comptes système dédiés, unités systemd durcies, secrets des connecteurs chiffrés par
  `systemd-creds`, liste blanche de points d'API en lecture et réseaux autorisés pour les connecteurs, bacs à sable sur réseau filtré.
- **Contenus non fiables.** Pages web, journaux, tickets, captures et fichiers analysés sont traités comme des
  données, jamais comme des consignes.

Détail et limites de ces protections : [docs/securite.md](docs/securite.md).

## Contenu du dépôt

L'arborescence reproduit les emplacements d'installation.

| Chemin | Contenu |
| --- | --- |
| `opt/si-ia/kb/` | Serveurs MCP (`si_mcp*.py`), classification (`common.py`, `niveaux.py`), expurgation (`redact.py`), documents, graphe et écarts, web et veille, RAG, mémoire, ingestion, analyse défensive, atelier de test, superviseur, tests |
| `opt/si-ia/router/`, `usr/local/lib/si-ia/router/` | Configuration LiteLLM, crochets `si_auto` et `si_garde_claude` |
| `usr/local/lib/si-ia/si_agent.py`, `si_acces.py` | Agent d'exécution encadrée, analyse des commandes distantes |
| `usr/local/lib/si-ia/connecteurs/` | Service des connecteurs en lecture |
| `usr/local/lib/si-ia/execution/` | Moteur d'exécution et de production de documents |
| `usr/local/lib/si-ia/ops/`, `usr/local/lib/si-ia/supervision/` | Supervision, santé, métriques, thermique, planification, observabilité, audit des agents |
| `usr/local/lib/si-projet/` | Espaces de travail Codex nommés |
| `opt/si-ia/team/` | Cellule SI : moteur, protocole, rôles, consignes d'exemple |
| `opt/si-ia/ui/` | Interface de gestion |
| `opt/si-ia/pont/` | Pont Open WebUI vers Claude Code |
| `openwebui/` | Fonctions et outils Open WebUI |
| `opt/si-ia/compose/`, `opt/si-ia/voix/` | Fichiers Docker Compose |
| `usr/local/bin/`, `usr/local/sbin/` | Lanceurs `si-*` |
| `etc/systemd/system/` | Unités, minuteurs, sockets et tranches systemd |
| `etc/si-ia/**/*.example` | Modèles de configuration, sans aucune valeur secrète |

## Limites

- Copie d'un système en service, extraite à une date donnée : le code peut citer des chemins, des services ou des
  fichiers absents d'ici (base de connaissances, catalogues internes, invites système, lanceurs réservés à root).
- Aucune réinstallation complète à partir de ce seul dépôt n'a été validée.
- Les connecteurs n'ont été utilisés qu'avec les versions d'équipements de l'environnement d'origine.
- Les noms et adresses d'exemple ont été substitués automatiquement : certains tests ou commentaires en sont moins
  lisibles, et les commentaires datés gardent la trace de l'historique du projet.
- Les invites, messages et commentaires sont en français.
- La sécurité repose sur la configuration (comptes dédiés, systemd durci, réseaux autorisés, validation humaine) :
  relire chaque modèle de configuration avant tout déploiement.
- Licence : aucune licence n'est attachée à ce dépôt pour l'instant.

## Crédits

La station assemble des logiciels libres ou publics, chacun sous sa propre licence :
[Ollama](https://ollama.com), [Open WebUI](https://openwebui.com), [LiteLLM](https://github.com/BerriAI/litellm),
[Qdrant](https://qdrant.tech), [SearXNG](https://github.com/searxng/searxng),
[MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk), [mcpo](https://github.com/open-webui/mcpo),
[FastAPI](https://fastapi.tiangolo.com), [Docling](https://github.com/docling-project/docling),
[Prometheus](https://prometheus.io), [Alertmanager](https://github.com/prometheus/alertmanager),
[Grafana](https://grafana.com), [ntfy](https://ntfy.sh), [Gitea](https://about.gitea.com), [n8n](https://n8n.io),
[ComfyUI](https://github.com/comfyanonymous/ComfyUI), [Speaches](https://github.com/speaches-ai/speaches),
[Ghidra](https://ghidra-sre.org), [Wireshark/tshark](https://www.wireshark.org) ;
modèles Qwen, gpt-oss, BGE (BAAI) et FLUX.1 schnell. Claude Code (Anthropic) et Codex (OpenAI) sont utilisés comme
clients des serveurs MCP.
