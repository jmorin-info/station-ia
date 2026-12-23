# Architecture

Ce document décrit l'organisation de la station telle qu'elle est reproduite dans ce dépôt : couches, flux,
comptes système et emplacements. Les ports sont ceux de la station d'origine ; ils sont réglables dans
`etc/si-ia/si-ia.env.example` et les fichiers Compose.

## Vue d'ensemble

La station est une seule machine Linux. Tout y écoute sur `127.0.0.1`, sauf Open WebUI dont l'exposition dépend de
la configuration locale. Trois familles de clients utilisent les mêmes briques :

- **Open WebUI** (navigateur des postes) : discussion avec les modèles locaux, outils de la station via `si-mcpo`,
  fonctions (pont Claude, cellule SI, coffre d'identifiants, liens de fichiers) ;
- **Claude Code et Codex** (terminal) : serveurs MCP lancés en `stdio` par les lanceurs `usr/local/bin/si-mcp-*` ;
- **l'interface de gestion** et le **terminal** pour les humains : validation des demandes, dossiers, rapports.

```mermaid
flowchart TB
    subgraph Clients
        OW[Open WebUI]
        CC[Claude Code / Codex]
        UI[Interface de gestion]
    end
    subgraph Outils["Couche outils"]
        MCPO[si-mcpo :8097]
        MCP[Serveurs MCP si-*]
    end
    subgraph Modeles["Couche modèles"]
        R[si-router LiteLLM :4000]
        O[Ollama :11434]
        RR[si-rerank :8093]
        CF[ComfyUI :8188]
    end
    subgraph Donnees["Couche données"]
        KB[(Base de connaissances<br/>fichiers)]
        Q[(Qdrant :6333<br/>si_kb, si_rag, si_memoire)]
        J[(Journaux JSONL)]
    end
    subgraph Action["Couche action"]
        AG[si-agent :8100]
        CO[si-connecteurs :8098]
        T[si-team-api :8091]
        EX[si-execution :8106]
    end
    OW --> MCPO --> MCP
    OW --> R
    CC --> MCP
    UI --> AG
    UI --> T
    MCP --> KB
    MCP --> Q
    MCP --> AG
    MCP --> CO
    MCP --> T
    MCP --> CF
    R --> O
    T --> O
    MCP --> O
    MCP --> RR
    MCP --> J
    AG --> J
    CO --> J
```

## Couche modèles

- **Ollama** sert les modèles de discussion et de plongement (`bge-m3`). Les modèles d'origine tiennent dans 16 Go
  de VRAM ; certains ne cohabitent pas et se rechargent à la demande.
- **si-router** (LiteLLM) publie des alias stables (`si-rapide`, `si-reflexion`, `si-profond`, `si-code`,
  `si-vision`, `si-agent`, `si-embed`, et `claude` en option). Deux crochets Python s'y ajoutent :
  - `si_auto.py` réécrit l'alias `si-auto` vers un niveau choisi par `niveaux.py` (longueur, mots-clés, présence
    d'images ou d'outils, modèle déjà chargé), sans appeler de modèle ;
  - `si_garde_claude.py` filtre l'alias `claude` (voir [sécurité](securite.md)).
  Les replis vont toujours d'un modèle local vers un autre modèle local.
- **si-rerank** reclasse les résultats de recherche sur le processeur.
- **ComfyUI** génère des images ; il est démarré à la demande par un socket systemd et refuse de travailler si un
  modèle de langage occupe déjà la VRAM.

## Couche données

- La **base de connaissances** est une arborescence de fichiers (documentation, configurations collectées puis
  normalisées et expurgées, dossiers de décision, rapports). Chaque fichier porte un niveau de diffusion
  (`cloud-ok`, `local`, `restreint`) dans son en-tête, `local` par défaut (`opt/si-ia/kb/common.py`).
- **Qdrant** contient trois collections distinctes : `si_kb` (base de connaissances), `si_rag` (corpus déclarés dans
  `etc/si-ia/rag/corpus.json.example`, découpage par titres) et `si_memoire` (mémoire longue).
- Les **journaux** (appels d'outils, routeur, agent, connecteurs) sont des fichiers JSONL ; celui de l'agent est
  chaîné par empreintes et en ajout seul.
- Le **graphe du SI** (`si_graph.py`) est reconstruit chaque nuit à partir des collectes normalisées ; `si_drift.py`
  compare deux collectes et signale les écarts non déclarés.

## Couche action

- **si-agent** reçoit des demandes d'action, les classe (N1 à N4), exécute la lecture, met l'écriture en attente de
  validation humaine et journalise tout. Les commandes distantes passent par `si_acces.py` (PowerShell par WinRM,
  CLI de pare-feu et de commutateurs), qui analyse la commande et applique les interdits.
- **si-connecteurs** est le seul service qui détient les secrets d'API des équipements ; il n'émet que des GET vers
  une liste blanche de points d'API et des réseaux autorisés, avec un débit plafonné.
- **si-team-api** pilote la cellule SI (dossiers de décision) et l'« essaim » de tâches parallèles bornées utilisé
  par la planification.
- **si-execution** fournit des espaces de fichiers bornés et la production de documents à Open WebUI.

## Comptes et emplacements

| Élément | Emplacement |
| --- | --- |
| Code | `/opt/si-ia/` (base, routeur, cellule, interface, pont, compose), `/usr/local/lib/si-ia/` (agent, connecteurs, exécution, exploitation) |
| Lanceurs | `/usr/local/bin/si-*`, `/usr/local/sbin/si-*` |
| Configuration | `/etc/si-ia/` (modèles `*.example` dans ce dépôt ; secrets en `0600` ou chiffrés par `systemd-creds`) |
| État et journaux | `/var/lib/si-ia/`, `/var/log/si-agent/` |
| Base de connaissances | une racine dédiée (par exemple `/srv/si-kb`), hors de ce dépôt |

Les services tournent sous des comptes dédiés (`si-ia`, `si-agent`, `si-connecteurs`) avec des unités systemd
durcies (`ProtectSystem=strict`, `NoNewPrivileges`, chemins en écriture explicites).
