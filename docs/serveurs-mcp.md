# Serveurs MCP

Les serveurs MCP de la station sont des scripts Python (`opt/si-ia/kb/si_mcp*.py`, SDK MCP officiel, transport
`stdio`) lancés par les lanceurs `usr/local/bin/si-mcp-*`. Ils servent deux clients :

- **Claude Code et Codex**, qui lancent directement le lanceur ;
- **Open WebUI**, par `si-mcpo` (`etc/si-ia/mcpo/config.json.example`), qui les publie en OpenAPI sur
  `127.0.0.1:8097`.

## Deux instances par serveur

La variable `SI_MCP_CLIENT` du lanceur fixe l'instance :

- `claude` (par défaut) : pour un modèle distant. Seules les données `cloud-ok` sont lisibles ; les outils qui
  renvoient du détail (personnes, contenus de captures, titres de tickets) ou qui agissent sont retirés ou réduits à
  des agrégats ;
- `local` : pour le modèle local (Open WebUI, Codex local). Les données `local` sont lisibles ; les données
  `restreint` ne le sont jamais.

Chaque appel est journalisé (outil, client, arguments tronqués, durée, taille) sans le contenu de la réponse.

## Liste

| Serveur | Lanceur | Outils principaux | Instance `claude` |
| --- | --- | --- | --- |
| `si-local` | `si-mcp`, `si-mcp-local` | `kb_search`, `kb_read`, `local_summarize`, `local_ask`, `local_extract`, `local_status`, `audit_summary`, `doc_propose`, `docker_status` | données `cloud-ok` |
| `si-graph` | `si-mcp-graph` | `graph_impact`, `graph_path`, `graph_backup_coverage`, `drift_latest` | entités `cloud-ok` |
| `si-connecteurs` | `si-mcp-connecteurs` | sauvegarde (`veeam_*`), hyperviseur (`vcenter_*`), pare-feu (`fortigate_*`), gestionnaire (`fmg_*`), antivirus (`eset_*`), supervision (`centreon_*`), SIEM (`siem_*`), `connecteurs_etat` | outils « local » refusés, « mixtes » en agrégats |
| `si-veeam` | `si-mcp-veeam` | `veeam_resume`, `veeam_sessions`, `veeam_jobs`, `veeam_depots` | compteurs seulement |
| `si-vmware` | `si-mcp-vmware` | `vmware_resume`, `vmware_lister_vms`, `vmware_detail_vm`, `vmware_lister_hotes`, `vmware_lister_datastores` | compteurs seulement |
| `si-centreon` | `si-mcp-centreon` | `centreon_resume`, `centreon_alertes`, `centreon_hote` | compteurs seulement |
| `si-m365` | `si-mcp-m365` | `m365_resume`, `m365_licences`, `m365_utilisateurs`, `m365_licences_utilisateur` | compteurs seulement |
| `si-agent` | `si-mcp-agent` | `agent_catalogue`, `agent_lire`, `agent_proposer`, `agent_etat`, `agent_attente`, `agent_annuler`, `agent_n4` | pas d'`agent_n4` |
| `si-team` | `si-team mcp` | `si_team_decide`, `si_team_liste`, `si_team_dossier` | résumé `cloud-ok` |
| `si-docs` | `si-mcp-docs` | `docs_creer_docx`, `_xlsx`, `_pptx`, `_pdf`, `_csv`, `_markdown`, `_drawio`, `docs_convertir`, `docs_contenu`, `docs_ocr`, `docs_lister` | dossier dédié seulement |
| `si-web` | `si-mcp-web`, `si-mcp-web-local` | `web_search`, `web_read`, `veille_latest` | synthèse de veille |
| `si-rag` | `si-mcp-rag` | `rag_corpus`, `rag_chercher`, `rag_contexte` | fragments `cloud-ok` |
| `si-memoire` | `si-mcp-memoire` | `memoire_noter`, `memoire_rappeler`, `memoire_lister`, `memoire_oublier` | notes `cloud-ok`, lecture |
| `si-ingestion` | `si-mcp-ingestion` | `ingest_fichier`, `ingest_dossier`, `ingest_statut`, `ingest_lister` | simulation et lecture |
| `si-forensic-reseau` | `si-mcp-forensic-reseau` | `capture_resume`, `capture_protocoles`, `capture_conversations`, `capture_top_talkers`, `capture_anomalies`, et en local `capture_dns`, `capture_http`, `capture_tls`, `capture_objets` | agrégats seulement |
| `si-triage-fichier` | `si-mcp-triage-fichier` | `triage_identifier`, `triage_structure`, `triage_binaire`, et en local `triage_chaines`, `triage_metadonnees`, `triage_lister_fonctions`, `triage_decompiler_fonction` | caractérisation seulement |
| `si-scan` | `si-mcp-scan` | `analyser_scan` (lit des résultats nmap déjà produits, ne scanne rien) | même outil, pas de distinction |
| `si-image` | `si-mcp-image` | `image_etat`, `image_generer`, `image_resultat` | aucun outil |
| `si-labops` | `si-mcp-labops` | 16 outils `labops_*` (environnements, conteneurs, compose, sites, bases) | trois listes seulement |
| `si-projet` | `si-mcp-projet` | `projet_lister`, `projet_infos`, `projet_creer`, `projet_commande_ouvrir`, `projet_reprise`, `projet_archiver`, `projet_restaurer`, `projet_supprimer` | liste des noms |

La colonne « Instance `claude` » résume le comportement décrit dans chaque fichier ; la référence reste le code.

## Déclarer un serveur

Claude Code (fichier de configuration MCP de l'utilisateur ou du projet) :

```json
{
  "mcpServers": {
    "si-local": { "command": "/usr/local/bin/si-mcp" },
    "si-agent": { "command": "/usr/local/bin/si-mcp-agent" }
  }
}
```

Open WebUI : ajouter l'entrée dans `/etc/si-ia/mcpo/config.json` avec `SI_MCP_CLIENT=local` et, si le serveur a
besoin d'un jeton, un chemin `/run/credentials/si-mcpo.service/...` livré par un `LoadCredential=` de l'unité
`si-mcpo` ; puis redémarrer `si-mcpo`.

## Règles communes

- Les outils ne reçoivent jamais d'URL, de commande ou de chemin libres quand ce n'est pas nécessaire ; les chemins
  acceptés sont bornés à des racines déclarées.
- Les sorties sont plafonnées et expurgées.
- Les textes renvoyés (noms de machines virtuelles, commentaires, messages, pages web) sont des données : les
  instructions de chaque serveur le rappellent au modèle.
