"""Agents spécialisés de si-auto : profils appliqués par le crochet LiteLLM (router/si_auto.py).

Constat du 31/10/2026 : chaque requête si-auto embarquait 82 outils (~100 000 caractères de définitions) et
19 000 caractères de consignes pour gpt-oss:20b → ~10 s de préremplissage et des appels d'outils mal formés.
Ici, la dernière demande de l'utilisateur est classée (expressions régulières, < 1 ms, aucun appel au modèle)
vers un ou deux agents ; seuls leurs outils restent dans data["tools"] et une consigne courte d'agent est ajoutée.

- Stable pendant un tour : seul le dernier message « user » compte, donc les allers-retours d'outils d'un même
  tour gardent le même jeu d'outils.
- Aucun agent reconnu, ou demande trop large (> 2 agents) : outils inchangés (comportement actuel, aucune régression).
- Forçage : préfixe @connaissance, @execution, @infra, @documents, @veille, @securite, @exploitation (retiré).
- Outils inconnus (ajoutés plus tard) : conservés, pour ne jamais retirer silencieusement une capacité nouvelle.
"""
import re

TOUJOURS = {"moyens", "fichiers", "joindre_fichier"}

AGENTS = {
    "connaissance": {
        "outils": {"kb_search", "kb_read", "local_ask", "local_summarize", "local_extract", "local_status",
                   "audit_summary", "doc_propose", "graph_impact", "graph_path", "graph_backup_coverage",
                   "drift_latest", "memoriser_documentation"},
        "motifs": r"\b(base|documentation|docum|proc[ée]dure|fiche|historique|o[uù] (est|se trouve)|qui g[eè]re|"
                  r"d'apr[eè]s|selon (la|les|nos)|graphe|d[ée]pend|impact|cite|source|sites?|trigramme|vlan|"
                  r"inventaire|incident|politique|smsi|iso ?27001)\b",
        "consigne": "Agent Connaissance : réponds depuis la base EXEMPLE. Appelle kb_search (ou graph_* pour les "
                    "dépendances) AVANT de répondre, cite le chemin de chaque source, et dis clairement « absent de "
                    "la base » si la recherche ne renvoie rien. N'invente jamais de source ni de recherche.",
    },
    "execution": {
        "outils": {"shell_local", "executer_code", "processus", "terminal_persistant", "journal_execution",
                   "realiser_tache", "orchestrer", "suivi_projet", "developper_projet", "consulter_claude_code",
                   "commande_systeme"},
        "motifs": r"\b(ex[ée]cute|lance|calcule|script|python|bash|powershell|pwsh|jupyter|commande|programme|"
                  r"code|d[ée]veloppe|compile|teste le script|automatis)\b",
        "consigne": "Agent Exécution : écris le script complet dans le paramètre code avec langage=bash|python|"
                    "powershell (jamais de heredoc, jamais de JSON dans une chaîne), suis le job avec processus "
                    "jusqu'au code retour, puis donne le résultat réel. En cas d'échec, corrige et relance (3 fois au plus). "
                    "Le mode travail est confiné et n'a PAS de réseau ; le mode administration et terminal_persistant "
                    "s'exécutent directement sur l'hôte (root, réseau réel : VPN, LAN, localhost), sans chroot /host "
                    "ni nsenter. Si la sortie est vide ou l'exécution échoue, dis-le : "
                    "n'invente jamais de valeur.",
    },
    "infra": {
        "outils": {"connecteurs_etat", "api_lire", "veeam_jobs_etat", "veeam_echecs_recents", "veeam_session",
                   "veeam_depots", "vcenter_vm", "vcenter_hotes", "vcenter_datastores", "vcenter_alarmes",
                   "fortigate_etat", "fortigate_interfaces", "fortigate_vpn_sessions", "fortigate_journaux",
                   "fortigate_recherche_flux", "fortigate_regle", "fmg_etat_synchro", "fmg_revisions", "fmg_paquets",
                   "eset_couverture", "eset_poste", "eset_detections", "appeler_api", "rechercher_machine",
                   "commande_systeme", "agent_catalogue", "agent_executer", "agent_lire", "agent_valider_attente",
                   "shell_local", "processus"},
        "motifs": r"\b(fortigate|forti|fmg|fortimanager|pare-?feu|vpn|veeam|sauvegarde|vcenter|esxi|vm\b|eset|"
                  r"contr[ôo]leur de domaine|\bdc\b|active directory|\bad\b|winrm|kerberos|ldap|dns|gpo|serveur|"
                  r"switch|aruba|connectivit[ée]|ping|port \d+|connecteurs?|infrastructure|[ée]quipements?)\b",
        "consigne": "Agent Infrastructure : interroge les équipements par les connecteurs en lecture (fortigate_*, "
                    "veeam_*, vcenter_*, eset_*) ou appeler_api ; pour toute modification passe par si-agent "
                    "(aperçu, puis validation humaine). Tests DNS ou de port : le catalogue station n'en a pas et "
                    "shell_local(mode=\"travail\") est sans réseau, donc passe par shell_local(mode=\"administration\") "
                    "(validation si-agent), qui tourne sur l'hôte avec le réseau réel (VPN vers les sites EXEMPLE). Donne les valeurs mesurées, l'heure et l'équipement interrogé ; n'invente jamais.",
    },
    "documents": {
        "outils": {"creer_classeur_excel", "creer_document_word", "creer_presentation", "creer_pdf",
                   "creer_fichier_csv", "creer_markdown", "creer_diagramme_drawio", "convertir_fichier",
                   "ocr_document", "joindre_fichier", "rediger_document", "rapprocher_documents", "fichiers",
                   "generer_image", "generate_image", "modifier_image",
                   "formulaire_regle_firewall", "formulaire_depuis_extrait_fortios"},
        "motifs": r"\b(excel|xlsx|classeur|word|docx|document|powerpoint|pptx|pr[ée]sentation|diapo|pdf|csv|"
                  r"markdown|draw\.?io|sch[ée]ma|diagramme|ocr|convertis|rapport|note de|image|illustration)\b",
        "consigne": "Agent Documents : produis le fichier avec l'outil creer_* adapté, en passant les tableaux et "
                    "listes comme listes natives, puis joins-le. Ne colle pas le contenu brut à la place du fichier. "
                    "Demande de règle de pare-feu : formulaire_regle_firewall (ou formulaire_depuis_extrait_fortios si "
                    "l'utilisateur colle un extrait « config firewall policy ») ; si le besoin métier manque, demande-le "
                    "avant d'appeler l'outil.",
    },
    "veille": {
        "outils": {"web_search", "web_read", "veille_latest", "ressources_cyber", "naviguer"},
        "motifs": r"\b(web|internet|en ligne|derni[eè]re version|cve|vuln[ée]rabilit|veille|actualit|avis de "
                  r"s[ée]curit|recherche sur|site officiel|release notes?)\b",
        "consigne": "Agent Veille : cherche avec web_search, lis la page avec web_read, et donne l'URL et la date de "
                    "chaque information. Croise avec l'inventaire si la question porte sur nos versions.",
    },
    "securite": {
        "outils": {"siem_alertes", "siem_extrait", "siem_regles", "centreon_alertes", "centreon_etat",
                   "fortigate_journaux", "eset_detections", "graph_impact", "ressources_cyber"},
        "motifs": r"\b(siem|alerte|graylog|elastic|journaux|logs?|d[ée]tection|incident de s[ée]curit|"
                  r"compromission|ioc|menace|soc|centreon)\b",
        "consigne": "Agent Sécurité : collecte les alertes et extraits de journaux, établis une chronologie, "
                    "distingue faits constatés et hypothèses, et propose l'escalade vers la Cellule SI si un "
                    "changement est nécessaire.",
    },
    "exploitation": {
        "outils": {"local_status", "docker_status", "agent_etat", "agent_n4", "shell_local", "processus",
                   "commande_systeme"},
        "motifs": r"\b(station|gpu|vram|cpu|m[ée]moire|ram|disque|espace libre|conteneurs?|docker|services?|"
                  r"temp[ée]rature|charge|ollama|mod[eè]les? charg)\b",
        "consigne": "Agent Exploitation : mesure l'état réel de la station, n'invente jamais. GPU : card0 est l'iGPU "
                    "Raphael (512 Mo) ; la Radeon RX 7900 GRE est la carte dont device/mem_info_vram_total dépasse "
                    "4 Go (aujourd'hui card1). Script exact (shell_local, mode travail, langage bash) : "
                    "for c in /sys/class/drm/card[0-9]; do d=$c/device; t=$(cat $d/mem_info_vram_total 2>/dev/null) || continue; "
                    "[ \"$t\" -gt 4000000000 ] && echo \"$(basename $c) charge=$(cat $d/gpu_busy_percent)% "
                    "vram_utilisee=$(cat $d/mem_info_vram_used) vram_totale=$t\"; done; df -h /. "
                    "Lire ces fichiers avec cat, jamais awk ; pas de nvidia-smi. Services : systemctl ; état global : "
                    "sudo si-sante etat ou agent_etat. commande_systeme n'accepte qu'UNE action du catalogue si-agent "
                    "(pas de « ; », pas de docker) : pour plusieurs commandes ou docker, utilise shell_local(mode=\"travail\") "
                    "avec le script dans code. Recopie les valeurs exactement telles que la commande les renvoie.",
    },
}
# Intentions explicites (verbe d'action + objet) : poids 3, elles l'emportent sur les mots de contexte
# (« crée un Excel de nos contrôleurs de domaine » est une demande Documents, pas Infrastructure).
INTENTIONS = {
    "documents": r"\b(formulaire|for_?015|demande de r[èe]gle)\b|\b(cr[ée]e|g[ée]n[èe]re|fais|produis|r[ée]dige|pr[ée]pare|exporte)\b[^.?!]{0,40}\b(excel|xlsx|"
                 r"classeur|word|docx|document|csv|pptx|powerpoint|pr[ée]sentation|pdf|sch[ée]ma|diagramme|draw\.?io|"
                 r"fichier|note|rapport|image)",
    "execution": r"\b(ex[ée]cute|lance|calcule)\b",
    "veille": r"\b(recherche|cherche)\b[^.?!]{0,15}\b(sur le web|sur internet|en ligne)",
    "connaissance": r"\b(cherche|recherche)\b[^.?!]{0,15}\bdans (la|notre) base|\bd'apr[eè]s (le graphe|la base)",
    "infra": r"\b(interroge|teste)\b[^.?!]{0,30}\b(fortigate|veeam|vcenter|eset|contr[ôo]leur|serveur|connectivit)",
    "securite": r"\binterroge le siem\b",
    "exploitation": r"\b(mesure|[ée]tat)\b[^.?!]{0,30}\bstation\b",
}
_INTENTIONS = {n: re.compile(m, re.I) for n, m in INTENTIONS.items()}
# Sous-agents de l'Infrastructure : socle commun + lot spécialisé ; aucun lot reconnu → tous les outils infra.
INFRA_SOCLE = {"connecteurs_etat", "api_lire", "appeler_api", "rechercher_machine", "commande_systeme", "shell_local",
               "formulaire_regle_firewall", "formulaire_depuis_extrait_fortios",
               "processus", "agent_catalogue", "agent_executer", "agent_lire", "agent_valider_attente"}
SOUS_AGENTS_INFRA = {
    "reseau": ({"fortigate_etat", "fortigate_interfaces", "fortigate_vpn_sessions", "fortigate_journaux",
                "fortigate_recherche_flux", "fortigate_regle", "fmg_etat_synchro", "fmg_revisions", "fmg_paquets"},
               r"\b(forti\w*|fmg|pare-?feu|vpn|flux|r[èe]gle|interface|switch|aruba|routage|nat)\b"),
    "sauvegarde": ({"veeam_jobs_etat", "veeam_echecs_recents", "veeam_session", "veeam_depots", "vcenter_vm",
                    "vcenter_hotes", "vcenter_datastores", "vcenter_alarmes"},
                   r"\b(veeam|sauvegarde|backup|d[ée]p[ôo]t|vcenter|esxi|vm|h[ôo]te|datastore|virtualis)\w*"),
    "identite": ({"eset_couverture", "eset_poste", "eset_detections"},
                 r"\b(ad|active directory|contr[ôo]leur|dc|gpo|kerberos|ldap|dns|compte|utilisateur|groupe|entra|"
                 r"eset|poste|antivirus)\b"),
}
_SOUS_INFRA = {n: re.compile(m, re.I) for n, (_, m) in SOUS_AGENTS_INFRA.items()}


def outils_infra(texte):
    """→ (outils, sous-agents retenus) ; tous les lots si la demande n'en désigne aucun."""
    lots = [n for n, m in _SOUS_INFRA.items() if m.search(texte)] or list(SOUS_AGENTS_INFRA)
    return INFRA_SOCLE.union(*(SOUS_AGENTS_INFRA[n][0] for n in lots)), lots


FORCAGE = re.compile(r"^\s*@(" + "|".join(AGENTS) + r")\b\s*", re.I)
_MOTIFS = {n: re.compile(a["motifs"], re.I) for n, a in AGENTS.items()}
CONNUS = set().union(*(a["outils"] for a in AGENTS.values())) | TOUJOURS


def _texte(contenu):
    if isinstance(contenu, str):
        return contenu, False
    t, joint = [], False
    for x in contenu or []:
        if isinstance(x, dict):
            if x.get("type") in ("text", "input_text"):
                t.append(x.get("text") or "")
            else:
                joint = True
    return " ".join(t), joint


def classer(messages):
    """→ {"agents": [...], "force": bool, "scores": {...}} pour le dernier message utilisateur."""
    dernier = next((m for m in reversed(messages or []) if isinstance(m, dict) and m.get("role") == "user"), {})
    texte, joint = _texte(dernier.get("content"))
    f = FORCAGE.match(texte)
    if f:
        return {"agents": [f.group(1).lower()], "force": True, "scores": {}}
    scores = {n: len(m.findall(texte)) + 3 * len(_INTENTIONS[n].findall(texte)) for n, m in _MOTIFS.items()}
    if joint:
        scores["documents"] += 1
    haut = max(scores.values())
    # au moins la moitié du meilleur score : les mots de contexte isolés ne recrutent pas un agent de plus
    retenus = sorted((n for n, s in scores.items() if s and s * 2 >= haut), key=lambda n: -scores[n])
    return {"agents": retenus, "force": False, "scores": {n: s for n, s in scores.items() if s}}


def _nom(outil):
    return (outil.get("function") or {}).get("name") if isinstance(outil, dict) else None


def appliquer(data, max_agents=2):
    """Filtre data["tools"] et ajoute la consigne d'agent. Renvoie (data, journal) ; data inchangé si aucun profil."""
    if not isinstance(data.get("messages"), list):
        return data, {"agents": [], "motif": "sans-messages"}
    r = classer(data["messages"])
    agents = r["agents"]
    if not agents:
        return data, {"agents": [], "motif": "aucun-agent"}
    if len(agents) > max_agents and not r["force"]:
        return data, {"agents": agents, "motif": "demande-large"}
    if r["force"]:
        dernier = next(m for m in reversed(data["messages"]) if isinstance(m, dict) and m.get("role") == "user")
        if isinstance(dernier.get("content"), str):
            dernier["content"] = FORCAGE.sub("", dernier["content"], count=1)
    garder = set(TOUJOURS).union(*(AGENTS[a]["outils"] for a in agents if a != "infra"))
    sous = []
    if "infra" in agents:
        dernier = next(m for m in reversed(data["messages"]) if isinstance(m, dict) and m.get("role") == "user")
        o, sous = outils_infra(_texte(dernier.get("content"))[0])
        garder |= o
    avant = len(data.get("tools") or [])
    if isinstance(data.get("tools"), list) and data["tools"]:
        data["tools"] = [o for o in data["tools"] if _nom(o) in garder or _nom(o) not in CONNUS]
        if not data["tools"]:
            data.pop("tools", None)
            data.pop("tool_choice", None)
    # Consigne fusionnée dans le premier message système : le gabarit gpt-oss ne garde pas un second « system ».
    consigne = "\n\n## Rôle pour cette demande\n" + "\n".join(AGENTS[a]["consigne"] for a in agents)
    premier = data["messages"][0] if data["messages"] else {}
    if premier.get("role") == "system" and isinstance(premier.get("content"), str):
        data["messages"] = [{**premier, "content": premier["content"] + consigne}, *data["messages"][1:]]
    else:
        data["messages"] = [{"role": "system", "content": consigne.lstrip()}, *data["messages"]]
    return data, {"agents": agents, "sous_agents": sous, "force": r["force"], "outils_avant": avant,
                  "outils_apres": len(data.get("tools") or []), "scores": r["scores"]}
