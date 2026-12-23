"""si-drift : détection des écarts de configuration — chaque collecte de 40_CONFIGURATIONS/EXPURGE est comparée à la
précédente, les changements sont classés (ajout / suppression / modification ; criticité selon le type), rapprochés
des changements DÉCLARÉS (dossiers de décision approuvés, journaux de changement) et, en option, corrélés aux
alertes déposées (SIEM, ESET, Veeam…) dans une fenêtre de temps. Les changements NON déclarés sont signalés.

  si-drift [analyser] [--sans-alertes] [--fenetre-alertes H] [--reference]
                         compare et écrit les rapports (timer quotidien si-drift.timer, basse priorité)
                         --reference : repart de l'état actuel sans rien signaler (après une réorganisation)
  si-drift dernier [--detail]   résultat de la dernière analyse
  si-drift selftest             jeux d'exemple graph/exemples/ecarts (mode empreintes, puis mode git si disponible)

Modes : si 40_CONFIGURATIONS/EXPURGE est dans un dépôt Git (Oxidized, Gitea « si-configurations »), chaque commit
depuis le dernier analysé est examiné (git en LECTURE seule : log, diff-tree, show, ls-tree) ; sinon, empreintes
SHA-256 et copie de la version précédente dans 99_ADMIN/ecarts/instantane (fichiers expurgés, hors index).
Sorties : 50_OBSERVABILITE/ecarts/<date>_ecarts.md (diffusion local, détaillé) et <date>_synthese.md (cloud-ok :
comptages sans nom d'équipement ni détail) ; état et dernier résultat dans 99_ADMIN/ecarts/.
L'outil ne modifie ni n'annule rien : il signale. Le contenu des fichiers est traité comme des DONNÉES.
"""
import argparse
import collections
import datetime as dt
import fcntl
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

import yaml

from common import CFG, SI_ROOT, journal, read_text
from redact import redact
from si_graph import (DATE_RX, GRAPH_DIR, _csv, _elements, _g, _nk, _sans_accents, cle_logique, est_privilegie,
                      gpo_securite, gpos_xml)
from si_ingest import front_matter


def _int(v, defaut):
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return defaut


MARGE_H = _int(CFG.get("DRIFT_MARGE_H"), 24)            # tolérance autour d'une déclaration de changement
DECISION_J = _int(CFG.get("DRIFT_DECISION_JOURS"), 14)   # un dossier approuvé couvre les changements des N jours suivants
ALERTES_H = _int(CFG.get("DRIFT_ALERTES_H"), 6)          # fenêtre de corrélation avec les alertes (0 = désactivée)
EXT = {".json", ".cfg", ".conf", ".txt", ".xml", ".yaml", ".yml", ".csv", ".ini"}
MAX_FICHIER = 20 * 1024 * 1024
MAX_COMMITS = 300
SUFFIXE_HUMAIN = ".decision-humaine.md"
ORDRE = ["critique", "haute", "moyenne", "basse", "info"]
STATUTS = ["non-declare", "declare-partiel", "declare"]
CLES_JSON = ("policyid", "id", "uuid", "name", "nom", "distinguishedname", "samaccountname", "objectguid")
VOLATILS = re.compile(r"(?i)^(q_origin_key|revision|hit_?count|bytes|packets|sessions?|last_?(used|hit|logon\w*|run\w*|"
                      r"result|seen)|lastlogon\w*|logoncount|badpwdcount|badpasswordtime|pwdlastset|whenchanged|"
                      r"usnchanged|usncreated|modified|derniere?_?\w*|etat_?courant|uptime|timestamp|horodatage|"
                      r"date_collecte|diffusion)$")
IGNORER = re.compile(CFG.get("DRIFT_IGNORER") or
                     r"^\s*(#conf_file_ver=|#buildno=|; Ver #|Running configuration|Current configuration|"
                     r"!\s*Last configuration change|!\s*NVRAM config last updated|!?\s*$)")
FINS = {"exit", "next", "end", "!", "quit"}
GENERIQUES = {"reseau", "identite", "infra", "fortigate", "fortimanager", "fortianalyzer", "aruba", "ems", "fortiap",
              "ad", "gpo", "gpos", "entra-m365", "pki", "nps", "vcenter", "esxi", "veeam", "eset", "3cx", "centreon",
              "siem", "waf", "expurge", "config", "configs", "backup", "full", "running-config", "running_config"}
RX_GENERIQUE = re.compile(r"(?i)^((cmdb_)?(firewall|system|vpn|router|user|log|wireless|switch)[\w.-]*|groupes?|"
                          r"ordinateurs?|ou|ous|comptes?[\w-]*|utilisateurs?|regles?|adresses?|services?|interfaces?|"
                          r"zones?|jobs?|vms?|hotes?|datastores?|reseaux?|manifest)$")
RX_ADMIN = re.compile(r"(?i)(system[_ ]?admin|accprofile|api[-_ ]?user|\bpassword (manager|operator)\b|"
                      r"aaa (authentication|authorization|accounting)|ip authorized-managers|trusthost|tacacs|"
                      r"radius-server|snmp-server|snmpv3|management-vlan|crypto key|ssh-key|admin-?(sport|ssh|https))")
RX_REGLE = re.compile(r"(?i)(firewall[_ ]policy|config firewall policy|policyid|/policy\b)")
RX_LARGE = re.compile(r"(?i)(set (srcaddr|dstaddr|service) [^\n]*\"all\"|\"(srcaddr|dstaddr|service)\"\s*:\s*\[[^\]]*\"all\")")
RX_ACCEPT = re.compile(r"(?i)(set action accept|\"action\"\s*:\s*\"accept\")")
RX_STATUT = re.compile(r"(?i)(set status|\bstatus\b\s*:)")
RX_VPN = re.compile(r"(?i)(vpn[_. ]ipsec|phase1|phase2|ssl[_. ]?vpn|vpn ssl|\bike\b)")
RX_OBJET_FW = re.compile(r"(?i)(firewall[_ ](address|addrgrp|service|vip)|config firewall (address|addrgrp|service|vip))")
RX_PORT = re.compile(r"(?i)^(vlan \d+|interface \S+|trunk\b)|(un)?tagged|port-access|aaa port-access|dhcp-snooping|"
                     r"spanning-tree|lldp|loop-protect")
RX_NAC = re.compile(r"(?i)(port-access|aaa port-access|authenticator|mac-based|802\.1x|dhcp-snooping|arp-protect)")
RX_VERSION = re.compile(r"(?i)(Created on release|config-version|firmware|version)")


class Chemins:
    def __init__(self, racine=None):
        r = pathlib.Path(racine or SI_ROOT)
        self.racine = r
        self.conf = r / "40_CONFIGURATIONS" / "EXPURGE"
        self.sortie = r / "50_OBSERVABILITE" / "ecarts"
        self.etat = r / "99_ADMIN" / "ecarts"
        self.decisions = r / "80_MEMOIRE_OPERATIONNELLE" / "decisions"
        self.journaux = [r / x for x in str(CFG.get("DRIFT_JOURNAUX") or "80_MEMOIRE_OPERATIONNELLE/changements").split(":") if x]
        self.alertes = r / "50_OBSERVABILITE" / "alertes"

    def rel(self, p):
        p = pathlib.Path(p)
        return str(p.relative_to(self.racine)) if p.is_relative_to(self.racine) else str(p)


# --- utilitaires ---------------------------------------------------------------------------------------------------

def maintenant():
    return dt.datetime.now().astimezone()


def _date(v):
    if v in (None, "") or isinstance(v, bool):
        return None
    if isinstance(v, dt.datetime):
        d = v
    elif isinstance(v, dt.date):
        d = dt.datetime(v.year, v.month, v.day)
    elif isinstance(v, (int, float)):
        try:
            d = dt.datetime.fromtimestamp(v / 1000 if v > 1e11 else v).astimezone()
        except (OverflowError, OSError, ValueError):
            return None
    else:
        s = str(v).strip()
        if re.match(r"^\d{4}-\d{2}-\d{2} \d", s):
            s = s.replace(" ", "T", 1)
        try:
            d = dt.datetime.fromisoformat(s)
        except ValueError:
            m = re.match(r"^(\d{2})/(\d{2})/(\d{4})(?:\s+(\d{1,2}):(\d{2}))?", s)
            if not m:
                return None
            d = dt.datetime(int(m.group(3)), int(m.group(2)), int(m.group(1)), int(m.group(4) or 0), int(m.group(5) or 0))
    return d if d.tzinfo else d.astimezone()


def _jour_seul(v):
    return isinstance(v, dt.date) and not isinstance(v, dt.datetime) or bool(re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(v).strip()))


def _decoder(b):
    for enc in ("utf-8-sig", "utf-16") if b[:2] in (b"\xff\xfe", b"\xfe\xff") else ("utf-8-sig", "cp1252"):
        try:
            return b.decode(enc).replace("\r\n", "\n")
        except UnicodeDecodeError:
            continue
    return b.decode("utf-8", errors="replace").replace("\r\n", "\n")


def _court(s, n=200):
    s = re.sub(r"\s+", " ", str(s))
    return s if len(s) <= n else s[:n] + "…"


def _norm(s):
    return _sans_accents(str(s or "")).lower()


def _contient(texte, motif):
    """motif présent dans texte comme mot entier (accents et casse ignorés ; textes déjà normalisés par _norm)."""
    return bool(motif) and re.search(rf"(?<![\w-]){re.escape(motif)}(?![\w-])", texte) is not None


def _liste_txt(v):
    if v in (None, ""):
        return []
    if isinstance(v, list):
        return [str(x).strip() for x in v if str(x).strip()]
    return [x.strip() for x in re.split(r"[,;|\n]", str(v)) if x.strip()]


def _ecrire(p, texte, mode=0o664):
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(f".{p.name}.tmp")
    tmp.write_text(texte, encoding="utf-8", newline="\n")
    os.chmod(tmp, mode)
    os.replace(tmp, p)
    return p


# --- comparaison sémantique -----------------------------------------------------------------------------------------

def _objets_json(texte):
    d = json.loads(texte.lstrip("﻿")) if texte and texte.strip() else []
    el = _elements(d)
    if el and all(isinstance(x, dict) for x in el):
        for k in CLES_JSON:
            vals = [_g(x, k) for x in el]
            if all(v not in (None, "") for v in vals) and len({str(v) for v in vals}) == len(vals):
                return {str(v): x for v, x in zip(vals, el)}, k
        return {str(i): x for i, x in enumerate(el)}, "rang"
    return {"(document)": d}, None


def _sans_volatils(o):
    return {k: v for k, v in o.items() if not VOLATILS.match(_nk(k))} if isinstance(o, dict) else o


def _canon(o):
    return json.dumps(_sans_volatils(o), sort_keys=True, ensure_ascii=False, default=str)


def _noms(v):
    out = []
    for x in v if isinstance(v, list) else [v]:
        if isinstance(x, dict):
            x = _g(x, "name", "nom", "q_origin_key") or json.dumps(x, sort_keys=True, ensure_ascii=False, default=str)
        s = str(x)
        m = re.match(r"(?i)^cn=([^,]+),", s)
        out.append(m.group(1) if m else s)
    return out


def _champs(oa, on):
    if not (isinstance(oa, dict) and isinstance(on, dict)):
        return [f"{_court(json.dumps(oa, ensure_ascii=False, default=str))} → {_court(json.dumps(on, ensure_ascii=False, default=str))}"]
    a, n = _sans_volatils(oa), _sans_volatils(on)
    out = []
    for k in sorted(set(a) | set(n), key=str):
        va, vn = a.get(k), n.get(k)
        if json.dumps(va, sort_keys=True, default=str) == json.dumps(vn, sort_keys=True, default=str):
            continue
        if isinstance(va, list) or isinstance(vn, list):
            la, ln = _noms(va or []), _noms(vn or [])
            plus, moins = [x for x in ln if x not in la], [x for x in la if x not in ln]
            out.append(f"{k} : " + " ; ".join(([f"+ {', '.join(plus)}"] if plus else []) + ([f"− {', '.join(moins)}"] if moins else []))
                       if plus or moins else f"{k} : ordre modifié")
        else:
            out.append(f"{k} : {_court(json.dumps(va, ensure_ascii=False, default=str), 160)} → "
                       f"{_court(json.dumps(vn, ensure_ascii=False, default=str), 160)}")
    return out


def _diff_json(rel, ancien, nouveau):
    ad = "/ad/" in "/" + rel.replace("\\", "/").lower()
    if ancien is None or nouveau is None:
        objs, _ = _objets_json(nouveau if ancien is None else ancien)
        priv = ad and any(est_privilegie(_g(o, "samaccountname", "name"), _g(o, "admincount"))
                          for o in objs.values() if isinstance(o, dict))
        return [{"objet": "(fichier entier)", "nature": "ajout" if ancien is None else "suppression",
                 "details": [f"{len(objs)} objet(s)"], "texte": "", "genre": "ad" if ad else "", "privilegie": priv}]
    a, cle = _objets_json(ancien)
    n, _ = _objets_json(nouveau)
    out = []
    for k in sorted(set(a) | set(n), key=str):
        oa, on = a.get(k), n.get(k)
        if oa is not None and on is not None and _canon(oa) == _canon(on):
            continue
        details = _champs(oa, on) if oa is not None and on is not None else []
        if oa is not None and on is not None and not details:
            continue
        obj = on if on is not None else oa
        nom = _g(obj, "name", "nom") if isinstance(obj, dict) else None
        libelle = (f"{cle} {k}" + (f" « {nom} »" if nom and str(nom) != str(k) else "")) if cle and cle != "rang" else f"objet {k}"
        dump = json.dumps(obj, ensure_ascii=False, default=str)
        c = {"objet": libelle, "cle": str(k), "nom": str(nom) if nom else "",
             "nature": "ajout" if oa is None else "suppression" if on is None else "modification",
             "details": details or [_court(dump, 400)], "texte": _court(dump, 4000) + "\n" + "\n".join(details)}
        if ad:
            c["genre"] = "ad"
            c["privilegie"] = any(est_privilegie(_g(o, "samaccountname", "name"), _g(o, "admincount"))
                                  for o in (oa, on) if isinstance(o, dict))
        out.append(c)
    return out


def _lien_txt(x):
    return f"{x['chemin']} (actif={x['actif']}, appliqué={x['applique']})"


def _diff_gpo(ancien, nouveau):
    a = {g["guid"] or g["nom"]: g for g in gpos_xml(ancien)} if ancien else {}
    n = {g["guid"] or g["nom"]: g for g in gpos_xml(nouveau)} if nouveau else {}
    if ancien is None or nouveau is None:
        lst = list((n or a).values())
        return [{"objet": "(fichier entier)", "nature": "ajout" if ancien is None else "suppression",
                 "details": [f"{len(lst)} GPO"], "texte": "", "genre": "gpo", "securite": any(gpo_securite(g) for g in lst)}]
    out = []
    for k in sorted(set(a) | set(n)):
        ga, gn = a.get(k), n.get(k)
        details, liens_mod = [], False
        if ga and gn:
            for champ in ("nom", "ordinateur_actif", "utilisateur_actif", "filtre_wmi", "version_ordinateur",
                          "version_utilisateur", "reglages"):
                if ga.get(champ) != gn.get(champ):
                    details.append(f"{champ} : {ga.get(champ)} → {gn.get(champ)}")
            la, ln = {_lien_txt(x) for x in ga["liens"]}, {_lien_txt(x) for x in gn["liens"]}
            details += [f"lien ajouté / modifié : {x}" for x in sorted(ln - la)]
            details += [f"lien retiré / modifié : {x}" for x in sorted(la - ln)]
            liens_mod = la != ln
            for titre, cle in (("filtrage de sécurité", "filtres"), ("délégation", "permissions")):
                plus, moins = set(gn[cle]) - set(ga[cle]), set(ga[cle]) - set(gn[cle])
                if plus or moins:
                    details.append(f"{titre} : " + " ; ".join([f"+ {x}" for x in sorted(plus)] + [f"− {x}" for x in sorted(moins)]))
            if not details:
                continue
        g = gn or ga
        out.append({"objet": f"GPO « {g['nom']} »", "cle": g["guid"], "nom": g["nom"],
                    "nature": "ajout" if ga is None else "suppression" if gn is None else "modification",
                    "details": details or [f"{len(g['liens'])} lien(s) ; extensions {', '.join(g['extensions']) or '—'}"],
                    "texte": g["nom"] + " " + " ".join(g["extensions"]), "genre": "gpo", "securite": gpo_securite(g),
                    "liens_modifies": liens_mod or (ga is None and bool(g["liens"])), "date_objet": g.get("modifie")})
    return out


def _lignes(texte):
    return [l.rstrip() for l in (texte or "").replace("\r\n", "\n").split("\n") if not IGNORER.match(l.rstrip())]


def _cles_lignes(lignes):
    """Clé de regroupement de chaque ligne : blocs englobants (indentation) ; un en-tête de bloc porte sa propre clé."""
    cles, pile = [], []
    for i, l in enumerate(lignes):
        ind, t = len(l) - len(l.lstrip()), l.strip()
        while pile and pile[-1][0] >= ind:
            pile.pop()
        suiv = lignes[i + 1] if i + 1 < len(lignes) else ""
        entete = bool(suiv.strip()) and (len(suiv) - len(suiv.lstrip())) > ind and t not in FINS
        chemin = [x[1] for x in pile] + ([t] if entete else [])
        cles.append(" > ".join(chemin) or "(global)")
        if entete:
            pile.append((ind, t))
    return cles


def _diff_texte(ancien, nouveau):
    if ancien is None or nouveau is None:
        l = _lignes(nouveau if ancien is None else ancien)
        return [{"objet": "(fichier entier)", "nature": "ajout" if ancien is None else "suppression",
                 "details": [f"{len(l)} ligne(s)"], "texte": "\n".join(l[:300])}]
    # comparaison PAR BLOC (vlan 20, interface 12, config firewall policy > edit 680…) : insensible aux blocs déplacés
    blocs = []
    for texte in (ancien, nouveau):
        lignes, b = _lignes(texte), {}
        for l, k in zip(lignes, _cles_lignes(lignes)):
            if l.strip() not in FINS:
                b.setdefault(k, []).append(l.strip())
        blocs.append(b)
    ba, bn = blocs
    out = []
    for cle in list(bn) + [k for k in ba if k not in bn]:
        a, n = ba.get(cle), bn.get(cle)
        if a == n:
            continue
        moins = list((collections.Counter(a or []) - collections.Counter(n or [])).elements())
        plus = list((collections.Counter(n or []) - collections.Counter(a or [])).elements())
        if not moins and not plus:                        # seul l'ordre des lignes a changé
            continue
        nature = ("ajout" if a is None and cle != "(global)" else
                  "suppression" if n is None and cle != "(global)" else "modification")
        details = [f"- {x}" for x in moins[:30]] + [f"+ {x}" for x in plus[:30]]
        if len(moins) > 30 or len(plus) > 30:
            details.append(f"… ({len(moins)} ligne(s) retirée(s), {len(plus)} ajoutée(s) au total)")
        out.append({"objet": cle, "nature": nature, "details": details, "texte": "\n".join(moins + plus)[:6000]})
    return out


def comparer(rel, ancien, nouveau, avant, apres, ref):
    ext = pathlib.PurePath(rel).suffix.lower()
    base = {"fichier": rel, "avant": avant.isoformat(timespec="seconds"), "apres": apres.isoformat(timespec="seconds"),
            "ref": ref}
    note = ""
    try:
        if ext == ".json":
            lst = _diff_json(rel, ancien, nouveau)
        elif ext == ".xml" and "<GPO" in (nouveau or ancien or "")[:300000]:
            lst = _diff_gpo(ancien, nouveau)
        else:
            lst = _diff_texte(ancien, nouveau)
    except Exception as e:  # noqa: BLE001 (format inattendu : repli ligne à ligne)
        lst, note = _diff_texte(ancien, nouveau), f"comparaison structurée impossible ({type(e).__name__}) : ligne à ligne"
    for c in lst:
        if note:
            c.setdefault("details", []).insert(0, note)
    return [{**base, **c} for c in lst]


# --- classement --------------------------------------------------------------------------------------------------

def classer(c):
    rel, obj, txt = c["fichier"].lower(), c["objet"], c.get("texte", "")
    tout = f"{rel}\n{obj}\n{txt}"
    if RX_ADMIN.search(tout):
        return "admin", "critique"
    if c.get("genre") == "ad":
        return ("compte-privilegie", "critique") if c.get("privilegie") else ("identite", "moyenne")
    if c.get("genre") == "gpo":
        return ("gpo-securite", "haute") if c.get("securite") or c.get("liens_modifies") else ("gpo", "moyenne")
    if RX_REGLE.search(f"{rel}\n{obj}"):
        if c["nature"] != "suppression" and RX_LARGE.search(txt) and RX_ACCEPT.search(txt):
            return "regle-pare-feu", "critique"
        return "regle-pare-feu", "haute"
    if RX_VPN.search(f"{rel}\n{obj}"):
        return "vpn", "haute"
    if RX_OBJET_FW.search(f"{rel}\n{obj}"):
        return "objet-pare-feu", "moyenne"
    if "/aruba/" in "/" + rel or RX_PORT.search(obj) or RX_PORT.search(txt[:2000]):
        if RX_NAC.search(txt) and c["nature"] != "ajout":
            return "port-switch", "haute"
        return "port-switch", "moyenne"
    if RX_VERSION.search(f"{obj}\n{txt[:500]}"):
        return "version", "basse"
    return "configuration", "basse"


def _equipements(rel):
    parts = pathlib.PurePosixPath(rel.replace("\\", "/")).parts
    out = set()
    for i, x in enumerate(parts):
        s = DATE_RX.sub("", pathlib.PurePosixPath(x).stem if i == len(parts) - 1 else x).strip("_-. ").lower()
        if len(s) < 3 or s in GENERIQUES or RX_GENERIQUE.match(s):
            continue
        out.add(s)
        segs = s.split("-")
        if len(segs) >= 3:
            out.add("-".join(segs[-2:]))
    return out


def _jetons_objet(c):
    j, o = set(), c.get("objet", "")
    for m in re.finditer(r"(?i)\bvlan\s+(\d+)", o):
        j.add(f"vlan {m.group(1)}")
    for m in re.finditer(r"(?i)\binterface\s+(\S+)", o):
        j.add(f"port {m.group(1).lower()}")
    politique = RX_REGLE.search(c["fichier"] + "\n" + o)
    if politique:
        for m in re.finditer(r"(?i)(?:edit|policyid)\s+\"?(\d+)", o):
            j.add(f"regle {m.group(1)}")
    if c.get("cle") and str(c["cle"]) not in ("(document)",):
        j.add(_norm(c["cle"]))
        if politique and str(c["cle"]).isdigit():
            j.add(f"regle {c['cle']}")
    if c.get("nom"):
        j.add(_norm(c["nom"]))
    m = re.match(r"(?i)edit\s+\"?([^\"]+)\"?$", o.split(" > ")[-1])
    if m:
        j.add(_norm(m.group(1)))
    return {x for x in j if len(x) >= 2 and not x.isdigit()}


# --- changements déclarés ------------------------------------------------------------------------------------------

def _entrees(p):
    texte = read_text(p, 5_000_000).replace("\r\n", "\n")
    s = p.suffix.lower()
    if s in (".yaml", ".yml"):
        d = yaml.safe_load(texte) or []
        if isinstance(d, dict):
            d = d.get("changements") or d.get("entrees") or [d]
        return [x for x in d if isinstance(x, dict)] if isinstance(d, list) else []
    if s == ".jsonl":
        return [x for x in (json.loads(l) for l in texte.splitlines() if l.strip()) if isinstance(x, dict)]
    if s == ".json":
        return [x for x in _elements(json.loads(texte.lstrip("﻿") or "[]")) if isinstance(x, dict)]
    if s == ".csv":
        return _csv(texte)
    _, corps = front_matter(texte)                   # Markdown : tableaux « | date | actifs | objet | » et puces datées
    out, entete = [], None
    for l in corps.splitlines():
        t = l.strip()
        if t.startswith("|"):
            cells = [x.strip() for x in t.strip("|").split("|")]
            if entete is None:
                if "date" in [_nk(x) for x in cells]:
                    entete = [_nk(x) for x in cells]
                continue
            if all(re.fullmatch(r":?-{2,}:?", x) for x in cells if x):
                continue
            out.append(dict(zip(entete, cells)))
            continue
        entete = None
        m = re.match(r"^[-*]\s+(\d{4}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2}(?::\d{2})?(?:[+-]\d{2}:\d{2})?)?)\s*[—–:|-]+\s*(.+)$", t)
        if m:
            out.append({"date": m.group(1), "objet": m.group(2)})
    return out


def declares(ch, marge_h=MARGE_H, decision_j=DECISION_J):
    out, notes = [], []
    marge = dt.timedelta(hours=marge_h)
    if ch.decisions.exists():
        for p in sorted(ch.decisions.glob("*.md")):
            if p.name.endswith(SUFFIXE_HUMAIN):
                continue
            side = p.with_name(p.name.removesuffix(".md") + SUFFIXE_HUMAIN)
            if not side.exists():
                continue
            try:
                fs, _ = front_matter(read_text(side, 65536).replace("\r\n", "\n"))
                fm, corps = front_matter(read_text(p, 2_000_000).replace("\r\n", "\n"))
            except OSError:
                continue
            if str(fs.get("decision") or "") != "approuve":
                continue
            d = _date(fs.get("date")) or dt.datetime.fromtimestamp(side.stat().st_mtime).astimezone()
            actifs = re.findall(r"(?m)^- \*\*Actifs\*\* : (.+)$", corps)
            plan = re.findall(r"(?ms)^## [^\n]*[Pp]lan[^\n]*\n(.*?)(?=^## |\Z)", corps)
            texte = " ".join([str(fm.get("titre") or "")] + actifs + [x[:20000] for x in plan])
            out.append({"origine": "dossier de décision", "ref": str(fm.get("id") or p.stem), "fichier": ch.rel(p),
                        "debut": d - marge, "fin": d + dt.timedelta(days=decision_j), "texte": _norm(texte),
                        "resume": _court(fm.get("titre") or p.stem, 160)})
    for base in ch.journaux:
        if not base.exists():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file() or p.name.startswith(("_", ".")) or p.suffix.lower() not in (".yaml", ".yml", ".json", ".jsonl", ".md", ".csv"):
                continue
            try:
                entrees = _entrees(p)
            except (OSError, ValueError, yaml.YAMLError) as e:
                notes.append(f"{ch.rel(p)} illisible ({type(e).__name__})")
                continue
            for e in entrees:
                brut = _g(e, "date", "horodatage", "debut", "quand")
                d = _date(brut)
                if not d:
                    continue
                f = _date(_g(e, "fin")) or (d + dt.timedelta(days=1) if _jour_seul(brut) else d)
                actifs = _liste_txt(_g(e, "actifs", "actif", "equipements", "equipement", "cibles", "perimetre"))
                objet = str(_g(e, "objet", "description", "changement", "titre", "resume", defaut=""))
                out.append({"origine": "journal de changement", "ref": str(_g(e, "reference", "ref", "id", defaut="") or ""),
                            "fichier": ch.rel(p), "debut": d - marge, "fin": f + marge,
                            "texte": _norm(" ".join(actifs) + " " + objet), "resume": _court(objet, 160),
                            "auteur": str(_g(e, "auteur", "par", defaut=""))})
    return out, notes


def rapprocher(c, decl):
    avant, apres = _date(c["avant"]), _date(c["apres"])
    eq, ob = c["jetons_equipement"], c["jetons_objet"]
    meilleur, niveau = None, 0
    for d in decl:
        if d["fin"] < avant or d["debut"] > apres:
            continue
        e_ok = any(_contient(d["texte"], x) for x in eq)
        o_ok = any(_contient(d["texte"], x) for x in ob)
        n = 2 if o_ok and (e_ok or not eq) else 1 if (e_ok or o_ok) else 0
        if n > niveau:
            meilleur, niveau = d, n
    c["statut"] = STATUTS[niveau]
    if meilleur:
        c["declaration"] = {k: meilleur.get(k) for k in ("origine", "ref", "fichier", "resume")}


# --- alertes --------------------------------------------------------------------------------------------------------

def correler(ch, changements, fenetre_h):
    if fenetre_h <= 0 or not ch.alertes.exists() or not changements:
        return 0
    f = dt.timedelta(hours=fenetre_h)
    debut = min(_date(c["avant"]) for c in changements) - f
    fin = max(_date(c["apres"]) for c in changements) + f
    alertes = []
    for p in sorted(ch.alertes.rglob("*")):
        if not p.is_file() or p.suffix.lower() not in (".json", ".jsonl", ".csv") or p.stat().st_size > MAX_FICHIER:
            continue
        if dt.datetime.fromtimestamp(p.stat().st_mtime).astimezone() < debut - dt.timedelta(days=2):
            continue
        try:
            entrees = _entrees(p)
        except (OSError, ValueError) as e:  # noqa: F841
            continue
        parts = p.relative_to(ch.alertes).parts
        src = parts[0] if len(parts) > 1 else "alertes"
        for e in entrees[:100000]:
            d = _date(_g(e, "horodatage", "date", "timestamp", "@timestamp", "time", "heure", "occurred", "detectiontime"))
            if not d or not debut <= d <= fin:
                continue
            hote = _g(e, "hote", "host", "hostname", "machine", "computer", "ordinateur", "device", "agent", defaut="")
            hote = str(_g(hote, "name", "hostname", defaut="") if isinstance(hote, dict) else hote)
            titre = str(_g(e, "titre", "title", "regle", "rule", "message", "detection", "nom", "name", "description", defaut=""))
            alertes.append({"date": d, "source": str(_g(e, "source", "outil", "produit", defaut=src)), "hote": hote,
                            "titre": titre, "gravite": str(_g(e, "gravite", "severity", "niveau", "level", defaut="")),
                            "texte": _norm(f"{hote} {titre}")})
    n = 0
    for c in changements:
        a0, a1 = _date(c["avant"]) - f, _date(c["apres"]) + f
        motifs = [x for x in c["jetons_equipement"] | c["jetons_objet"] if len(x) >= 4]
        trouves = sorted((a for a in alertes if a0 <= a["date"] <= a1 and any(_contient(a["texte"], m) for m in motifs)),
                         key=lambda a: a["date"])
        if trouves:
            c["nb_alertes"] = len(trouves)
            c["alertes"] = [{"date": a["date"].isoformat(timespec="minutes"), "source": a["source"], "hote": a["hote"][:80],
                             "titre": a["titre"][:160], "gravite": a["gravite"]} for a in trouves[:5]]
            n += 1
    return n


# --- collecte des versions -------------------------------------------------------------------------------------------

def _git(top, *args, binaire=False, env=None):
    e = {**os.environ, "GIT_OPTIONAL_LOCKS": "0", "LC_ALL": "C", "GIT_TERMINAL_PROMPT": "0", **(env or {})}
    r = subprocess.run(["git", "-c", "safe.directory=*", "-c", "core.fsmonitor=false", "-c", "core.quotepath=off",
                        "-C", str(top), *args], capture_output=True, timeout=180, stdin=subprocess.DEVNULL, env=e)
    if r.returncode != 0:
        raise RuntimeError(f"git {args[0]} : {r.stderr.decode('utf-8', 'replace').strip()[:300]}")
    return r.stdout if binaire else r.stdout.decode("utf-8", "replace")


def depot_git(conf):
    if not shutil.which("git") or not conf.exists():
        return None, None
    try:
        top = pathlib.Path(_git(conf, "rev-parse", "--show-toplevel").strip()).resolve()
        _git(top, "rev-parse", "--verify", "HEAD")
        spec = str(conf.resolve().relative_to(top))
    except (RuntimeError, OSError, ValueError, subprocess.SubprocessError):
        return None, None
    return top, ("." if spec in ("", ".") else spec)


def _retenu(rel):
    p = pathlib.PurePosixPath(rel)
    return (p.suffix.lower() in EXT and not p.name.startswith(("_", ".")) and p.name != "manifest.json"
            and ".git" not in p.parts)


def _analyse_git(ch, top, spec, etat, now):
    tete = _git(top, "rev-parse", "HEAD").strip()
    nouvel = {"mode": "git", "date": now.isoformat(timespec="seconds"), "commit": tete, "chemin": spec}
    base = etat.get("commit") if etat.get("mode") == "git" else None
    if not base:
        return [], nouvel, [f"référence établie au commit {tete[:12]}"], None
    if base == tete:
        return [], nouvel, [], None
    try:
        _git(top, "cat-file", "-e", f"{base}^{{commit}}")
    except RuntimeError:
        return [], nouvel, [f"commit de référence {base[:12]} introuvable (historique réécrit ?) : nouvelle référence"], None
    prefixe = "" if spec == "." else spec.rstrip("/") + "/"

    def rel_de(chemin):
        return chemin[len(prefixe):] if prefixe and chemin.startswith(prefixe) else chemin

    def heure(rev):
        return _date(_git(top, "log", "-1", "--format=%cI", rev).strip())
    lignes = [l.split("\t") for l in _git(top, "log", "--reverse", "--first-parent", "--format=%H%x09%P%x09%cI",
                                          f"{base}..{tete}", "--", spec).splitlines() if l.strip()]
    notes = []
    if len(lignes) > MAX_COMMITS:
        notes.append(f"{len(lignes)} commits depuis la dernière analyse : comparaison directe {base[:12]} → {tete[:12]}")
        etapes = [(base, tete, heure(base), heure(tete))]
    else:
        etapes = [(x[1].split()[0], x[0], heure(x[1].split()[0]), _date(x[2])) for x in lignes if len(x) >= 3 and x[1].strip()]
    changements = []
    for p, c, avant, apres in etapes:
        entrees = []
        for l in _git(top, "diff-tree", "-r", "-M", "--no-commit-id", "--name-status", p, c, "--", spec).splitlines():
            parts = l.split("\t")
            st = parts[0][:1]
            if st == "R" and len(parts) >= 3:
                entrees.append(("M", parts[1], parts[2]))
            elif st in "AMDT" and len(parts) >= 2:
                entrees.append(({"T": "M"}.get(st, st), parts[1], parts[1]))
        ajouts = {cle_logique(x[2]): x for x in entrees if x[0] == "A"}
        suppr = {cle_logique(x[1]): x for x in entrees if x[0] == "D"}
        finales = [x for x in entrees if x[0] == "M"]
        arbre_p = arbre_c = None
        for k, x in ajouts.items():
            if k in suppr:
                finales.append(("M", suppr.pop(k)[1], x[2]))
                continue
            if DATE_RX.search(x[2]):                       # nouvelle collecte datée : comparer à la précédente
                arbre_p = arbre_p if arbre_p is not None else _git(top, "ls-tree", "-r", "--name-only", p, "--", spec).splitlines()
                anciens = sorted(y for y in arbre_p if cle_logique(y) == k)
                if anciens:
                    finales.append(("M", anciens[-1], x[2]))
                    continue
            finales.append(("A", None, x[2]))
        for k, x in suppr.items():
            if DATE_RX.search(x[1]):                       # ancienne collecte datée retirée, une plus récente existe
                arbre_c = arbre_c if arbre_c is not None else _git(top, "ls-tree", "-r", "--name-only", c, "--", spec).splitlines()
                if any(cle_logique(y) == k for y in arbre_c):
                    continue
            finales.append(("D", x[1], None))
        for st, ancien, nouveau in finales:
            rel = rel_de(nouveau or ancien)
            if not _retenu(rel):
                continue
            try:
                a_txt = _decoder(_git(top, "show", f"{p}:{ancien}", binaire=True)) if ancien else None
                n_txt = _decoder(_git(top, "show", f"{c}:{nouveau}", binaire=True)) if nouveau else None
            except RuntimeError as e:
                notes.append(f"{rel} : lecture impossible ({e})")
                continue
            if len(a_txt or "") > MAX_FICHIER or len(n_txt or "") > MAX_FICHIER:
                notes.append(f"{rel} : trop gros, ignoré")
                continue
            changements += comparer(rel, a_txt, n_txt, avant or now, apres or now, f"commit {c[:12]}")
    periode = (etapes[0][2] if etapes else None, etapes[-1][3] if etapes else None)
    return changements, nouvel, notes, periode


def _versions_courantes(ch):
    choix = {}
    if not ch.conf.exists():
        return {}
    for p in ch.conf.rglob("*"):
        rel = str(p.relative_to(ch.conf))
        if not p.is_file() or not _retenu(rel):
            continue
        rang = ("".join("".join(x) for x in DATE_RX.findall(rel)), p.stat().st_mtime)
        k = cle_logique(rel)
        if k not in choix or rang > choix[k][0]:
            choix[k] = (rang, rel, p)
    return {k: (rel, p) for k, (_, rel, p) in choix.items()}


def _analyse_empreintes(ch, etat, now):
    inst = ch.etat / "instantane"
    inst.mkdir(parents=True, exist_ok=True)
    precedent = etat.get("fichiers") if etat.get("mode") == "empreintes" else None
    avant = _date(etat.get("date")) if precedent is not None else None
    courants = _versions_courantes(ch)
    nouveau, changements, notes = {}, [], []
    for k, (rel, p) in sorted(courants.items()):
        st = p.stat()
        if st.st_size > MAX_FICHIER:
            notes.append(f"{rel} : trop gros, ignoré")
            if precedent and k in precedent:
                nouveau[k] = precedent[k]
            continue
        donnees = p.read_bytes()
        sha = hashlib.sha256(donnees).hexdigest()
        nouveau[k] = {"rel": rel, "sha": sha, "mtime": st.st_mtime}
        if not (inst / sha).exists():
            (inst / sha).write_bytes(donnees)          # copie de la version EXPURGÉE, hors index (99_ADMIN)
        if precedent is None:
            continue
        anc = precedent.get(k)
        if anc and anc["sha"] == sha:
            continue
        apres = dt.datetime.fromtimestamp(st.st_mtime).astimezone()
        a_txt = None
        if anc:
            if not (inst / anc["sha"]).exists():
                notes.append(f"{rel} : version précédente introuvable dans l'instantané")
                continue
            a_txt = _decoder((inst / anc["sha"]).read_bytes())
        changements += comparer(rel, a_txt, _decoder(donnees), avant or apres, max(apres, avant or apres),
                                f"empreinte {sha[:12]}")
    for k, anc in (precedent or {}).items():
        if k not in courants:
            f = inst / anc["sha"]
            changements += comparer(anc["rel"], _decoder(f.read_bytes()) if f.exists() else "", None, avant or now, now,
                                    "fichier disparu")
    gardes = {v["sha"] for v in nouveau.values()}
    for f in inst.iterdir():
        if f.is_file() and f.name not in gardes:
            f.unlink()
    nouvel = {"mode": "empreintes", "date": now.isoformat(timespec="seconds"), "fichiers": nouveau}
    if precedent is None:
        notes.append(f"référence établie ({len(nouveau)} fichier(s))")
    return changements, nouvel, notes, (avant, now)


# --- analyse et rapports ----------------------------------------------------------------------------------------------

def _lire_etat(ch):
    f = ch.etat / "etat.json"
    try:
        return json.loads(f.read_text(encoding="utf-8")) if f.exists() else {}
    except (OSError, ValueError):
        return {}


def analyser(ch=None, maintenant_=None, alertes=True, fenetre_h=None, reference=False):
    ch = ch or Chemins()
    now = maintenant_ or maintenant()
    ch.etat.mkdir(parents=True, exist_ok=True)
    verrou = open(ch.etat / "drift.lock", "w")
    try:
        fcntl.flock(verrou, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        verrou.close()
        raise RuntimeError("une analyse d'écarts est déjà en cours") from None
    try:
        etat = {} if reference else _lire_etat(ch)
        top, spec = depot_git(ch.conf)
        if top:
            changements, nouvel, notes, periode = _analyse_git(ch, top, spec, etat, now)
            mode = f"git ({spec})"
        else:
            changements, nouvel, notes, periode = _analyse_empreintes(ch, etat, now)
            mode = "empreintes"
        decl, n_decl = [], []
        nb_corr = 0
        if changements:
            decl, n_decl = declares(ch)
            for c in changements:
                c["categorie"], c["criticite"] = classer(c)
                c["jetons_equipement"] = _equipements(c["fichier"])
                c["jetons_objet"] = _jetons_objet(c)
                rapprocher(c, decl)
            if alertes:
                nb_corr = correler(ch, changements, ALERTES_H if fenetre_h is None else fenetre_h)
            changements.sort(key=lambda c: (STATUTS.index(c["statut"]), ORDRE.index(c["criticite"]), c["fichier"], c["objet"]))
        res = {"date": now.isoformat(timespec="seconds"), "mode": mode, "notes": notes + n_decl,
               "periode": [x.isoformat(timespec="seconds") if x else None for x in (periode or (None, None))],
               "reference": not changements and any(n.startswith("référence") or "nouvelle référence" in n for n in notes),
               "nb_declarations": len(decl), "nb_correles": nb_corr, "compteurs": compteurs(changements),
               "rapport": None, "synthese": None,
               "changements": [_compact(c) for c in changements[:500]]}
        if changements:
            res["rapport"], res["synthese"] = ecrire_rapports(ch, res, changements, now)
        _ecrire(ch.etat / "etat.json", json.dumps(nouvel, ensure_ascii=False, indent=1), 0o660)
        _ecrire(ch.etat / "derniere.json", json.dumps(res, ensure_ascii=False, indent=1, default=str), 0o660)
        journal({"outil": "si-drift", "mode": mode, "changements": len(changements),
                 "non_declares": res["compteurs"]["statut"].get("non-declare", 0), "rapport": res["rapport"]})
        return res
    finally:
        verrou.close()


def _compact(c):
    return {k: c.get(k) for k in ("fichier", "objet", "nature", "categorie", "criticite", "statut", "avant", "apres", "ref",
                                  "declaration", "nb_alertes", "alertes", "date_objet")} | {"details": (c.get("details") or [])[:12]}


def compteurs(changements):
    out = {"total": len(changements), "statut": collections.Counter(), "criticite": collections.Counter(),
           "categorie": collections.Counter(), "non_declares_par_criticite": collections.Counter(),
           "domaine": collections.Counter()}
    for c in changements:
        out["statut"][c["statut"]] += 1
        out["criticite"][c["criticite"]] += 1
        out["categorie"][c["categorie"]] += 1
        if c["statut"] == "non-declare":
            out["non_declares_par_criticite"][c["criticite"]] += 1
        parts = pathlib.PurePosixPath(c["fichier"].replace("\\", "/")).parts
        out["domaine"]["/".join(parts[:2]) if len(parts) > 2 else parts[0]] += 1
    return {k: (dict(v) if isinstance(v, collections.Counter) else v) for k, v in out.items()}


def _entete(d):
    return "---\n" + yaml.safe_dump(d, allow_unicode=True, sort_keys=False, width=1000) + "---\n\n"


LIB_STATUT = {"non-declare": "NON DÉCLARÉ", "declare-partiel": "déclaré (rapprochement partiel)", "declare": "déclaré"}


def ecrire_rapports(ch, res, changements, now):
    horo = f"{now:%Y-%m-%d_%H%M}"
    p0, p1 = res["periode"]
    k = res["compteurs"]
    L = [_entete({"titre": f"Écarts de configuration du {now:%Y-%m-%d}", "type": "rapport-ecarts",
                  "date": now.date().isoformat(), "genere_par": "si-drift", "diffusion": "local"}),
         f"# Écarts de configuration — {now:%Y-%m-%d %H:%M}", "",
         f"> Comparaison des collectes de `40_CONFIGURATIONS/EXPURGE` (mode {res['mode']}) entre {p0 or '?'} et "
         f"{p1 or '?'}. Rapport généré, **à vérifier** : l'outil ne modifie ni n'annule rien. Un changement « non "
         "déclaré » n'a été rapproché d'aucun dossier de décision approuvé ni d'aucune entrée de journal de changement "
         "sur la période (± tolérance).", "",
         "## Synthèse", "", "| Criticité | Total | Non déclarés |", "|---|---|---|"]
    for cr in ORDRE:
        if k["criticite"].get(cr):
            L.append(f"| {cr} | {k['criticite'][cr]} | {k['non_declares_par_criticite'].get(cr, 0)} |")
    L += ["", f"- Changements : {k['total']} ; non déclarés : {k['statut'].get('non-declare', 0)} ; partiels : "
          f"{k['statut'].get('declare-partiel', 0)} ; déclarés : {k['statut'].get('declare', 0)}",
          f"- Déclarations examinées : {res['nb_declarations']} ; changements corrélés à des alertes : {res['nb_correles']}"]
    if res["notes"]:
        L += ["- Remarques : " + " ; ".join(res["notes"][:20])]
    for statut, titre in (("non-declare", "Changements NON déclarés (à examiner)"),
                          ("declare-partiel", "Changements à rapprochement partiel (actif reconnu, objet non cité)"),
                          ("declare", "Changements déclarés")):
        lst = [c for c in changements if c["statut"] == statut]
        L += ["", f"## {titre} ({len(lst)})", ""]
        if not lst:
            L.append("_Aucun._")
        for c in lst[:300]:
            L += [f"### [{c['criticite'].upper()}] {c['categorie']} — `{c['fichier']}` — {c['objet']} ({c['nature']})", "",
                  f"- Période : entre {c['avant']} et {c['apres']} ({c['ref']})"
                  + (f" ; date de l'objet : {c['date_objet']}" if c.get("date_objet") else "")]
            if c.get("declaration"):
                d = c["declaration"]
                L.append(f"- Rapproché de : {d['origine']} {d.get('ref') or ''} — {d.get('resume') or ''} (`{d['fichier']}`)")
            if c.get("alertes"):
                L.append(f"- Alertes dans la fenêtre ({c['nb_alertes']}) :")
                L += [f"  - {a['date']} [{a['source']}] {a['hote']} — {a['titre']} {a['gravite']}" for a in c["alertes"]]
            L += ["- Détail :", "", "```text"] + [str(x)[:400] for x in (c.get("details") or [])[:60]] + ["```", ""]
        if len(lst) > 300:
            L.append(f"_… {len(lst) - 300} changement(s) de plus (voir 99_ADMIN/ecarts/derniere.json)._")
    rapport = _ecrire(ch.sortie / f"{horo}_ecarts.md", redact("\n".join(L) + "\n")[0])
    S = [_entete({"titre": f"Synthèse des écarts de configuration du {now:%Y-%m-%d}", "type": "synthese-ecarts",
                  "date": now.date().isoformat(), "genere_par": "si-drift", "diffusion": "cloud-ok"}),
         f"# Synthèse des écarts de configuration — {now:%Y-%m-%d %H:%M}", "",
         "> Comptages seulement (aucun nom d'équipement, d'objet ni de détail). Le rapport détaillé est classé « local » "
         f"(`{ch.rel(rapport)}`, à consulter sur la station ou dans Open WebUI).", "",
         f"- Période analysée : {p0 or '?'} → {p1 or '?'} (mode {res['mode'].split(' ')[0]})",
         f"- Changements : {k['total']} — non déclarés : {k['statut'].get('non-declare', 0)}, partiels : "
         f"{k['statut'].get('declare-partiel', 0)}, déclarés : {k['statut'].get('declare', 0)}",
         f"- Non déclarés par criticité : " + (", ".join(f"{cr} {k['non_declares_par_criticite'][cr]}" for cr in ORDRE
                                               if k["non_declares_par_criticite"].get(cr)) or "aucun"),
         f"- Changements corrélés à des alertes : {res['nb_correles']}", "",
         "| Catégorie | Changements |", "|---|---|"]
    S += [f"| {cat} | {n} |" for cat, n in sorted(k["categorie"].items(), key=lambda x: -x[1])]
    S += ["", "| Domaine | Changements |", "|---|---|"]
    S += [f"| {dom} | {n} |" for dom, n in sorted(k["domaine"].items(), key=lambda x: -x[1])]
    synthese = _ecrire(ch.sortie / f"{horo}_synthese.md", redact("\n".join(S) + "\n")[0])
    return ch.rel(rapport), ch.rel(synthese)


def dernier(ch=None):
    ch = ch or Chemins()
    f = ch.etat / "derniere.json"
    try:
        return json.loads(f.read_text(encoding="utf-8")) if f.exists() else None
    except (OSError, ValueError):
        return None


def texte_compteurs(d):
    k = d.get("compteurs") or {}
    st = k.get("statut") or {}
    nd = k.get("non_declares_par_criticite") or {}
    return (f"Dernière analyse d'écarts : {d.get('date')} (mode {str(d.get('mode', '?')).split(' ')[0]}) — "
            f"{k.get('total', 0)} changement(s) ; non déclarés : {st.get('non-declare', 0)} "
            f"({', '.join(f'{c} {nd[c]}' for c in ORDRE if nd.get(c)) or 'aucun'}) ; partiels : "
            f"{st.get('declare-partiel', 0)} ; déclarés : {st.get('declare', 0)} ; corrélés à des alertes : "
            f"{d.get('nb_correles', 0)}." + (" Référence établie (première analyse)." if d.get("reference") else ""))


def texte_detail(d, maxi=40):
    L = [texte_compteurs(d)]
    if d.get("rapport"):
        L.append(f"Rapport détaillé : {d['rapport']}")
    for c in (d.get("changements") or [])[:maxi]:
        decl = c.get("declaration") or {}
        L.append(f"- [{c['criticite']}] {LIB_STATUT.get(c['statut'], c['statut'])} — {c['categorie']} — {c['fichier']} — "
                 f"{c['objet']} ({c['nature']})" + (f" ; rapproché de {decl.get('origine')} {decl.get('ref') or ''}" if decl else "")
                 + (f" ; {c['nb_alertes']} alerte(s)" if c.get("nb_alertes") else ""))
        L += [f"    {str(x)[:200]}" for x in (c.get("details") or [])[:4]]
    if len(d.get("changements") or []) > maxi:
        L.append(f"… {len(d['changements']) - maxi} de plus (voir le rapport)")
    return redact("\n".join(L))[0]


# --- auto-test ------------------------------------------------------------------------------------------------------

def _preparer(ex, racine):
    for sous, cible in (("memoire", "80_MEMOIRE_OPERATIONNELLE"), ("alertes", "50_OBSERVABILITE/alertes")):
        if (ex / sous).exists():
            shutil.copytree(ex / sous, racine / cible, dirs_exist_ok=True)
            for p in (racine / cible).rglob("*"):
                if p.is_file():
                    os.utime(p, None)                  # alertes « récentes » (filtre par date de modification)


def _poser(src, conf, quand):
    """Remplace le contenu de conf par celui de src (hors .git) et date les fichiers."""
    for p in list(conf.rglob("*")) if conf.exists() else []:
        if p.is_file() and ".git" not in p.relative_to(conf).parts:
            p.unlink()
    shutil.copytree(src, conf, dirs_exist_ok=True)
    for p in conf.rglob("*"):
        if p.is_file() and ".git" not in p.relative_to(conf).parts:
            os.utime(p, (quand.timestamp(), quand.timestamp()))


def _verifier(res, nom_mode, ok):
    ch_ = res["changements"]

    def un(fichier, motif):
        return next((c for c in ch_ if fichier in c["fichier"] and re.search(motif, c["objet"])), None)
    r690, r680 = un("firewall_policy", r"\b690\b"), un("firewall_policy", r"\b680\b")
    v120, adm = un("aruba", r"vlan 920"), un("groupes", r"Admins du domaine")
    ok(f"{nom_mode} : règle 690 (accept all/ALL) critique, non couverte (seul le pare-feu est cité : partiel)",
       r690 and r690["criticite"] == "critique" and r690["statut"] == "declare-partiel")
    ok(f"{nom_mode} : règle 680 déclarée (journal de changement)", r680 and r680["statut"] == "declare")
    ok(f"{nom_mode} : VLAN 920 déclaré (dossier de décision approuvé)", v120 and v120["statut"] == "declare")
    ok(f"{nom_mode} : Admins du domaine = compte privilégié critique non déclaré, corrélé à une alerte",
       adm and adm["categorie"] == "compte-privilegie" and adm["statut"] == "non-declare" and (adm.get("nb_alertes") or 0) >= 1)
    ok(f"{nom_mode} : rapports écrits (local + synthèse cloud-ok)", res["rapport"] and res["synthese"])


def selftest():
    ex = GRAPH_DIR / "exemples" / "ecarts"
    controles = []

    def ok(nom, cond):
        controles.append((nom, bool(cond)))
    t0 = dt.datetime.fromisoformat("2026-10-23T03:00:00+02:00")
    t1 = dt.datetime.fromisoformat("2026-10-24T03:00:00+02:00")
    with tempfile.TemporaryDirectory() as tmp:
        racine = pathlib.Path(tmp) / "empreintes"
        ch = Chemins(racine)
        _preparer(ex, racine)
        _poser(ex / "avant", ch.conf, t0)
        r0 = analyser(ch, t0 + dt.timedelta(minutes=5))
        ok("empreintes : première analyse = référence, aucun changement", r0["compteurs"]["total"] == 0)
        _poser(ex / "apres", ch.conf, t1)
        r1 = analyser(ch, t1 + dt.timedelta(minutes=5))
        _verifier(r1, "empreintes", ok)
        synth = (racine / r1["synthese"]).read_text(encoding="utf-8") if r1["synthese"] else ""
        ok("synthèse cloud-ok sans nom d'équipement", "diffusion: cloud-ok" in synth and "fw-ex" not in synth.lower()
           and "admins du domaine" not in synth.lower())
        r2 = analyser(ch, t1 + dt.timedelta(hours=1))
        ok("empreintes : analyse suivante sans changement", r2["compteurs"]["total"] == 0)
        if shutil.which("git"):
            racine = pathlib.Path(tmp) / "git"
            ch = Chemins(racine)
            _preparer(ex, racine)
            ch.conf.mkdir(parents=True, exist_ok=True)
            ident = ["-c", "user.name=si-drift-selftest", "-c", "user.email=selftest@localhost", "-c", "commit.gpgsign=false"]
            _git(ch.conf, "init", "-q")
            for src, quand in ((ex / "avant", t0), (ex / "apres", t1)):
                _poser(src, ch.conf, quand)
                env = {"GIT_AUTHOR_DATE": quand.isoformat(), "GIT_COMMITTER_DATE": quand.isoformat()}
                _git(ch.conf, "add", "-A", env=env)
                _git(ch.conf, *ident, "commit", "-q", "-m", f"collecte {quand:%Y-%m-%d}", env=env)
                if quand == t0:
                    r0 = analyser(ch, t0 + dt.timedelta(minutes=5))
                    ok("git : première analyse = référence", r0["compteurs"]["total"] == 0 and r0["mode"].startswith("git"))
            _verifier(analyser(ch, t1 + dt.timedelta(minutes=5)), "git", ok)
        else:
            print("  [..]  git absent : mode git non testé")
    for nom, r in controles:
        print(f"  [{'OK' if r else 'KO'}]  {nom}")
    return 0 if all(r for _, r in controles) else 1


# --- commande -------------------------------------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(prog="si-drift", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd")
    a_ = sp.add_parser("analyser", help="compare la collecte courante à la précédente (défaut)")
    for x in (ap, a_):
        x.add_argument("--sans-alertes", action="store_true", help="pas de corrélation avec 50_OBSERVABILITE/alertes")
        x.add_argument("--fenetre-alertes", type=int, default=None, help=f"heures autour du changement (défaut {ALERTES_H})")
        x.add_argument("--reference", action="store_true", help="repart de l'état actuel sans rien signaler")
    d_ = sp.add_parser("dernier", help="résultat de la dernière analyse")
    d_.add_argument("--detail", action="store_true")
    sp.add_parser("selftest")
    a = ap.parse_args()
    try:
        if a.cmd == "selftest":
            sys.exit(selftest())
        if a.cmd == "dernier":
            d = dernier()
            print((texte_detail(d, 200) if a.detail else texte_compteurs(d)) if d else "Aucune analyse d'écarts.")
            return
        res = analyser(alertes=not a.sans_alertes, fenetre_h=a.fenetre_alertes, reference=a.reference)
        print(texte_compteurs(res))
        for n in res["notes"]:
            print(f"  note : {n}")
        if res["rapport"]:
            print(f"Rapport : {res['rapport']}\nSynthèse (cloud-ok) : {res['synthese']}")
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as err:
        sys.exit(f"Refus / erreur : {err}")


if __name__ == "__main__":
    main()
