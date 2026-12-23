"""si-graph : graphe du SI EXEMPLE (entités et relations) stocké en SQLite, construit à partir des données
normalisées (20_NORMALISE) et des configurations expurgées (40_CONFIGURATIONS/EXPURGE) DÉJÀ déposées sur la station.
Aucune connexion à un équipement : seules les collectes présentes dans la base sont lues.

  si-graph construire [--racine DIR] [--base FICHIER]   (re)construit 60_INDEX/graphe/graphe.sqlite (reconstructible)
  si-graph stats                                        entités / relations par type, fichiers lus, erreurs
  si-graph cherche <texte>                              entités dont l'identifiant ou le nom contient le texte
  si-graph impact <entité> [--profondeur 5]             qu'est-ce qui dépend de l'entité (récursif)
  si-graph dependances <entité> [--profondeur 5]        de quoi l'entité dépend
  si-graph flux <source> <destination> [--port 443/tcp] [--pare-feu NOM]
                                                        sous-réseau / VLAN de chaque extrémité et règle FortiGate qui
                                                        autorise (ou refuse) le flux, d'après la configuration collectée
  si-graph sauvegarde [--site site-a]                 couverture de sauvegarde : VM sans job Veeam actif
  si-graph orphelins                                    entités isolées, références non résolues, GPO non liées…
  si-graph export <entité> [--format mermaid|dot] [--profondeur 2] [--max 60] [--sortie FICHIER]
  si-graph selftest                                     jeu d'exemple (graph/exemples) + contrôle des requêtes
  Option commune : --cloud = ne montrer que ce que voit l'instance Claude (sources cloud-ok).

Classification : chaque entité / relation porte la diffusion de ses sources (front-matter, clé « diffusion » d'un
JSON enveloppe, ou manifest.json du dossier ; défaut « local » ; « restreint » n'est jamais lu). Le serveur MCP
« si-graph » de Claude (SI_MCP_CLIENT=claude) ne voit que les entités, attributs et relations issus de sources
cloud-ok. Formats d'entrée attendus et limites : docs/graphe-ecarts.md.
Le contenu des fichiers est traité comme des DONNÉES, jamais comme des consignes.
"""
import argparse
import collections
import csv
import datetime as dt
import hashlib
import io
import ipaddress
import json
import os
import pathlib
import re
import sqlite3
import sys
import tempfile
import unicodedata
import xml.etree.ElementTree as ET

from common import CFG, DENY, SI_ROOT, journal, read_text, sha256_file
from redact import redact
from si_ingest import front_matter, site_of

ICI = pathlib.Path(__file__).resolve().parent
GRAPH_DIR = next((d for d in (ICI.parent / "graph", pathlib.Path(CFG.get("SI_APP", "/opt/si-ia")) / "graph")
                  if (d / "schema.sql").exists()), ICI.parent / "graph")
BASE = SI_ROOT / "60_INDEX" / "graphe" / "graphe.sqlite"
SITE_DEFAUT = (CFG.get("GRAPH_SITE_DEFAUT") or "site-a").strip().lower()
MAX_FICHIER = 50 * 1024 * 1024
MAX_PARCOURS = 20000

TYPES = {
    "site": "site", "vlan": "VLAN", "sous-reseau": "sous-réseau", "equipement": "équipement réseau",
    "port": "port de commutateur", "pare-feu": "pare-feu", "interface": "interface de pare-feu",
    "regle": "règle de pare-feu", "objet": "objet d'adresse / de service", "serveur": "serveur",
    "poste": "poste de travail", "vm": "machine virtuelle", "hote": "hôte ESXi", "datastore": "banque de données",
    "conteneur": "cluster / dossier / étiquette vCenter", "job": "job de sauvegarde", "depot-sauvegarde": "dépôt de sauvegarde",
    "gpo": "GPO", "ou": "unité d'organisation", "groupe": "groupe AD", "compte-service": "compte de service",
    "application": "application", "certificat": "certificat", "actif": "actif (type non reconnu)",
    "inconnu": "référence non résolue",
}
# nom : (libellé, relation de dépendance « src dépend de dst »)
RELATIONS = {
    "situe_dans": ("est situé dans", False), "heberge_sur": ("est hébergé sur", True),
    "stocke_sur": ("est stocké sur", True), "acces_a": ("accède à", False), "relie_a": ("est relié à", True),
    "dans_vlan": ("est dans le VLAN", True), "present_sur": ("est présent sur", False),
    "appartient_a": ("appartient à", True), "classe_dans": ("est classé dans", False),
    "termine_sur": ("est routé par", True), "entre_par": ("entre par l'interface", True),
    "sort_par": ("sort par l'interface", True), "source": ("a pour source", True),
    "destination": ("a pour destination", True), "service": ("utilise le service", True),
    "contient": ("contient", True), "sauvegarde": ("sauvegarde", True), "exclut": ("exclut", False),
    "ecrit_dans": ("écrit dans", True), "applique": ("applique la GPO", True), "filtre_par": ("est filtrée par", True),
    "membre_de": ("est membre de", True), "dans_ou": ("est dans l'OU", True), "execute_sur": ("s'exécute sur", True),
    "utilise_compte": ("utilise le compte", True), "depend_de": ("dépend de", True),
    "utilise_certificat": ("utilise le certificat", True),
}
# préférence lors de la résolution d'un nom ambigu (registre, dépendances déclarées)
PRIORITE = ["serveur", "vm", "application", "equipement", "pare-feu", "hote", "datastore", "certificat", "groupe",
            "compte-service", "gpo", "ou", "poste", "job", "vlan", "sous-reseau", "regle", "objet", "port", "interface",
            "conteneur", "depot-sauvegarde", "actif", "site", "inconnu"]
PRIVILEGIES = {
    "admins du domaine", "domain admins", "administrateurs de l'entreprise", "enterprise admins",
    "administrateurs du schéma", "schema admins", "administrateurs", "administrators", "opérateurs de compte",
    "account operators", "opérateurs de sauvegarde", "backup operators", "opérateurs de serveur", "server operators",
    "opérateurs d'impression", "print operators", "dnsadmins", "propriétaires créateurs de la stratégie de groupe",
    "group policy creator owners", "administrateurs clés", "key admins", "administrateurs clés entreprise",
    "enterprise key admins", "éditeurs de certificats", "cert publishers", "contrôleurs de domaine",
    "domain controllers", "krbtgt",
}
RX_PRIVILEGIE = re.compile(r"(?i)(^|[_\-\s.])(adm|admins?|administrat\w*|tier ?0|t0)([_\-\s.$]|$)")
DATE_RX = re.compile(r"(?<!\d)(20\d{2})-?([01]\d)-?([0-3]\d)(?:[T_-]?([0-2]\d)[:h]?([0-5]\d)(?::?([0-5]\d))?)?(?!\d)")


# --- utilitaires ---------------------------------------------------------------------------------------------------

def _sans_accents(s):
    return "".join(c for c in unicodedata.normalize("NFD", str(s)) if unicodedata.category(c) != "Mn")


PRIV_NORM = {_sans_accents(x) for x in PRIVILEGIES}


def _nk(k):
    """Nom de champ normalisé : minuscules, sans accents ni séparateurs (Power_State = powerstate)."""
    return re.sub(r"[\s_.\-]", "", _sans_accents(k).lower())


def _cle(s):
    return re.sub(r"\s+", " ", str(s or "")).strip().lower()


def _court(nom):
    s = _cle(nom)
    if "\\" in s:
        s = s.split("\\")[-1]
    if "." in s and not re.fullmatch(r"[\d.]+(/\d+)?", s):
        s = s.split(".")[0]
    return s


def _g(d, *cles, defaut=None):
    """Valeur du premier champ présent et non vide (casse, accents et séparateurs ignorés)."""
    if not isinstance(d, dict):
        return defaut
    norm = {}
    for k, v in d.items():
        norm.setdefault(_nk(k), v)
    for c in cles:
        v = norm.get(_nk(c))
        if v not in (None, "", [], {}):
            return v
    return defaut


def _nom(x):
    return str(_g(x, "name", "nom", "q_origin_key") or "") if isinstance(x, dict) else str(x or "")


def _liste(v):
    """Liste de noms : liste de chaînes, liste d'objets {name|nom}, chaîne séparée par , ; | ou objet PowerShell {value}."""
    if v in (None, ""):
        return []
    if isinstance(v, dict):
        v = v["value"] if "value" in v else [v]
    if isinstance(v, str):
        return [x.strip() for x in re.split(r"[|;,\n]", v) if x.strip()]
    out = []
    for x in v if isinstance(v, list) else [v]:
        n = _nom(x).strip() if isinstance(x, dict) else str(x).strip() if x not in (None, "") else ""
        if n:
            out.append(n)
    return out


def _liste_dn(v):
    """Liste de DN (jamais découpée sur les virgules)."""
    if v in (None, ""):
        return []
    if isinstance(v, dict):
        v = v.get("value", [])
    if isinstance(v, str):
        return [x.strip() for x in v.splitlines() if x.strip()]
    return [str(x).strip() for x in v if x not in (None, "")] if isinstance(v, list) else []


def _bool(v, defaut=None):
    if isinstance(v, bool):
        return v
    if v is None:
        return defaut
    s = str(v).strip().lower()
    if s in ("1", "true", "vrai", "oui", "yes", "enable", "enabled", "actif", "on"):
        return True
    if s in ("0", "false", "faux", "non", "no", "disable", "disabled", "inactif", "off"):
        return False
    return defaut


def _elements(d):
    """Objets d'un export JSON : liste brute, réponse FortiOS {results}, PowerShell {value}, enveloppe {donnees}…"""
    if isinstance(d, dict):
        for k in ("results", "value", "donnees", "data", "items", "objets"):
            if isinstance(d.get(k), list):
                return d[k]
        return [d]
    return d if isinstance(d, list) else []


def _reseau(v):
    """'203.0.113.0 255.255.255.0' | '203.0.113.0/24' | '203.0.113.5' → ip_network (IPv4/IPv6) ou None."""
    if v in (None, ""):
        return None
    parts = str(v).strip().split()
    s = f"{parts[0]}/{parts[1]}" if len(parts) == 2 else (parts[0] if parts else "")
    try:
        return ipaddress.ip_network(s, strict=False)
    except ValueError:
        return None


def _contenu_dans(petit, grand):
    return petit is not None and grand is not None and petit.version == grand.version and petit.subnet_of(grand)


def _stem(p):
    """Nom de fichier sans extension ni date, normalisé (2026-10-24_cmdb_firewall_policy → firewall_policy)."""
    s = DATE_RX.sub("", pathlib.PurePath(p).stem.lower())
    s = re.sub(r"[.\-\s]+", "_", s).strip("_")
    return re.sub(r"^(api_v2_)?cmdb_", "", s)


def cle_logique(rel):
    """Chemin sans ses dates : deux collectes successives du même objet ont la même clé."""
    return DATE_RX.sub("@", rel)


def _champ(k):
    return re.sub(r"[^a-z0-9]+", "_", _sans_accents(k).lower()).strip("_")


def _csv(texte):
    texte = texte.lstrip("﻿")
    lignes = texte.splitlines()
    if not lignes:
        return []
    ent = lignes[0]
    delim = ";" if ent.count(";") > ent.count(",") else ("\t" if ent.count("\t") > ent.count(",") else ",")
    return [{_champ(k): (v or "").strip() if isinstance(v, str) else "" for k, v in row.items() if k}
            for row in csv.DictReader(io.StringIO(texte), delimiter=delim)]


def _site(v):
    s = _sans_accents(str(v or "")).strip().lower()
    for code, nom in (("sa", "site-a"), ("site-a", "site-a"), ("sb", "site-b"), ("site-b", "site-b"),
                      ("sc", "sc"), ("site-c", "sc"), ("site-d", "site-d")):
        if s == code or s.startswith(nom):
            return nom
    return s


def est_privilegie(nom, admincount=None):
    n = _sans_accents(str(nom or "")).strip().lower()
    if str(admincount if admincount is not None else "").strip().lower() in ("1", "true"):
        return True
    return bool(n) and (n in PRIV_NORM or bool(RX_PRIVILEGIE.search(n)))


def dn_canon(dn):
    """CN=x,OU=Postes,OU=ENTREPRISE,DC=entreprise,DC=example → entreprise.example/EXEMPLE/Postes/x (chemin canonique)."""
    parts = [p.split("=", 1) for p in re.split(r"(?<!\\),", dn or "") if "=" in p]
    dom = ".".join(v.strip() for k, v in parts if k.strip().upper() == "DC")
    reste = [v.strip().replace("\\,", ",") for k, v in parts if k.strip().upper() in ("OU", "CN")]
    return "/".join([dom] + list(reversed(reste)))


def dn_parent(dn):
    m = re.search(r"(?<!\\),", dn or "")
    return dn[m.end():] if m else ""


def _xml(texte):
    """XML sans DTD ni entités (refus des déclarations, contre les bombes XML), espaces de noms retirés."""
    if re.search(r"<!DOCTYPE|<!ENTITY", texte, re.I):
        raise ValueError("DOCTYPE / ENTITY refusés dans un XML d'entrée")
    racine = ET.fromstring(re.sub(r"^\s*<\?xml[^>]*\?>", "", texte.lstrip("﻿")))
    for el in racine.iter():
        if isinstance(el.tag, str) and "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]
    return racine


RX_GPO_SECU = re.compile(r"(?i)securit|sécurit|public key|clé publique|firewall|pare-feu|applocker|software restriction|"
                         r"restriction logicielle|restricted groups|groupes restreints|audit|bitlocker|defender|laps|"
                         r"kerberos|user rights|attribution des droits|durciss|\bcis\b|tls|schannel|ntlm|admin|802\.1x|"
                         r"wi-?fi|vpn|secure ?boot|wcmsvc|credential|identifiants")


def gpos_xml(texte):
    """GPO d'un rapport Get-GPOReport -ReportType Xml (une GPO, ou -All : plusieurs <GPO> sous <report>)."""
    out = []
    for e in _xml(texte).iter("GPO"):
        nom = (e.findtext("Name") or "").strip()
        if not nom:
            continue
        liens = [{"chemin": (l.findtext("SOMPath") or "").strip(), "actif": _bool(l.findtext("Enabled"), True),
                  "applique": _bool(l.findtext("NoOverride"), False)} for l in e.findall("LinksTo")]
        exts = sorted({(x.findtext("Name") or "").strip() for part in ("Computer", "User")
                       for x in e.findall(f"{part}/ExtensionData") if (x.findtext("Name") or "").strip()})
        filtres, perms = [], []
        for tp in e.findall("SecurityDescriptor/Permissions/TrusteePermissions"):
            qui = (tp.findtext("Trustee/Name") or tp.findtext("Trustee/SID") or "").strip()
            droit = (tp.findtext("Standard/GPOGroupedAccessEnum") or "").strip()
            sorte = (tp.findtext("Type/PermissionType") or "").strip()
            perms.append(f"{qui} | {sorte} | {droit}")
            if re.search(r"(?i)apply|appliquer", droit) and not re.search(r"(?i)deny|refus", sorte):
                filtres.append(qui)
        brut = b"".join(ET.tostring(x) for part in ("Computer", "User") for x in e.findall(f"{part}/ExtensionData"))
        out.append({"guid": (e.findtext("Identifier/Identifier") or "").strip().strip("{}").lower(), "nom": nom,
                    "domaine": (e.findtext("Identifier/Domain") or "").strip(), "liens": liens, "extensions": exts,
                    "filtres": sorted(set(filtres)), "permissions": sorted(set(perms)),
                    "ordinateur_actif": _bool(e.findtext("Computer/Enabled"), True),
                    "utilisateur_actif": _bool(e.findtext("User/Enabled"), True),
                    "version_ordinateur": (e.findtext("Computer/VersionDirectory") or "").strip(),
                    "version_utilisateur": (e.findtext("User/VersionDirectory") or "").strip(),
                    "filtre_wmi": (e.findtext("FilterName") or "").strip(),
                    "cree": (e.findtext("CreatedTime") or "").strip(), "modifie": (e.findtext("ModifiedTime") or "").strip(),
                    "reglages": hashlib.sha256(brut).hexdigest()[:16]})
    return out


def gpo_securite(g):
    return bool(RX_GPO_SECU.search(" ".join(g.get("extensions") or []) + " " + str(g.get("nom") or "")))


# --- construction ---------------------------------------------------------------------------------------------------

class Graphe:
    def __init__(self):
        self.noeuds, self.liens = {}, {}
        self.par_nom = collections.defaultdict(set)
        self.par_dn = {}
        self.portgroups = {}
        self.differes, self.fichiers = [], []
        self.extracteur, self.source, self.diffusion = "", "", "local"

    def contexte(self, extracteur, source, diffusion):
        self.extracteur, self.source, self.diffusion = extracteur, source, diffusion

    def noeud(self, type_, nom, ident=None, site="", provisoire=False, **attrs):
        nom = re.sub(r"\s+", " ", str(nom or "")).strip()
        ident = ident or f"{type_}:{_cle(nom)}"
        n = self.noeuds.get(ident)
        if n is None:
            n = self.noeuds[ident] = {"type": type_, "nom": nom or ident, "site": "", "ok": False, "provisoire": provisoire,
                                      "attrs_ok": {}, "attrs_local": {}, "extracteurs": set()}
            self._indexer(ident, nom)
        elif n["provisoire"] and not provisoire and nom:
            n.update(nom=nom, provisoire=False)
            self._indexer(ident, nom)
        ok = self.diffusion == "cloud-ok"
        n["ok"] = n["ok"] or ok
        n["extracteurs"].add(self.extracteur)
        if not n["site"]:
            n["site"] = site or site_of(nom) or ""
        cible = n["attrs_ok"] if ok else n["attrs_local"]
        for k, v in attrs.items():
            if v not in (None, "", [], {}):
                cible[k] = v
        return ident

    def _indexer(self, ident, nom):
        for k in {_cle(nom), _court(nom)}:
            if k:
                self.par_nom[k].add(ident)

    def lien(self, src, rel, dst, cloud=None, **attrs):
        if not src or not dst or src == dst:
            return
        ok = (self.diffusion == "cloud-ok") if cloud is None else bool(cloud)
        propres = {k: v for k, v in attrs.items() if v not in (None, "", [], {})}
        l = self.liens.get((src, rel, dst))
        if l is None:
            self.liens[(src, rel, dst)] = {"ok": ok, "attrs": propres, "source": self.source}
        elif ok and not l["ok"]:                 # une source cloud-ok remplace les attributs d'une source local
            l.update(ok=True, attrs=propres, source=self.source)
        elif ok == l["ok"]:
            l["attrs"].update(propres)

    def differer(self, fn):
        """Exécute fn en fin de construction (références entre fichiers), avec la diffusion du fichier courant."""
        self.differes.append(((self.extracteur, self.source, self.diffusion), fn))

    def resoudre(self, ref, type_prefere=""):
        """Entité désignée par « type:nom » ou par un nom ; à défaut, entité marquée non_resolu."""
        ref = re.sub(r"\s+", " ", str(ref or "")).strip()
        m = re.match(r"^([a-z-]+):(.+)$", ref)
        if m and m.group(1) in TYPES:
            if ref.lower() in self.noeuds:
                return ref.lower()
            ident = f"{m.group(1)}:{_cle(m.group(2))}"
            if ident in self.noeuds:
                return ident
            cands = {i for i in self.par_nom.get(_cle(m.group(2)), ()) if self.noeuds[i]["type"] == m.group(1)}
            if cands:
                return sorted(cands)[0]
            return self.noeud(m.group(1), m.group(2), non_resolu=True)
        cands = self.par_nom.get(_cle(ref)) or self.par_nom.get(_court(ref)) or set()
        cands = {i for i in cands if self.noeuds[i]["type"] not in ("site", "inconnu")} or cands
        if cands:
            ok = self.diffusion == "cloud-ok"      # depuis une source cloud-ok : préférer une entité visible de Claude
            return sorted(cands, key=lambda i: (ok and not self.noeuds[i]["ok"],
                                                PRIORITE.index(self.noeuds[i]["type"])
                                                if self.noeuds[i]["type"] in PRIORITE else 99, i))[0]
        return self.noeud(type_prefere or "inconnu", ref, non_resolu=True)

    def vlan(self, site, vid, nom=None, **attrs):
        site = site or SITE_DEFAUT
        return self.noeud("vlan", nom or f"VLAN {vid}", ident=f"vlan:{site}:{vid}", site=site, provisoire=not nom,
                          vlan=int(vid) if str(vid).isdigit() else None, **attrs)

    def sous_reseau(self, net, **attrs):
        return self.noeud("sous-reseau", str(net), ident=f"sous-reseau:{net}", cidr=str(net), **attrs)

    def finaliser(self):
        for (ext, src, diff), fn in self.differes:
            self.contexte(ext, src, diff)
            fn()
        self.contexte("derive", "(dérivé)", "local")
        self._executions()
        self._rattacher_ip()
        self._sites()

    def _executions(self):
        """Un serveur (AD / registre) et une VM de même nom : serveur —execute_sur→ vm."""
        for sid, n in list(self.noeuds.items()):
            if n["type"] != "serveur":
                continue
            for vid in self.par_nom.get(_court(n["nom"]), ()):
                v = self.noeuds[vid]
                if v["type"] == "vm":
                    self.lien(sid, "execute_sur", vid, cloud=n["ok"] and v["ok"])
            for vid, v in self.noeuds.items():
                inv = v["attrs_ok"].get("nom_invite") or v["attrs_local"].get("nom_invite")
                if v["type"] == "vm" and inv and _court(inv) == _court(n["nom"]):
                    self.lien(sid, "execute_sur", vid, cloud=n["ok"] and v["ok"] and bool(v["attrs_ok"].get("nom_invite")))

    def _rattacher_ip(self):
        """Entités portant une IP → sous-réseau connu le plus spécifique (relie_a)."""
        reseaux = []
        for i, n in self.noeuds.items():
            if n["type"] == "sous-reseau":
                net = _reseau(n["attrs_ok"].get("cidr") or n["attrs_local"].get("cidr"))
                if net is not None and net.prefixlen > 0:
                    reseaux.append((net, i, n["ok"]))
        if not reseaux:
            return
        for i, n in list(self.noeuds.items()):
            if n["type"] not in ("vm", "serveur", "poste", "equipement", "application", "actif"):
                continue
            for zone, cloud in ((n["attrs_ok"], n["ok"]), (n["attrs_local"], False)):
                for x in _liste(zone.get("ip")) + _liste(zone.get("ip_gestion")):
                    ip = _reseau(x)
                    if ip is None:
                        continue
                    cands = [(net, j, ok) for net, j, ok in reseaux if _contenu_dans(ip, net)]
                    if cands:
                        net, j, ok = max(cands, key=lambda c: c[0].prefixlen)
                        self.lien(i, "relie_a", j, cloud=cloud and ok, ip=str(ip.network_address))

    def _sites(self):
        for i, n in list(self.noeuds.items()):
            if n["site"] and n["type"] not in ("site", "inconnu"):
                self.contexte("derive", "(dérivé)", "cloud-ok")       # le nom d'un site n'est pas sensible
                s = self.noeud("site", n["site"], ident=f"site:{n['site']}")
                self.lien(i, "situe_dans", s, cloud=n["ok"])

    def ecrire(self, base, racine):
        base = pathlib.Path(base)
        base.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".graphe-", suffix=".sqlite", dir=base.parent)
        os.close(fd)
        try:
            db = sqlite3.connect(tmp)
            try:
                db.executescript((GRAPH_DIR / "schema.sql").read_text(encoding="utf-8"))
                db.executemany("insert into type_relation values (?,?,?)",
                               [(r, l, int(d)) for r, (l, d) in RELATIONS.items()])
                db.executemany("insert into noeud values (?,?,?,?,?,?,?,?)", [
                    (i, n["type"], n["nom"], n["site"] or "", int(n["ok"]),
                     json.dumps(n["attrs_ok"], ensure_ascii=False, default=str),
                     json.dumps(n["attrs_local"], ensure_ascii=False, default=str),
                     json.dumps(sorted(n["extracteurs"]))) for i, n in self.noeuds.items()])
                db.executemany("insert into lien values (?,?,?,?,?,?,?)", [
                    (s, r, d, int(RELATIONS.get(r, ("", True))[1]), int(l["ok"]),
                     json.dumps(l["attrs"], ensure_ascii=False, default=str), l["source"])
                    for (s, r, d), l in self.liens.items()])
                db.executemany("insert or replace into fichier values (?,?,?,?,?,?,?,?)", self.fichiers)
                db.executemany("insert into meta values (?,?)", [
                    ("construit_le", dt.datetime.now().astimezone().isoformat(timespec="seconds")),
                    ("racine", str(racine)), ("noeuds", str(len(self.noeuds))), ("liens", str(len(self.liens)))])
                db.commit()
            finally:
                db.close()
            os.chmod(tmp, 0o660)
            os.replace(tmp, base)
        except BaseException:
            pathlib.Path(tmp).unlink(missing_ok=True)
            raise


def lire(p):
    """(contenu, diffusion) : JSON décodé ou texte sans front-matter ; diffusion déclarée sinon « local »."""
    texte = read_text(p).replace("\r\n", "\n")
    diffusion = None
    if texte.startswith("---\n"):
        fm, texte = front_matter(texte)
        diffusion = fm.get("diffusion")
    contenu = texte
    if p.suffix.lower() == ".json":
        contenu = json.loads(texte.lstrip("﻿")) if texte.strip() else []
        if isinstance(contenu, dict) and contenu.get("diffusion"):
            diffusion = contenu["diffusion"]
    if not diffusion:
        for d in (p.parent, p.parent.parent):
            m = d / "manifest.json"
            if m.is_file():
                try:
                    v = json.loads(read_text(m, 1024 * 1024))
                except (OSError, ValueError):
                    continue
                if isinstance(v, dict) and v.get("diffusion"):
                    diffusion = v["diffusion"]
                    break
    return contenu, str(diffusion or "local").strip().lower()


def derniers(fichiers, racine):
    """Ne garde que la collecte la plus récente de chaque fichier logique (dates dans le chemin, puis mtime)."""
    choix = {}
    for p in fichiers:
        rel = str(p.relative_to(racine))
        if p.name == "manifest.json" or p.name.startswith(("_", ".")):
            continue
        rang = ("".join("".join(x) for x in DATE_RX.findall(rel)), p.stat().st_mtime)
        k = cle_logique(rel)
        if k not in choix or rang > choix[k][0]:
            choix[k] = (rang, p)
    return sorted((p for _, p in choix.values()), key=str)


# --- extracteurs -------------------------------------------------------------------------------------------------

def ex_vcenter(g, p, rel, data):
    genre, el = _stem(p), [x for x in _elements(data) if isinstance(x, dict)]
    if genre.startswith(("vm", "machine")):
        for v in el:
            nom = _g(v, "name", "nom", "vm_name")
            if not nom:
                continue
            site = _site(_g(v, "site", defaut="")) or site_of(str(nom)) or ""
            vm = g.noeud("vm", nom, site=site, etat=_g(v, "power_state", "powerstate", "etat"),
                         os=_g(v, "guest_os", "os", "guestid", "guestfullname"), cpu=_g(v, "cpu_count", "numcpu", "cpu"),
                         memoire_mo=_g(v, "memory_size_mib", "memorymb", "memoire_mo"),
                         ip=_liste(_g(v, "ip", "ips", "ip_addresses", "ipaddress", "guest_ip")),
                         nom_invite=_g(v, "guest_hostname", "hostname", "dns_name", "nom_invite"),
                         cluster=_g(v, "cluster"), dossier=_g(v, "folder", "dossier"),
                         etiquettes=_liste(_g(v, "tags", "etiquettes")), id_vcenter=_g(v, "vm", "id", "moref"))
            h = _g(v, "host", "vmhost", "hote")
            if h:
                g.lien(vm, "heberge_sur", g.noeud("hote", _nom(h)))
            for ds in _liste(_g(v, "datastores", "datastore", "datastorenames", "banques")):
                g.lien(vm, "stocke_sur", g.noeud("datastore", ds))
            c = _g(v, "cluster")
            if c:
                g.lien(vm, "appartient_a", g.noeud("conteneur", _nom(c), ident=f"conteneur:cluster:{_cle(_nom(c))}",
                                                   genre="cluster"))
            d = _g(v, "folder", "dossier")
            if d:
                g.lien(vm, "classe_dans", g.noeud("conteneur", _nom(d), ident=f"conteneur:dossier:{_cle(_nom(d))}",
                                                  genre="dossier"))
            for t in _liste(_g(v, "tags", "etiquettes")):
                g.lien(vm, "classe_dans", g.noeud("conteneur", t, ident=f"conteneur:tag:{_cle(t)}", genre="tag"))
            for pg in _liste(_g(v, "networks", "network", "networknames", "reseaux", "portgroups")):
                g.differer(lambda vm=vm, pg=pg, site=site: g.lien(vm, "relie_a", _vlan_portgroup(g, pg, site),
                                                                  portgroup=pg))
    elif genre.startswith(("hote", "host", "esx")):
        for h in el:
            nom = _g(h, "name", "nom")
            if not nom:
                continue
            hid = g.noeud("hote", nom, version=_g(h, "version"), build=_g(h, "build"), modele=_g(h, "model", "modele"),
                          etat=_g(h, "connection_state", "connectionstate", "etat"))
            c = _g(h, "cluster")
            if c:
                g.lien(hid, "appartient_a", g.noeud("conteneur", _nom(c), ident=f"conteneur:cluster:{_cle(_nom(c))}",
                                                    genre="cluster"))
            for ds in _liste(_g(h, "datastores", "datastore")):
                g.lien(hid, "acces_a", g.noeud("datastore", ds))
    elif genre.startswith(("datastore", "banque")):
        for d in el:
            nom = _g(d, "name", "nom")
            if nom:
                g.noeud("datastore", nom, genre=_g(d, "type"), capacite=_g(d, "capacity", "capacite", "capacitygb"),
                        libre=_g(d, "free_space", "freespace", "libre", "freespacegb"))
    elif genre.startswith(("reseau", "network", "portgroup")):
        for r in el:
            nom = _g(r, "name", "nom", "network")
            if nom:
                vid = _g(r, "vlan_id", "vlanid", "vlan")
                g.portgroups[_cle(nom)] = (str(vid) if vid not in (None, "") else "", _site(_g(r, "site", defaut="")))
    elif genre.startswith("cluster"):
        for c in el:
            nom = _g(c, "name", "nom")
            if nom:
                g.noeud("conteneur", nom, ident=f"conteneur:cluster:{_cle(nom)}", genre="cluster",
                        ha=_g(c, "ha_enabled", "haenabled"), drs=_g(c, "drs_enabled", "drsenabled"))
    else:
        return f"ignoré : fichier vCenter non reconnu ({genre})"


def _vlan_portgroup(g, pg, site_vm):
    vid, site = g.portgroups.get(_cle(pg), ("", ""))
    site = site or site_vm or SITE_DEFAUT
    if vid and vid not in ("0", "4095"):
        return g.vlan(site, vid, None, portgroups=[pg])
    return g.noeud("vlan", pg, ident=f"vlan:{site}:pg-{_cle(pg)}", site=site, portgroup=pg, vlan_inconnu=True)


def _objets_job(v):
    if isinstance(v, dict):
        v = _g(v, "includes", "vms", "objets", "objects", defaut=[v] if _g(v, "name", "nom") else [])
    out = []
    for o in v if isinstance(v, list) else [v]:
        if isinstance(o, dict):
            nom = _g(o, "name", "nom", "objectname")
            if nom:
                out.append((str(nom), str(_g(o, "type", "objecttype", defaut="vm"))))
        elif o not in (None, ""):
            out.append((str(o), "vm"))
    return out


def _cible_veeam(g, nom, t):
    t = _nk(t)
    if "vcenter" in t or "datacenter" in t:
        return g.noeud("conteneur", nom, ident=f"conteneur:racine:{_cle(nom)}", genre="racine")
    for motif, genre in (("cluster", "cluster"), ("folder", "dossier"), ("dossier", "dossier"), ("tag", "tag")):
        if motif in t:
            return g.noeud("conteneur", nom, ident=f"conteneur:{genre}:{_cle(nom)}", genre=genre)
    if "host" in t or "hote" in t:
        return g.noeud("hote", nom)
    if "datastore" in t:
        return g.noeud("datastore", nom)
    if any(x in t for x in ("computer", "agent", "serveur", "server", "physical")):
        return g.noeud("serveur", nom)
    return g.noeud("vm", nom)


def ex_veeam(g, p, rel, data):
    for j in (x for x in _elements(data) if isinstance(x, dict)):
        nom = _g(j, "name", "nom")
        if not nom:
            continue
        actif = _bool(_g(j, "actif", "enabled", "isschedulenabled", "isscheduleenabled"), None)
        dis = _bool(_g(j, "isdisabled", "desactive"), None)
        if actif is None and dis is not None:
            actif = not dis
        vms = _g(j, "virtualmachines", defaut={})
        stockage = _g(j, "storage", defaut={})
        depot = _g(j, "depot", "repository", "repositoryname", "backuprepository") or \
            _g(stockage if isinstance(stockage, dict) else {}, "backuprepositoryname", "backuprepository")
        plan = _g(j, "planification", "schedule", "schedulestring")
        jid = g.noeud("job", nom, genre=_g(j, "type", "jobtype"), actif=actif,
                      planification=json.dumps(plan, ensure_ascii=False)[:200] if isinstance(plan, (dict, list)) else plan,
                      dernier_resultat=_g(j, "dernier_resultat", "lastresult", "result"),
                      derniere_execution=_g(j, "derniere_execution", "lastrun", "lastruntime"),
                      depot=_nom(depot) if depot else None)
        if depot:
            g.lien(jid, "ecrit_dans", g.noeud("depot-sauvegarde", _nom(depot)))
        inclus = _g(j, "objets", "vms", "objects") or _g(vms if isinstance(vms, dict) else {}, "includes")
        exclus = _g(j, "exclusions", "excludes") or _g(vms if isinstance(vms, dict) else {}, "excludes")
        for o, t in _objets_job(inclus):
            g.lien(jid, "sauvegarde", _cible_veeam(g, o, t))
        for o, t in _objets_job(exclus):
            g.lien(jid, "exclut", _cible_veeam(g, o, t))


FG_FICHIERS = {"firewall_policy": "regles", "regles": "regles", "policy": "regles", "policies": "regles",
               "firewall_address": "adresses", "adresses": "adresses", "address": "adresses",
               "firewall_addrgrp": "groupes", "addrgrp": "groupes", "groupes_adresses": "groupes",
               "firewall_service_custom": "services", "services": "services", "service_custom": "services",
               "firewall_service_group": "groupes_services", "groupes_services": "groupes_services",
               "system_interface": "interfaces", "interfaces": "interfaces", "system_zone": "zones", "zones": "zones"}


def _plages(s):
    out = []
    for item in str(s or "").split():
        a, _, b = item.split(":")[0].partition("-")
        try:
            lo = int(a)
            out.append([lo, int(b) if b else lo])
        except ValueError:
            continue
    return out


def ex_fortigate(g, p, rel, data):
    parts = pathlib.PurePosixPath(rel.replace("\\", "/")).parts
    i = next((k for k, x in enumerate(parts) if x.lower() == "fortigate"), None)
    fw = _cle(parts[i + 1]) if i is not None and i + 2 < len(parts) else "fortigate"
    genre = FG_FICHIERS.get(_stem(p))
    if not genre:
        return f"ignoré : fichier FortiGate non reconnu ({_stem(p)})"
    site = site_of(fw) or SITE_DEFAUT
    pf = g.noeud("pare-feu", fw, ident=f"pare-feu:{fw}", site=site)
    el = [x for x in _elements(data) if isinstance(x, dict)]

    def objet(nom, sorte):
        pre = "svc" if sorte.startswith("service") or sorte == "groupe-services" else "adr"
        return g.noeud("objet", nom, ident=f"objet:{fw}:{pre}:{_cle(nom)}", site=site, pare_feu=fw)

    def intf(nom):
        return g.noeud("interface", nom, ident=f"interface:{fw}:{_cle(nom)}", site=site, pare_feu=fw)

    if genre == "adresses":
        for a in el:
            nom = _g(a, "name", "nom")
            if not nom:
                continue
            t = str(_g(a, "type", defaut="ipmask")).lower()
            net = _reseau(_g(a, "subnet", "cidr", "reseau")) if t in ("ipmask", "interface-subnet", "") else None
            oid = g.noeud("objet", nom, ident=f"objet:{fw}:adr:{_cle(nom)}", site=site, pare_feu=fw, sorte="adresse",
                          genre=t, cidr=str(net) if net is not None else None,
                          debut=_g(a, "start-ip", "startip", "debut"), fin=_g(a, "end-ip", "endip", "fin"),
                          fqdn=_g(a, "fqdn"), pays=_g(a, "country", "pays"), commentaire=_g(a, "comment", "comments"))
            g.lien(oid, "appartient_a", pf)
            if net is not None and 0 < net.prefixlen < 32:
                g.lien(oid, "relie_a", g.sous_reseau(net))
    elif genre in ("groupes", "groupes_services"):
        sorte = "groupe-adresses" if genre == "groupes" else "groupe-services"
        for a in el:
            nom = _g(a, "name", "nom")
            if not nom:
                continue
            oid = g.noeud("objet", nom, ident=f"objet:{fw}:{'adr' if genre == 'groupes' else 'svc'}:{_cle(nom)}",
                          site=site, pare_feu=fw, sorte=sorte)
            g.lien(oid, "appartient_a", pf)
            for m in _liste(_g(a, "member", "membres", "members")):
                g.lien(oid, "contient", objet(m, "service" if genre == "groupes_services" else "adresse"))
    elif genre == "services":
        for s in el:
            nom = _g(s, "name", "nom")
            if not nom:
                continue
            oid = g.noeud("objet", nom, ident=f"objet:{fw}:svc:{_cle(nom)}", site=site, pare_feu=fw, sorte="service",
                          protocole=_g(s, "protocol", "protocole"), numero_proto=_g(s, "protocol-number", "protocolnumber"),
                          tcp=_plages(_g(s, "tcp-portrange", "tcpportrange", "tcp")),
                          udp=_plages(_g(s, "udp-portrange", "udpportrange", "udp")))
            g.lien(oid, "appartient_a", pf)
    elif genre == "interfaces":
        for it in el:
            nom = _g(it, "name", "nom")
            if not nom:
                continue
            ipm = str(_g(it, "ip", defaut="") or "")
            net = _reseau(ipm)
            vid = _g(it, "vlanid", "vlan")
            iid = g.noeud("interface", nom, ident=f"interface:{fw}:{_cle(nom)}", site=site, pare_feu=fw,
                          ip=ipm.split()[0] if ipm and not ipm.startswith("0.0.0.0") else None,
                          cidr=str(net) if net is not None and net.prefixlen > 0 else None,
                          vlan=vid, alias=_g(it, "alias", "description"), genre=_g(it, "type"),
                          parent=_g(it, "interface"), statut=_g(it, "status"), zone=_g(it, "zone"))
            g.lien(iid, "appartient_a", pf)
            v = g.vlan(site, vid, None) if str(vid or "").isdigit() and str(vid) != "0" else None
            if v:
                g.lien(v, "termine_sur", iid)
            if net is not None and net.prefixlen > 0:
                sr = g.sous_reseau(net)
                g.lien(sr, "termine_sur", iid)
                if v:
                    g.lien(sr, "dans_vlan", v)
    elif genre == "zones":
        for z in el:
            nom = _g(z, "name", "nom")
            for m in _liste(_g(z, "interface", "interfaces", "membres")):
                g.noeud("interface", m, ident=f"interface:{fw}:{_cle(m)}", site=site, pare_feu=fw, zone=nom)
    elif genre == "regles":
        for ordre, r in enumerate(el, 1):
            pid = _g(r, "policyid", "id", "numero")
            if pid in (None, ""):
                continue
            att = {"ordre": ordre, "politique": str(pid), "action": str(_g(r, "action", defaut="deny")).lower(),
                   "statut": str(_g(r, "status", "statut", defaut="enable")).lower(),
                   "srcintf": _liste(_g(r, "srcintf", "interface_source")), "dstintf": _liste(_g(r, "dstintf", "interface_destination")),
                   "srcaddr": _liste(_g(r, "srcaddr", "src", "source")), "dstaddr": _liste(_g(r, "dstaddr", "dst", "destination")),
                   "service": _liste(_g(r, "service", "services")),
                   "srcaddr_negate": _bool(_g(r, "srcaddr-negate"), False), "dstaddr_negate": _bool(_g(r, "dstaddr-negate"), False),
                   "service_negate": _bool(_g(r, "service-negate"), False),
                   "internet_service": _bool(_g(r, "internet-service"), False) or _bool(_g(r, "internet-service-src"), False),
                   "journalisation": _g(r, "logtraffic", "journalisation"), "nat": _g(r, "nat"),
                   "planning": _g(r, "schedule"), "commentaire": _g(r, "comments", "commentaire")}
            rid = g.noeud("regle", _g(r, "name", "nom") or f"règle {pid}", ident=f"regle:{fw}:{_cle(pid)}", site=site,
                          pare_feu=fw, **att)
            g.lien(rid, "appartient_a", pf)
            for n in att["srcintf"]:
                if n.lower() != "any":
                    g.lien(rid, "entre_par", intf(n))
            for n in att["dstintf"]:
                if n.lower() != "any":
                    g.lien(rid, "sort_par", intf(n))
            for n in att["srcaddr"]:
                g.lien(rid, "source", objet(n, "adresse"))
            for n in att["dstaddr"]:
                g.lien(rid, "destination", objet(n, "adresse"))
            for n in att["service"]:
                g.lien(rid, "service", objet(n, "service"))


def _ports(spec):
    out = []
    for item in str(spec).split(","):
        item = item.strip()
        if not item:
            continue
        a, sep, b = item.partition("-")
        ma = re.match(r"^(.*?)(\d+)$", a)
        mb = re.match(r"^(.*?)(\d+)$", b) if sep else None
        if ma and mb and ma.group(1) == mb.group(1) and 0 <= int(mb.group(2)) - int(ma.group(2)) < 512:
            out += [f"{ma.group(1)}{k}" for k in range(int(ma.group(2)), int(mb.group(2)) + 1)]
        else:
            out.append(item)
    return out


def ex_aruba(g, p, rel, texte):
    m = re.search(r'(?m)^hostname\s+"?([^"\n]+?)"?\s*$', texte)
    nom = m.group(1).strip() if m else DATE_RX.sub("", p.stem).strip("_- ").upper()
    m2 = re.search(r"(?m)^;\s*(\S+)\s+Configuration Editor;\s*Created on release #?(\S+)", texte)
    site = site_of(nom) or SITE_DEFAUT
    sw = g.noeud("equipement", nom, site=site, genre="commutateur", modele=m2.group(1) if m2 else None,
                 version=m2.group(2) if m2 else None)
    cle_sw = _cle(nom)

    def port(x):
        pid = g.noeud("port", f"{nom} {x}", ident=f"port:{cle_sw}:{_cle(x)}", site=site, commutateur=nom, port=x)
        g.lien(pid, "appartient_a", sw)
        return pid

    bloc = None
    for ligne in texte.splitlines():
        if not ligne.strip() or ligne.lstrip().startswith((";", "!", "#")):
            continue
        s = ligne.strip()
        if not ligne[0].isspace():
            mv, mi = re.match(r"(?i)vlan\s+(\d+)$", s), re.match(r"(?i)interface\s+(\S+)$", s)
            bloc = ("vlan", mv.group(1)) if mv else ("interface", mi.group(1)) if mi else None
            if mv:
                g.lien(g.vlan(site, mv.group(1)), "present_sur", sw)
            mt = re.match(r"(?i)trunk\s+(\S+)\s+(trk\d+)", s)
            if mt:
                for x in _ports(mt.group(1)):
                    g.lien(port(x), "appartient_a", port(mt.group(2).capitalize()), role="membre-agregat")
            continue
        if bloc and bloc[0] == "vlan":
            vl = g.vlan(site, bloc[1])
            mn = re.match(r'(?i)name\s+"?([^"]+)"?$', s)
            if mn:
                g.noeud("vlan", mn.group(1).strip(), ident=vl, nom_vlan=mn.group(1).strip())
            for mode in ("untagged", "tagged"):
                mm = re.match(rf"(?i){mode}\s+(.+)$", s)
                if mm:
                    for x in _ports(mm.group(1)):
                        g.lien(port(x), "dans_vlan", vl, mode="non-etiquete" if mode == "untagged" else "etiquete")
            ma = re.match(r"(?i)ip address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)", s)
            if ma:
                net = _reseau(f"{ma.group(1)} {ma.group(2)}")
                sr = g.sous_reseau(net)
                g.lien(sr, "dans_vlan", vl)
                g.noeud("equipement", nom, ident=sw, ip_gestion=[ma.group(1)])
                g.lien(sw, "relie_a", sr, ip=ma.group(1))
        elif bloc and bloc[0] == "interface":
            pid = port(bloc[1])
            mn = re.match(r'(?i)name\s+"?([^"]+)"?$', s)
            if mn:
                g.noeud("port", f"{nom} {bloc[1]}", ident=pid, libelle=mn.group(1).strip())
            if s.lower() == "disable":
                g.noeud("port", f"{nom} {bloc[1]}", ident=pid, desactive=True)
            mc = re.match(r"(?i)vlan access\s+(\d+)$", s) or re.match(r"(?i)vlan trunk native\s+(\d+)$", s)
            if mc:
                g.lien(pid, "dans_vlan", g.vlan(site, mc.group(1)), mode="non-etiquete")
            mt = re.match(r"(?i)vlan trunk allowed\s+(.+)$", s)
            if mt:
                for v in _ports(mt.group(1)):
                    if v.isdigit():
                        g.lien(pid, "dans_vlan", g.vlan(site, v), mode="etiquete")


def ex_gpo(g, p, rel, texte):
    for x in gpos_xml(texte):
        gid = g.noeud("gpo", x["nom"], ident=f"gpo:{x['guid']}" if x["guid"] else None, guid=x["guid"],
                      extensions=x["extensions"], securite=gpo_securite(x), ordinateur_actif=x["ordinateur_actif"],
                      utilisateur_actif=x["utilisateur_actif"], version_ordinateur=x["version_ordinateur"],
                      version_utilisateur=x["version_utilisateur"], filtre_wmi=x["filtre_wmi"], modifie=x["modifie"],
                      nb_liens=len(x["liens"]))
        for l in x["liens"]:
            if not l["chemin"]:
                continue
            ou = g.noeud("ou", l["chemin"].split("/")[-1], ident="ou:" + _cle(l["chemin"]), chemin=l["chemin"],
                         provisoire=True)
            g.lien(ou, "applique", gid, actif=l["actif"], applique=l["applique"])
        for f in x["filtres"]:
            court = f.split("\\")[-1]
            g.lien(gid, "filtre_par", g.noeud("groupe", court, ident=f"groupe:{_cle(court)}", provisoire=True))


def _gplinks(v):
    for m in re.finditer(r"(?i)\[LDAP://cn=\{([0-9a-f-]+)\},[^;\]]*;(\d)\]", str(v or "")):
        f = int(m.group(2))
        yield m.group(1).lower(), not (f & 1), bool(f & 2)


def _ou_de(g, dn):
    ch = dn_canon(dn)
    return g.noeud("ou", ch.split("/")[-1], ident="ou:" + _cle(ch), chemin=ch, provisoire=True)


def _membre_de(g, oid, dns):
    for dn in dns:
        g.differer(lambda oid=oid, dn=dn: g.lien(oid, "membre_de", g.par_dn[dn.lower()]) if dn.lower() in g.par_dn else None)


def ex_ad(g, p, rel, data):
    genre, el = _stem(p), [x for x in _elements(data) if isinstance(x, dict)]
    if genre.startswith(("utilisateur", "user", "personne")):
        return "ignoré : comptes de personnes non importés (minimisation) ; seuls groupes, ordinateurs, OU et comptes de service"
    if genre.startswith(("ou", "unite", "organizational")):
        for o in el:
            dn = _g(o, "distinguishedname", "dn")
            if not dn:
                continue
            ch = dn_canon(dn)
            ou = g.noeud("ou", _g(o, "name", "nom") or ch.split("/")[-1], ident="ou:" + _cle(ch), chemin=ch,
                         description=_g(o, "description"), blocage_heritage=str(_g(o, "gpoptions", defaut="")) == "1")
            g.par_dn[dn.lower()] = ou
            par = dn_parent(dn)
            if par.upper().startswith("OU="):
                g.lien(ou, "dans_ou", _ou_de(g, par))
            for guid, actif, force in _gplinks(_g(o, "gplink")):
                g.lien(ou, "applique", g.noeud("gpo", guid, ident=f"gpo:{guid}", provisoire=True), actif=actif, applique=force)
    elif genre.startswith(("groupe", "group")):
        for o in el:
            sam = _g(o, "samaccountname", "name", "nom")
            if not sam:
                continue
            dn = str(_g(o, "distinguishedname", "dn", defaut=""))
            membres = _liste_dn(_g(o, "member", "members", "membres"))
            gid = g.noeud("groupe", sam, ident=f"groupe:{_cle(sam)}", dn=dn or None, portee=_g(o, "groupscope"),
                          categorie=_g(o, "groupcategory"), description=_g(o, "description"), nb_membres=len(membres),
                          privilegie=est_privilegie(sam, _g(o, "admincount")) or None)
            if dn:
                g.par_dn[dn.lower()] = gid
                g.lien(gid, "dans_ou", _ou_de(g, dn_parent(dn)))
            for m in membres:
                g.differer(lambda gid=gid, m=m: g.lien(g.par_dn[m.lower()], "membre_de", gid) if m.lower() in g.par_dn else None)
            _membre_de(g, gid, _liste_dn(_g(o, "memberof")))
    elif genre.startswith(("ordinateur", "computer", "machine", "poste", "serveur")):
        for o in el:
            nom = _g(o, "name", "nom", "dnshostname")
            if not nom:
                continue
            os_ = str(_g(o, "operatingsystem", "os", defaut=""))
            dn = str(_g(o, "distinguishedname", "dn", defaut=""))
            cid = g.noeud("serveur" if re.search(r"(?i)server|serveur", os_) else "poste", nom, os=os_ or None,
                          version_os=_g(o, "operatingsystemversion"), dns=_g(o, "dnshostname"),
                          ip=_liste(_g(o, "ipv4address", "ip")), actif=_bool(_g(o, "enabled"), None), dn=dn or None)
            if dn:
                g.par_dn[dn.lower()] = cid
                g.lien(cid, "dans_ou", _ou_de(g, dn_parent(dn)))
            _membre_de(g, cid, _liste_dn(_g(o, "memberof")))
    elif genre.startswith(("compte", "service", "gmsa", "msa")):
        for o in el:
            sam = str(_g(o, "samaccountname", "name", "nom", defaut="")).rstrip("$")
            if not sam:
                continue
            dn = str(_g(o, "distinguishedname", "dn", defaut=""))
            cid = g.noeud("compte-service", sam, ident=f"compte-service:{_cle(sam)}", genre=_g(o, "objectclass"),
                          spn=_liste_dn(_g(o, "serviceprincipalnames", "spn")), actif=_bool(_g(o, "enabled"), None),
                          privilegie=est_privilegie(sam, _g(o, "admincount")) or None, dn=dn or None)
            if dn:
                g.par_dn[dn.lower()] = cid
                g.lien(cid, "dans_ou", _ou_de(g, dn_parent(dn)))
            _membre_de(g, cid, _liste_dn(_g(o, "memberof")))
            for pdn in _liste_dn(_g(o, "principalsallowedtoretrievemanagedpassword")):
                g.differer(lambda cid=cid, pdn=pdn: g.lien(g.par_dn[pdn.lower()], "utilise_compte", cid)
                           if pdn.lower() in g.par_dn else None)
    else:
        return f"ignoré : fichier AD non reconnu ({genre})"


TYPE_REGISTRE = [(r"\bvm\b|virtuel", "vm"), (r"esx|hyperviseur|h[oô]te", "hote"), (r"pare-?feu|firewall|fortigate", "pare-feu"),
                 (r"switch|commutateur|borne|\bap\b|fortiap|routeur|equipement|équipement", "equipement"),
                 (r"serveur|server|nas", "serveur"), (r"certif", "certificat"), (r"appli|logiciel|service", "application"),
                 (r"poste|portable|\bpc\b", "poste"), (r"datastore|stockage|baie", "datastore")]


def _type_registre(t):
    s = _sans_accents(str(t or "")).lower().strip()
    if s in TYPES:
        return s
    return next((ty for rx, ty in TYPE_REGISTRE if re.search(rx, s)), "actif")


def ex_registre(g, p, rel, texte):
    omis = {"nom", "name", "type", "categorie", "site", "depend_de", "dependances", "heberge_sur", "hote", "certificat",
            "certificats"}
    for l in _csv(texte):
        nom = l.get("nom") or l.get("name") or l.get("hostname") or l.get("actif")
        if not nom:
            continue
        t = _type_registre(l.get("type") or l.get("categorie"))
        attrs = {(k if k != "id" else "id_registre"): v[:200] for k, v in list(l.items())[:30] if v and k not in omis}
        if "ip" in attrs or "ip_gestion" in attrs:
            attrs["ip"] = _liste(attrs.pop("ip", "") or attrs.get("ip_gestion"))
        nid = g.noeud(t, nom, site=_site(l.get("site")), **attrs)
        for ref in _liste(l.get("depend_de") or l.get("dependances")):
            g.differer(lambda nid=nid, ref=ref: g.lien(nid, "depend_de", g.resoudre(ref)))
        for ref in _liste(l.get("heberge_sur") or l.get("hote")):
            g.differer(lambda nid=nid, ref=ref, t=t: g.lien(nid, "heberge_sur", g.resoudre(ref, "hote" if t == "vm" else "")))
        for ref in _liste(l.get("certificat") or l.get("certificats")):
            g.differer(lambda nid=nid, ref=ref: g.lien(nid, "utilise_certificat", g.resoudre(ref, "certificat")))


def ex_liens(g, p, rel, texte):
    for l in _csv(texte):
        s, c = l.get("source"), l.get("cible") or l.get("destination")
        if not s or not c:
            continue
        r = _champ(l.get("relation") or "depend_de")
        rel_ok = r if r in RELATIONS else "depend_de"
        g.differer(lambda s=s, c=c, r=r, rel_ok=rel_ok, com=l.get("commentaire"):
                   g.lien(g.resoudre(s), rel_ok, g.resoudre(c), commentaire=com,
                          relation_declaree=r if r != rel_ok else None))


EXTRACTEURS = [
    ("vcenter", ["20_NORMALISE/vcenter/**/*.json"], ex_vcenter),
    ("veeam", ["20_NORMALISE/veeam/**/jobs*.json"], ex_veeam),
    ("fortigate", ["40_CONFIGURATIONS/EXPURGE/reseau/fortigate/**/*.json"], ex_fortigate),
    ("aruba", ["40_CONFIGURATIONS/EXPURGE/reseau/aruba/**/*.cfg", "40_CONFIGURATIONS/EXPURGE/reseau/aruba/**/*.txt"], ex_aruba),
    ("gpo", ["40_CONFIGURATIONS/EXPURGE/identite/gpo/**/*.xml"], ex_gpo),
    ("ad", ["20_NORMALISE/ad/**/*.json", "40_CONFIGURATIONS/EXPURGE/identite/ad/**/*.json"], ex_ad),
    ("registre", ["20_NORMALISE/registre-actifs/**/*.csv"], ex_registre),
    ("liens", ["20_NORMALISE/graphe/**/*.csv"], ex_liens),
]


def construire(racine=None, base=None):
    racine = pathlib.Path(racine or SI_ROOT).resolve()
    g = Graphe()
    for nom, motifs, fn in EXTRACTEURS:
        trouves = set()
        for m in motifs:
            for p in racine.glob(m):
                rp = p.resolve()
                if p.is_file() and rp.is_relative_to(racine) and not DENY.search(str(rp)):
                    trouves.add(p)
        for p in derniers(sorted(trouves), racine):
            rel = str(p.relative_to(racine))
            n0, l0, diffusion, note = len(g.noeuds), len(g.liens), "?", ""
            try:
                if p.stat().st_size > MAX_FICHIER:
                    raise ValueError("fichier trop gros")
                contenu, diffusion = lire(p)
                if diffusion not in ("cloud-ok", "local"):
                    note = f"ignoré : diffusion « {diffusion} »"
                else:
                    g.contexte(nom, rel, diffusion)
                    note = fn(g, p, rel, contenu) or ""
            except Exception as e:  # noqa: BLE001 (un fichier illisible ne bloque pas la construction)
                note = f"erreur {type(e).__name__} : {str(e)[:200]}"
            g.fichiers.append((nom, rel, sha256_file(p), diffusion, len(g.noeuds) - n0, len(g.liens) - l0, note,
                               dt.datetime.fromtimestamp(p.stat().st_mtime).astimezone().isoformat(timespec="seconds")))
    g.finaliser()
    g.ecrire(base or BASE, racine)
    st = {"noeuds": len(g.noeuds), "liens": len(g.liens), "fichiers": len(g.fichiers),
          "erreurs": sum(1 for f in g.fichiers if f[6].startswith("erreur")), "base": str(base or BASE)}
    journal({"outil": "si-graph construire", **st})
    return st


# --- requêtes ------------------------------------------------------------------------------------------------------

def ouvrir(base=None):
    b = pathlib.Path(base or BASE)
    if not b.exists():
        raise FileNotFoundError(f"graphe absent ({b}) : lancer « si-graph construire »")
    db = sqlite3.connect(f"file:{b}?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    return db


def attrs(row, tout=True):
    a = json.loads(row["attrs_local"] or "{}") if tout else {}
    a.update(json.loads(row["attrs_ok"] or "{}"))
    return a


def _vis(rows, tout):
    return [r for r in rows if tout or r["cloud_ok"]]


def trouver(db, texte, tout=True, limite=10):
    t = str(texte or "").strip()
    if not t:
        return []
    esc = re.sub(r"([%_\\])", r"\\\1", _cle(t))
    for sql, args in (("select * from noeud where id = ?", (t.lower(),)),
                      ("select * from noeud where nom = ? collate nocase", (t,)),
                      ("select * from noeud where lower(nom) like ? escape '\\'", (esc + ".%",)),
                      ("select * from noeud where id like ? escape '\\' or lower(nom) like ? escape '\\' order by length(nom)",
                       (f"%{esc}%", f"%{esc}%"))):
        r = _vis(db.execute(sql + f" limit {int(limite) * 5}", args).fetchall(), tout)
        r = [x for x in r if x["type"] != "site"] or r
        if r:
            return r[:limite]
    return []


SQL_PARCOURS = """
WITH RECURSIVE parcours(id, prof, chemin) AS (
  SELECT :depart, 0, '|' || :depart || '|'
  UNION ALL
  SELECT l.{autre}, p.prof + 1, p.chemin || l.{autre} || '|'
  FROM parcours p
  JOIN lien l ON l.{ici} = p.id AND l.dependance = 1
  JOIN noeud n ON n.id = l.{autre}
  WHERE p.prof < :prof
    AND instr(p.chemin, '|' || l.{autre} || '|') = 0
    AND (:tout OR (l.cloud_ok = 1 AND n.cloud_ok = 1))
  LIMIT {limite}
)
SELECT p.id, p.prof, p.chemin, n.type, n.nom, n.site FROM parcours p JOIN noeud n ON n.id = p.id
"""


def parcours(db, cible, profondeur=5, tout=True, sens="amont"):
    """sens amont : ce qui dépend de la cible ; aval : ce dont elle dépend. Renvoie (départs, résultats)."""
    departs = trouver(db, cible, tout, 5)
    ici, autre = ("dst", "src") if sens == "amont" else ("src", "dst")
    sql = SQL_PARCOURS.format(ici=ici, autre=autre, limite=MAX_PARCOURS)
    res = {}
    for d in departs:
        for row in db.execute(sql, {"depart": d["id"], "prof": max(1, min(int(profondeur), 12)), "tout": int(tout)}):
            if row["id"] in {x["id"] for x in departs}:
                continue
            if row["id"] not in res or row["prof"] < res[row["id"]]["prof"]:
                res[row["id"]] = dict(row)
    return departs, sorted(res.values(), key=lambda r: (r["prof"], r["type"], r["nom"].lower()))


def texte_parcours(db, cible, profondeur=5, tout=True, sens="amont", maxi=80):
    departs, res = parcours(db, cible, profondeur, tout, sens)
    if not departs:
        return f"Aucune entité trouvée pour « {cible} » (si-graph cherche, ou graphe à reconstruire)."
    titre = "Entités qui dépendent de" if sens == "amont" else "Dépendances de"
    L = [f"{titre} : " + ", ".join(f"{d['type']} {d['nom']} [{d['id']}]" for d in departs),
         f"{len(res)} entité(s) (profondeur ≤ {profondeur})."]
    noms = {d["id"]: d["nom"] for d in departs}
    noms.update({r["id"]: r["nom"] for r in res})
    for r in res[:maxi]:
        etapes = [x for x in r["chemin"].strip("|").split("|")][1:-1]
        via = f" (via {' > '.join(noms.get(x, x) for x in etapes)})" if etapes else ""
        L.append(f"  niveau {r['prof']} : {r['type']} {r['nom']} [{r['id']}]{via}")
    if len(res) > maxi:
        L.append(f"  … {len(res) - maxi} de plus")
    par = collections.Counter(r["type"] for r in res)
    if par:
        L.append("Par type : " + ", ".join(f"{t} {n}" for t, n in par.most_common()))
    return "\n".join(L)


# --- flux ----------------------------------------------------------------------------------------------------------

def _prefixe(db, pre, tout):
    return _vis(db.execute("select * from noeud where substr(id, 1, ?) = ?", (len(pre), pre)).fetchall(), tout)


def _extremite(db, valeur, tout):
    v = str(valeur or "").strip()
    if re.fullmatch(r"[0-9a-fA-F:.]+(/\d{1,3})?", v) and _reseau(v) is not None:
        return _reseau(v), v
    for r in trouver(db, v, tout):
        a = attrs(r, tout)
        for x in _liste(a.get("ip")) + _liste(a.get("ip_gestion")):
            n = _reseau(x)
            if n is not None:
                return n, f"{r['nom']} ({n.network_address})"
    return None, v


def _contexte_reseau(db, net, tout):
    """Sous-réseau connu le plus spécifique, VLAN et interfaces de pare-feu de l'extrémité."""
    out = {"sous_reseau": None, "vlan": None, "interfaces": {}}
    if net is None:
        return out
    meilleurs = []
    for r in _vis(db.execute("select * from noeud where type = 'sous-reseau'").fetchall(), tout):
        sr = _reseau(attrs(r, tout).get("cidr"))
        if sr is not None and sr.prefixlen > 0 and _contenu_dans(net, sr):
            meilleurs.append((sr.prefixlen, r))
    if meilleurs:
        r = max(meilleurs, key=lambda x: x[0])[1]
        out["sous_reseau"] = r["nom"]
        for l in db.execute("select l.dst, l.cloud_ok as lok, n.* from lien l join noeud n on n.id = l.dst "
                            "where l.src = ? and l.rel = 'dans_vlan'", (r["id"],)):
            if tout or (l["lok"] and l["cloud_ok"]):
                a = attrs(l, tout)
                out["vlan"] = f"VLAN {a.get('vlan') or l['nom']}" + (f" ({a['nom_vlan']})" if a.get("nom_vlan") else "")
    for r in _vis(db.execute("select * from noeud where type = 'interface'").fetchall(), tout):
        a = attrs(r, tout)
        sr = _reseau(a.get("cidr"))
        if sr is not None and sr.prefixlen > 0 and _contenu_dans(net, sr):
            fw = a.get("pare_feu") or r["id"].split(":")[1]
            cour = out["interfaces"].get(fw)
            if cour is None or sr.prefixlen > cour[2]:
                out["interfaces"][fw] = (r["nom"], a.get("zone"), sr.prefixlen)
    return out


def _port(spec):
    s = str(spec or "").strip().lower()
    if not s:
        return None, None
    if s == "icmp":
        return "icmp", None
    m = re.fullmatch(r"(\d+)\s*/\s*(tcp|udp)", s) or re.fullmatch(r"(tcp|udp)\s*/\s*(\d+)", s)
    if m:
        a, b = m.groups()
        return (b, int(a)) if a.isdigit() else (a, int(b))
    if s.isdigit():
        return "tcp", int(s)
    raise ValueError(f"port « {spec} » : forme attendue 443/tcp, udp/53, 3389 ou icmp")


def _tri(valeurs):
    """True si une valeur est vraie, None si indéterminée (et aucune vraie), sinon False."""
    v = list(valeurs)
    return True if any(x is True for x in v) else (None if any(x is None for x in v) else False)


class _PareFeu:
    def __init__(self, db, fw, tout):
        self.fw = fw
        objs = _prefixe(db, f"objet:{fw}:", tout)
        self.noms = {r["id"]: r["nom"] for r in objs}
        self.adr = {r["nom"].lower(): attrs(r, tout) for r in objs if r["id"].startswith(f"objet:{fw}:adr:")}
        self.svc = {r["nom"].lower(): attrs(r, tout) for r in objs if r["id"].startswith(f"objet:{fw}:svc:")}
        self.membres = collections.defaultdict(list)
        for l in db.execute("select src, dst, cloud_ok from lien where rel = 'contient' and substr(src, 1, ?) = ?",
                            (len(f"objet:{fw}:"), f"objet:{fw}:")):
            if tout or l["cloud_ok"]:
                self.membres[l["src"]].append(self.noms.get(l["dst"], l["dst"].split(":")[-1]))
        self.zones = collections.defaultdict(set)
        for r in _prefixe(db, f"interface:{fw}:", tout):
            z = attrs(r, tout).get("zone")
            if z:
                self.zones[r["nom"].lower()].add(str(z).lower())
        self.regles = sorted(((attrs(r, tout), r) for r in _prefixe(db, f"regle:{fw}:", tout)),
                             key=lambda x: int(x[0].get("ordre") or 0))

    def adresse(self, nom, net, prof=0):
        n = nom.lower()
        if n == "all":
            return True
        if n == "none":
            return False
        gid = f"objet:{self.fw}:adr:{_cle(nom)}"
        if gid in self.membres and prof < 8:
            return _tri(self.adresse(m, net, prof + 1) for m in self.membres[gid])
        a = self.adr.get(n)
        if a is None:
            return None
        if a.get("cidr"):
            return _contenu_dans(net, _reseau(a["cidr"]))
        if a.get("debut") and a.get("fin"):
            try:
                lo, hi = ipaddress.ip_address(a["debut"]), ipaddress.ip_address(a["fin"])
                return lo.version == net.version and lo <= net.network_address and net.broadcast_address <= hi
            except ValueError:
                return None
        return None                                  # FQDN, géographie, objet dynamique : non évaluable hors ligne

    def service(self, nom, proto, port, prof=0):
        if nom.upper() == "ALL":
            return True
        gid = f"objet:{self.fw}:svc:{_cle(nom)}"
        if gid in self.membres and prof < 8:
            return _tri(self.service(m, proto, port, prof + 1) for m in self.membres[gid])
        a = self.svc.get(nom.lower())
        if a is None:
            return None
        p = str(a.get("protocole") or "TCP/UDP/SCTP").upper()
        if p == "ALL" or (p == "IP" and str(a.get("numero_proto") or "0") == "0"):
            return True
        if proto == "icmp":
            return p.startswith("ICMP")
        if p.startswith("ICMP") or p == "IP":
            return False
        return any(int(lo) <= port <= int(hi) for lo, hi in a.get(proto) or [])

    def interface(self, regle_intfs, connues):
        noms = [x.lower() for x in regle_intfs or []]
        if not noms or "any" in noms:
            return True
        if not connues:
            return None
        return bool(set(noms) & connues)


def flux(db, source, destination, port="", pare_feu="", tout=True):
    src, lib_s = _extremite(db, source, tout)
    dst, lib_d = _extremite(db, destination, tout)
    res = {"source": lib_s, "destination": lib_d, "port": port or "(tout service)", "resultats": [],
           "ctx_source": _contexte_reseau(db, src, tout), "ctx_destination": _contexte_reseau(db, dst, tout),
           "erreur": ""}
    if src is None or dst is None:
        res["erreur"] = "adresse introuvable pour " + " et ".join(x for x, n in ((lib_s, src), (lib_d, dst)) if n is None)
        return res
    proto, num = _port(port)
    murs = [r["id"].split(":", 1)[1] for r in _vis(db.execute("select * from noeud where type = 'pare-feu'").fetchall(), tout)]
    if pare_feu:
        murs = [m for m in murs if m == _cle(pare_feu)]
    concernes = [m for m in murs if m in res["ctx_source"]["interfaces"] or m in res["ctx_destination"]["interfaces"]]
    for fw in concernes or murs:
        pf = _PareFeu(db, fw, tout)
        si = res["ctx_source"]["interfaces"].get(fw)
        di = res["ctx_destination"]["interfaces"].get(fw)
        intf_s = ({si[0].lower()} | pf.zones.get(si[0].lower(), set())) if si else None
        intf_d = ({di[0].lower()} | pf.zones.get(di[0].lower(), set())) if di else None
        r_fw = {"pare_feu": fw, "entree": si[0] if si else "?", "sortie": di[0] if di else "?", "verdict": None,
                "regle": None, "regles": [], "incertaines": [], "desactivees": 0}
        for a, row in pf.regles:
            if a.get("statut") == "disable":
                r_fw["desactivees"] += 1
                continue
            s = _tri(pf.adresse(n, src) for n in a.get("srcaddr") or ["all"])
            d = _tri(pf.adresse(n, dst) for n in a.get("dstaddr") or ["all"])
            if a.get("srcaddr_negate") and s is not None:
                s = not s
            if a.get("dstaddr_negate") and d is not None:
                d = not d
            if a.get("internet_service"):
                d = None
            v = True if proto is None else _tri(pf.service(n, proto, num) for n in a.get("service") or ["ALL"])
            if a.get("service_negate") and v is not None:
                v = not v
            crit = [pf.interface(a.get("srcintf"), intf_s), pf.interface(a.get("dstintf"), intf_d), s, d, v]
            info = {"regle": a.get("politique"), "nom": row["nom"], "action": a.get("action"),
                    "service": ", ".join(a.get("service") or []), "journalisation": a.get("journalisation"),
                    "source": ", ".join(a.get("srcaddr") or []), "destination": ", ".join(a.get("dstaddr") or []),
                    "indetermine": [n for n, x in zip(("interface d'entrée", "interface de sortie", "source",
                                                       "destination", "service"), crit) if x is None]}
            if all(x is True for x in crit):
                if proto is None:
                    r_fw["regles"].append(info)
                    continue
                r_fw.update(verdict=info["action"], regle=info["regle"], detail=info)
                break
            if not any(x is False for x in crit):
                r_fw["incertaines"].append(info)
        if proto is not None and r_fw["verdict"] is None:
            r_fw["verdict"] = "refus-implicite"
        res["resultats"].append(r_fw)
    return res


def texte_flux(db, source, destination, port="", pare_feu="", tout=True):
    f = flux(db, source, destination, port, pare_feu, tout)
    L = [f"Flux {f['source']} → {f['destination']} ({f['port']})"]
    for nom, c in (("Source", f["ctx_source"]), ("Destination", f["ctx_destination"])):
        itf = ", ".join(f"{fw}/{v[0]}" + (f" (zone {v[1]})" if v[1] else "") for fw, v in c["interfaces"].items())
        L.append(f"  {nom} : sous-réseau {c['sous_reseau'] or 'inconnu'} ; {c['vlan'] or 'VLAN inconnu'} ; "
                 f"interface(s) de pare-feu {itf or 'inconnue(s)'}")
    if f["erreur"]:
        return "\n".join(L + [f"  Impossible d'évaluer : {f['erreur']}"])
    if not f["resultats"]:
        L.append("  Aucun pare-feu dans le graphe (collecte FortiGate absente).")
    for r in f["resultats"]:
        L.append(f"- Pare-feu {r['pare_feu']} (entrée {r['entree']}, sortie {r['sortie']}) ; {r['desactivees']} règle(s) "
                 "désactivée(s) ignorée(s)")
        if r["regles"]:
            L.append("  Règles correspondant aux adresses (aucun service précisé, toutes listées) :")
            L += [f"    règle {i['regle']} « {i['nom']} » : {i['action']} ; services {i['service']}" for i in r["regles"][:30]]
        elif r["verdict"] == "refus-implicite":
            L.append("  Verdict : REFUS IMPLICITE (aucune règle active ne correspond entièrement)")
        elif r["verdict"]:
            i = r["detail"]
            L.append(f"  Verdict : {r['verdict'].upper()} par la règle {i['regle']} « {i['nom']} » "
                     f"(source {i['source']} ; destination {i['destination']} ; services {i['service']} ; "
                     f"journalisation {i['journalisation'] or '?'})")
        for i in r["incertaines"][:10]:
            L.append(f"  À vérifier : règle {i['regle']} « {i['nom']} » ({i['action']}) placée avant, non évaluable "
                     f"hors ligne ({', '.join(i['indetermine'])})")
    L.append("Limites : évaluation hors ligne de la configuration collectée (ordre des règles, adresses, services, "
             "interfaces) ; ni routage, ni NAT/VIP, ni ISDB/FQDN, ni local-in. Confirmer par policy-lookup sur le FortiGate.")
    return redact("\n".join(L))[0]


# --- couverture de sauvegarde, orphelins ---------------------------------------------------------------------------

RX_ECHEC = re.compile(r"(?i)fail|échec|echec|error|erreur|warning|avertissement")
RX_ETEINTE = re.compile(r"(?i)off|eteint|éteint|poweredoff")


def couverture(db, tout=True, site=""):
    vms = {r["id"]: r for r in _vis(db.execute("select * from noeud where type = 'vm'").fetchall(), tout)
           if not site or r["site"] == _site(site)}
    jobs = {r["id"]: r for r in _vis(db.execute("select * from noeud where type = 'job'").fetchall(), tout)}
    couvre, exclu, parents = (collections.defaultdict(set) for _ in range(3))
    sans_sauvegarde = set()
    for l in db.execute("select src, rel, dst, cloud_ok from lien where rel in ('sauvegarde', 'exclut', 'heberge_sur', "
                        "'stocke_sur', 'appartient_a', 'classe_dans', 'execute_sur')"):
        if not (tout or l["cloud_ok"]):
            continue
        if l["rel"] == "sauvegarde" and l["src"] in jobs:
            couvre[l["dst"]].add(l["src"])
        elif l["rel"] == "exclut" and l["src"] in jobs:
            exclu[l["dst"]].add(l["src"])
        elif l["rel"] == "execute_sur" and l["dst"] in vms:
            r = db.execute("select * from noeud where id = ?", (l["src"],)).fetchone()
            if r is not None and str(attrs(r, tout).get("sauvegarde", "")).lower() in ("non", "no", "n/a", "aucune"):
                sans_sauvegarde.add(l["dst"])
        elif l["src"] in vms:
            parents[l["src"]].add(l["dst"])
    racines = {j for cible, js in couvre.items() if cible.startswith("conteneur:racine:") for j in js}
    res = {k: [] for k in ("protegees", "inactifs_seulement", "exclues", "sans_job", "sans_job_declare")}
    for vid, v in sorted(vms.items(), key=lambda x: x[1]["nom"].lower()):
        a = attrs(v, tout)
        cand = set(couvre.get(vid, ())) | racines
        for p in parents[vid]:
            cand |= couvre.get(p, set())
        retenus = cand - exclu.get(vid, set())
        actifs = sorted(jobs[j]["nom"] for j in retenus if attrs(jobs[j], tout).get("actif") is not False)
        info = {"id": vid, "nom": v["nom"], "site": v["site"], "etat": a.get("etat") or "?",
                "eteinte": bool(RX_ETEINTE.search(str(a.get("etat") or ""))),
                "jobs": actifs or sorted(jobs[j]["nom"] for j in retenus)}
        if actifs:
            res["protegees"].append(info)
        elif retenus:
            res["inactifs_seulement"].append(info)
        elif cand:
            res["exclues"].append(info)
        elif vid in sans_sauvegarde or str(a.get("sauvegarde", "")).lower() in ("non", "no", "n/a", "aucune"):
            res["sans_job_declare"].append(info)
        else:
            res["sans_job"].append(info)
    absents = []
    for cible in couvre:
        r = db.execute("select * from noeud where id = ?", (cible,)).fetchone()
        if r is not None and r["type"] == "vm" and "vcenter" not in json.loads(r["extracteurs"]) and (tout or r["cloud_ok"]):
            absents.append(r["nom"])
    res["absents_vcenter"] = sorted(absents)
    res["jobs_en_echec"] = sorted(j["nom"] for j in jobs.values() if RX_ECHEC.search(str(attrs(j, tout).get("dernier_resultat") or "")))
    res["jobs_inactifs"] = sorted(j["nom"] for j in jobs.values() if attrs(j, tout).get("actif") is False)
    res["nb_vm"], res["nb_jobs"] = len(vms), len(jobs)
    return res


def texte_couverture(db, tout=True, site="", maxi=50):
    c = couverture(db, tout, site)
    if not c["nb_vm"]:
        return "Aucune VM dans le graphe (collecte vCenter absente ou non visible pour ce client)."

    def bloc(titre, lst):
        if not lst:
            return [f"- {titre} : aucune"]
        lignes = [f"- {titre} : {len(lst)}"]
        for v in lst[:maxi]:
            lignes.append(f"    {v['nom']} ({v['site'] or '?'}, {v['etat']})" + (f" — jobs : {', '.join(v['jobs'])}" if v["jobs"] else ""))
        if len(lst) > maxi:
            lignes.append(f"    … {len(lst) - maxi} de plus")
        return lignes
    L = [f"Couverture de sauvegarde{' — site ' + site if site else ''} : {c['nb_vm']} VM, {c['nb_jobs']} job(s) Veeam ; "
         f"{len(c['protegees'])} protégée(s) par au moins un job actif."]
    allumees = [v for v in c["sans_job"] if not v["eteinte"]]
    L += bloc("VM allumées SANS job", allumees)
    L += bloc("VM éteintes sans job", [v for v in c["sans_job"] if v["eteinte"]])
    L += bloc("VM couvertes seulement par des jobs DÉSACTIVÉS", c["inactifs_seulement"])
    L += bloc("VM exclues des jobs qui les englobent", c["exclues"])
    L += bloc("VM sans job, exclusion déclarée au registre (sauvegarde = non)", c["sans_job_declare"])
    L.append(f"- Objets de job absents de l'inventaire vCenter : {', '.join(c['absents_vcenter'][:maxi]) or 'aucun'}")
    L.append(f"- Jobs dont le dernier résultat est en échec / avertissement : {', '.join(c['jobs_en_echec']) or 'aucun'}")
    L.append(f"- Jobs désactivés : {', '.join(c['jobs_inactifs']) or 'aucun'}")
    L.append("Limites : couverture déduite de la définition des jobs (VM, hôte, datastore, cluster, dossier, étiquette) ; "
             "les points de restauration réels sont à lire dans les sessions Veeam.")
    return "\n".join(L)


def orphelins(db, tout=True):
    noeuds = {r["id"]: r for r in _vis(db.execute("select * from noeud").fetchall(), tout)}
    entrants, sortants = collections.defaultdict(list), collections.defaultdict(list)
    for l in db.execute("select src, rel, dst, cloud_ok, attrs from lien where rel <> 'situe_dans'"):
        if (tout or l["cloud_ok"]) and l["src"] in noeuds and l["dst"] in noeuds:
            entrants[l["dst"]].append((l["rel"], l["src"], json.loads(l["attrs"] or "{}")))
            sortants[l["src"]].append((l["rel"], l["dst"]))
    r = collections.defaultdict(list)
    for i, n in noeuds.items():
        a = attrs(n, tout)
        t = n["type"]
        if t == "site":
            continue
        if a.get("non_resolu") or t == "inconnu":
            r["non_resolues"].append(n)
        elif not entrants[i] and not sortants[i]:
            r["isolees"].append(n)
        if t == "gpo":
            liens = [x for x in entrants[i] if x[0] == "applique"]
            if not liens:
                r["gpo_non_liees"].append(n)
            elif all(x[2].get("actif") is False for x in liens):
                r["gpo_liens_desactives"].append(n)
            if a.get("ordinateur_actif") is False and a.get("utilisateur_actif") is False:
                r["gpo_desactivees"].append(n)
        elif t == "groupe" and a.get("nb_membres") == 0 and not any(x[0] == "membre_de" for x in entrants[i]):
            r["groupes_vides"].append(n)
        elif t == "objet" and str(a.get("sorte", "")).startswith(("adresse", "groupe-adresses")) \
                and n["nom"].lower() not in ("all", "none") \
                and not any(x[0] in ("source", "destination", "contient") for x in entrants[i]):
            r["objets_inutilises"].append(n)
        elif t == "regle" and a.get("statut") == "disable":
            r["regles_desactivees"].append(n)
        elif t == "vlan" and not any(x[0] in ("dans_vlan", "termine_sur", "relie_a") for x in entrants[i] + sortants[i]):
            r["vlan_sans_port"].append(n)
        elif t == "datastore" and not any(x[0] == "stocke_sur" for x in entrants[i]):
            r["datastores_sans_vm"].append(n)
        elif t == "job" and not any(x[0] == "sauvegarde" for x in sortants[i]):
            r["jobs_sans_objet"].append(n)
    return r


TITRES_ORPHELINS = [("non_resolues", "Références non résolues (citées, absentes des inventaires)"),
                    ("isolees", "Entités sans aucune relation"), ("gpo_non_liees", "GPO non liées"),
                    ("gpo_liens_desactives", "GPO dont tous les liens sont désactivés"),
                    ("gpo_desactivees", "GPO entièrement désactivées"), ("groupes_vides", "Groupes AD vides"),
                    ("objets_inutilises", "Objets d'adresse FortiGate non utilisés"),
                    ("regles_desactivees", "Règles FortiGate désactivées"),
                    ("vlan_sans_port", "VLAN sans port, interface ni sous-réseau"),
                    ("datastores_sans_vm", "Banques de données sans VM"), ("jobs_sans_objet", "Jobs sans objet sauvegardé")]


def texte_orphelins(db, tout=True, maxi=40):
    r = orphelins(db, tout)
    L = ["Orphelins et incohérences du graphe (à confirmer : une collecte manquante crée de faux orphelins) :"]
    for k, titre in TITRES_ORPHELINS:
        lst = sorted(r.get(k, []), key=lambda n: (n["type"], n["nom"].lower()))
        L.append(f"- {titre} : {len(lst)}")
        L += [f"    {n['type']} {n['nom']} [{n['id']}]" for n in lst[:maxi]]
        if len(lst) > maxi:
            L.append(f"    … {len(lst) - maxi} de plus")
    return redact("\n".join(L))[0]


# --- export ---------------------------------------------------------------------------------------------------------

def sous_graphe(db, cible, profondeur=2, maxi=60, tout=True, avec_sites=False):
    departs = trouver(db, cible, tout, 3)
    noeuds = {d["id"]: d for d in departs}
    liens, front = set(), list(noeuds)
    for _ in range(max(1, min(int(profondeur), 6))):
        suivant = []
        for nid in front:
            for l in db.execute("select src, rel, dst, cloud_ok from lien where src = ? or dst = ?", (nid, nid)):
                if not (tout or l["cloud_ok"]) or (l["rel"] == "situe_dans" and not avec_sites):
                    continue
                autre = l["dst"] if l["src"] == nid else l["src"]
                if autre not in noeuds:
                    if len(noeuds) >= maxi:
                        continue
                    r = db.execute("select * from noeud where id = ?", (autre,)).fetchone()
                    if r is None or not (tout or r["cloud_ok"]):
                        continue
                    noeuds[autre] = r
                    suivant.append(autre)
                liens.add((l["src"], l["rel"], l["dst"]))
        front = suivant
    return noeuds, sorted(l for l in liens if l[0] in noeuds and l[2] in noeuds)


def export(db, cible, fmt="mermaid", profondeur=2, maxi=60, tout=True):
    noeuds, liens = sous_graphe(db, cible, profondeur, maxi, tout)
    if not noeuds:
        return f"Aucune entité trouvée pour « {cible} »."
    if fmt == "dot":
        def q(s):
            return '"' + str(s).replace("\\", "\\\\").replace('"', '\\"') + '"'
        L = ["digraph si {", "  rankdir=LR;", "  node [shape=box, fontsize=10];"]
        L += [f"  {q(i)} [label={q(n['type'] + chr(10) + n['nom'])}];" for i, n in noeuds.items()]
        L += [f"  {q(s)} -> {q(d)} [label={q(r)}];" for s, r, d in liens]
        return redact("\n".join(L + ["}"]))[0]
    ids = {i: f"n{k}" for k, i in enumerate(noeuds)}

    def lab(s):
        return re.sub(r"[\"<>{}\[\]|]", "'", str(s))
    L = ["flowchart LR"]
    L += [f'  {ids[i]}["{lab(n["type"])}<br/>{lab(n["nom"])}"]' for i, n in noeuds.items()]
    L += [f"  {ids[s]} -->|{lab(r)}| {ids[d]}" for s, r, d in liens]
    return redact("\n".join(L))[0]


def texte_stats(db):
    m = dict(db.execute("select cle, valeur from meta").fetchall())
    L = [f"Graphe construit le {m.get('construit_le', '?')} : {m.get('noeuds')} entités, {m.get('liens')} relations."]
    L.append("Entités : " + ", ".join(f"{t} {n}" for t, n in db.execute(
        "select type, count(*) from noeud group by type order by 2 desc")))
    L.append("Relations : " + ", ".join(f"{t} {n}" for t, n in db.execute(
        "select rel, count(*) from lien group by rel order by 2 desc")))
    L.append("Visibles côté Claude (cloud-ok) : " + " ; ".join(f"{n} {t}" for t, n in (
        ("entités", db.execute("select count(*) from noeud where cloud_ok = 1").fetchone()[0]),
        ("relations", db.execute("select count(*) from lien where cloud_ok = 1").fetchone()[0]))))
    L.append("Fichiers lus :")
    for f in db.execute("select * from fichier order by extracteur, rel"):
        L.append(f"  [{f['extracteur']}] {f['rel']} ({f['diffusion']}) : +{f['noeuds']} entités, +{f['liens']} relations"
                 + (f" — {f['note']}" if f["note"] else ""))
    return "\n".join(L)


# --- auto-test ------------------------------------------------------------------------------------------------------

def selftest():
    ex = GRAPH_DIR / "exemples" / "si-kb"
    controles = []

    def ok(nom, cond):
        controles.append((nom, bool(cond)))
    with tempfile.TemporaryDirectory() as tmp:
        base = pathlib.Path(tmp) / "graphe.sqlite"
        st = construire(ex, base)
        ok(f"construction ({st['noeuds']} entités, {st['liens']} relations, {st['erreurs']} erreur(s))",
           st["noeuds"] > 20 and st["erreurs"] == 0)
        db = ouvrir(base)
        try:
            _, imp = parcours(db, "SQL-EX1-VM", 5, True)
            ok("impact : Appli-Ex dépend de SQL-EX1-VM", any(r["type"] == "application" and r["nom"] == "Appli-Ex" for r in imp))
            _, imp_c = parcours(db, "SQL-EX1-VM", 5, False)
            ok("impact côté Claude : Appli-Ex visible", any(r["nom"] == "Appli-Ex" for r in imp_c))
            ok("impact côté Claude : aucune entité AD (source local)",
               not any(r["type"] in ("serveur", "groupe", "compte-service", "poste") for r in imp_c))
            _, gpo = parcours(db, "EX - Durcissement postes", 4, True)
            ok("impact GPO : OU Postes et PC-EX01", {"Postes", "PC-EX01"} <= {r["nom"] for r in gpo})
            c = couverture(db, True)
            ok("sauvegarde : WEB-EX1-VM sans job", "WEB-EX1-VM" in {v["nom"] for v in c["sans_job"]})
            ok("sauvegarde : TEST-EX1-VM seulement par un job désactivé",
               "TEST-EX1-VM" in {v["nom"] for v in c["inactifs_seulement"]})
            ok("sauvegarde : APP-EX1-VM protégée", "APP-EX1-VM" in {v["nom"] for v in c["protegees"]})
            ok("sauvegarde : DISPARUE-VM absente de vCenter", "DISPARUE-VM" in c["absents_vcenter"])
            f = flux(db, "198.18.21.10", "APP-EX1-VM", "3389/tcp", "", True)
            ok("flux : RDP admin → APP-EX1-VM autorisé par la règle 12",
               f["resultats"] and f["resultats"][0]["verdict"] == "accept" and f["resultats"][0]["regle"] == "12")
            ok("flux : VLAN 910 identifié pour la source", "81" in str(f["ctx_source"]["vlan"]))
            f2 = flux(db, "198.18.30.5", "198.18.40.15", "22/tcp", "", True)
            ok("flux : SSH invités → serveurs refusé", f2["resultats"] and f2["resultats"][0]["verdict"] == "refus-implicite")
            o = orphelins(db, True)
            ok("orphelins : GPO non liée", any(n["nom"] == "EX - Ancienne GPO" for n in o["gpo_non_liees"]))
            ok("orphelins : groupe vide", any(n["nom"] == "GG_EX_VIDE" for n in o["groupes_vides"]))
            ok("orphelins : objet FortiGate inutilisé", any(n["nom"] == "H_INUTILISE" for n in o["objets_inutilises"]))
            ok("orphelins : VLAN 99 sans port", any(n["id"].endswith(":99") for n in o["vlan_sans_port"]))
            ok("orphelins : référence non résolue", any(n["nom"] == "INEXISTANT" for n in o["non_resolues"]))
            ok("export mermaid", export(db, "APP-EX1-VM", "mermaid", 2, 40, True).startswith("flowchart"))
            ok("export dot", export(db, "APP-EX1-VM", "dot", 2, 40, True).startswith("digraph"))
        finally:
            db.close()
    for nom, r in controles:
        print(f"  [{'OK' if r else 'KO'}]  {nom}")
    return 0 if all(r for _, r in controles) else 1


# --- commande -------------------------------------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(prog="si-graph", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cloud", action="store_true", help="vue de l'instance Claude (sources cloud-ok seulement)")
    ap.add_argument("--base", default=None, help="fichier SQLite (défaut 60_INDEX/graphe/graphe.sqlite)")
    sp = ap.add_subparsers(dest="cmd", required=True)
    c = sp.add_parser("construire")
    c.add_argument("--racine", default=None)
    sp.add_parser("stats")
    sp.add_parser("selftest")
    sp.add_parser("orphelins")
    x = sp.add_parser("cherche")
    x.add_argument("texte")
    for nom in ("impact", "dependances"):
        x = sp.add_parser(nom)
        x.add_argument("entite")
        x.add_argument("--profondeur", type=int, default=5)
    x = sp.add_parser("flux")
    x.add_argument("source")
    x.add_argument("destination")
    x.add_argument("--port", default="")
    x.add_argument("--pare-feu", dest="pare_feu", default="")
    x = sp.add_parser("sauvegarde")
    x.add_argument("--site", default="")
    x = sp.add_parser("export")
    x.add_argument("entite")
    x.add_argument("--format", choices=["mermaid", "dot"], default="mermaid")
    x.add_argument("--profondeur", type=int, default=2)
    x.add_argument("--max", type=int, default=60)
    x.add_argument("--sortie", default="")
    a = ap.parse_args()
    tout = not a.cloud
    try:
        if a.cmd == "construire":
            st = construire(a.racine, a.base)
            print(f"Graphe construit : {st['noeuds']} entités, {st['liens']} relations, {st['fichiers']} fichiers lus, "
                  f"{st['erreurs']} en erreur → {st['base']} (détail : si-graph stats)")
            return
        if a.cmd == "selftest":
            sys.exit(selftest())
        db = ouvrir(a.base)
        try:
            if a.cmd == "stats":
                out = texte_stats(db)
            elif a.cmd == "cherche":
                out = "\n".join(f"{r['type']:<16} {r['nom']:<40} [{r['id']}] {r['site']}"
                                for r in trouver(db, a.texte, tout, 40)) or "Aucune entité."
            elif a.cmd in ("impact", "dependances"):
                out = texte_parcours(db, a.entite, a.profondeur, tout, "amont" if a.cmd == "impact" else "aval", 400)
            elif a.cmd == "flux":
                out = texte_flux(db, a.source, a.destination, a.port, a.pare_feu, tout)
            elif a.cmd == "sauvegarde":
                out = texte_couverture(db, tout, a.site, 500)
            elif a.cmd == "orphelins":
                out = texte_orphelins(db, tout, 500)
            else:
                out = export(db, a.entite, a.format, a.profondeur, a.max, tout)
                if a.sortie:
                    pathlib.Path(a.sortie).write_text(out + "\n", encoding="utf-8")
                    out = f"Export écrit : {a.sortie}"
        finally:
            db.close()
        journal({"outil": f"si-graph {a.cmd}", "client": "cli-cloud" if a.cloud else "cli"})
        print(out)
    except (OSError, ValueError, sqlite3.Error) as err:
        sys.exit(f"Refus / erreur : {err}")


if __name__ == "__main__":
    main()
