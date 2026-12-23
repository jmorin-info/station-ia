#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
si-scan-analyse — analyste DEFENSIF de resultats de scan reseau (EXEMPLE).
09/12/2026 (demande de l’administrateur).

NE SCANNE RIEN. Lit des resultats EXISTANTS (nmap .xml/.gnmap, dossier de campagne),
en extrait hotes / ports ouverts / services, et produit une synthese de REMEDIATION
priorisee (ce qu'il faut corriger), en markdown.

Usage :
  si-scan-analyse <chemin>            # un .xml nmap, un .gnmap, ou un dossier de resultats
  si-scan-analyse <chemin> --json     # sortie structuree
  si-scan-analyse <chemin> --narratif # + synthese redigee par le modele local (charge le GPU)
  si-scan-analyse <chemin> --modele si-assistant-open

Volontairement sans dependances externes (stdlib). A lancer avec python3 -I.
"""
import argparse
import glob
import json
import os
import re
import sys
import xml.etree.ElementTree as ET

# ------------------------------------------------------------------ table de risque (defensif : quoi corriger)
# port -> (etiquette, severite, note de remediation)
RISQUE = {
    23:   ("Telnet", "CRITIQUE", "Protocole d'administration EN CLAIR : desactiver, remplacer par SSH."),
    21:   ("FTP", "ELEVE", "Transfert en clair : preferer SFTP/FTPS, restreindre la source."),
    512:  ("rexec", "CRITIQUE", "Service r* en clair : desactiver."),
    513:  ("rlogin", "CRITIQUE", "Service r* en clair : desactiver."),
    514:  ("rsh", "CRITIQUE", "Service r* en clair : desactiver."),
    3389: ("RDP", "ELEVE", "Bureau a distance : limiter aux reseaux d'admin, NLA + MFA, jamais expose."),
    5985: ("WinRM HTTP", "ELEVE", "Admin a distance en clair : preferer 5986 (HTTPS), restreindre la source."),
    5986: ("WinRM HTTPS", "MOYEN", "Admin a distance : restreindre aux postes d'administration."),
    22:   ("SSH", "MOYEN", "Admin a distance : clefs only, restreindre la source, pas d'exposition inutile."),
    445:  ("SMB", "ELEVE", "Partage de fichiers : surface de mouvement lateral, signer SMB, cloisonner."),
    139:  ("NetBIOS", "ELEVE", "Ancien partage : desactiver NetBIOS sur TCP si possible."),
    135:  ("MSRPC", "MOYEN", "RPC Windows : filtrer, ne jamais exposer hors LAN d'admin."),
    161:  ("SNMP", "ELEVE", "Supervision : v1/v2c = communaute en clair, passer en v3, filtrer."),
    162:  ("SNMP trap", "MOYEN", "Filtrer la source."),
    5900: ("VNC", "ELEVE", "Prise de main a distance souvent sans chiffrement : tunnel + restriction."),
    1433: ("MSSQL", "ELEVE", "Base exposee : jamais joignable hors serveurs applicatifs, chiffrer."),
    3306: ("MySQL", "ELEVE", "Base exposee : restreindre aux applis, TLS."),
    5432: ("PostgreSQL", "ELEVE", "Base exposee : restreindre aux applis, TLS, pas de 0.0.0.0."),
    27017:("MongoDB", "ELEVE", "Base exposee : auth + bind interne uniquement."),
    6379: ("Redis", "CRITIQUE", "Souvent sans auth : ne jamais exposer, bind 127.0.0.1 + mot de passe."),
    9200: ("Elasticsearch", "ELEVE", "Souvent sans auth : filtrer, auth, pas d'exposition."),
    11211:("Memcached", "ELEVE", "Sans auth + amplification : bind interne uniquement."),
    389:  ("LDAP", "MOYEN", "Annuaire en clair : preferer LDAPS (636), filtrer."),
    636:  ("LDAPS", "INFO", "Annuaire chiffre : restreindre la source."),
    25:   ("SMTP", "MOYEN", "Relais : verifier anti-relais ouvert, TLS."),
    110:  ("POP3", "MOYEN", "Mail en clair : preferer POP3S/IMAPS."),
    143:  ("IMAP", "MOYEN", "Mail en clair : preferer IMAPS."),
    53:   ("DNS", "MOYEN", "Verifier recursion ouverte / transferts de zone."),
    80:   ("HTTP", "MOYEN", "Web en clair : rediriger vers HTTPS, verifier l'exposition."),
    443:  ("HTTPS", "INFO", "Web chiffre : verifier certificat et version TLS."),
    8080: ("HTTP-alt", "MOYEN", "Admin web frequente : authentifier, restreindre."),
    8443: ("HTTPS-alt", "MOYEN", "Admin web frequente : authentifier, restreindre."),
    8000: ("HTTP-alt", "MOYEN", "Admin web frequente : authentifier, restreindre."),
    10000:("Webmin", "ELEVE", "Admin systeme web : jamais expose, restreindre."),
    2049: ("NFS", "ELEVE", "Partage reseau : restreindre les exports, pas d'exposition."),
    623:  ("IPMI", "CRITIQUE", "Gestion materielle hors-bande : reseau d'admin isole uniquement."),
}
ORDRE = {"CRITIQUE": 0, "ELEVE": 1, "MOYEN": 2, "INFO": 3, "AUTRE": 4}


def _txt(el, defaut=""):
    return el if isinstance(el, str) else (el.get("") if el is None else defaut)


def parse_nmap_xml(chemin):
    """Retourne (hotes, meta). hotes = [{ip, noms, ports:[{port,proto,service,produit,version}]}]."""
    hotes = []
    try:
        with open(chemin, encoding="utf-8", errors="replace") as f:
            data = f.read()
    except OSError as e:
        return [], {"erreur": "lecture impossible (%s)" % e, "source": chemin}
    try:
        racine = ET.fromstring(data)
    except ET.ParseError:
        # scan interrompu : XML non referme -> tronquer au dernier </host> complet et refermer
        idx = data.rfind("</host>")
        if idx == -1:
            return [], {"erreur": "XML illisible, aucun hote complet", "source": chemin}
        try:
            racine = ET.fromstring(data[:idx + 7] + "\n</nmaprun>")
        except ET.ParseError as e:
            return [], {"erreur": "XML irreparable (%s)" % e, "source": chemin}
    meta = {
        "source": chemin,
        "args": racine.get("args", ""),
        "demarre": racine.get("startstr", ""),
    }
    for host in racine.findall("host"):
        st = host.find("status")
        if st is not None and st.get("state") == "down":
            continue
        ip = ""
        for ad in host.findall("address"):
            if ad.get("addrtype") in ("ipv4", "ipv6"):
                ip = ad.get("addr")
                break
        noms = [hn.get("name") for hn in host.findall("hostnames/hostname") if hn.get("name")]
        ports = []
        for p in host.findall("ports/port"):
            etat = p.find("state")
            if etat is None or etat.get("state") != "open":
                continue
            svc = p.find("service")
            ports.append({
                "port": int(p.get("portid")),
                "proto": p.get("protocol", ""),
                "service": (svc.get("name", "") if svc is not None else ""),
                "produit": (svc.get("product", "") if svc is not None else ""),
                "version": (svc.get("version", "") if svc is not None else ""),
            })
        if ip and ports:
            hotes.append({"ip": ip, "noms": noms, "ports": sorted(ports, key=lambda x: x["port"])})
    return hotes, meta


def parse_gnmap(chemin):
    hotes = []
    rx_host = re.compile(r"Host:\s+(\S+).*?Ports:\s+(.+)")
    with open(chemin, encoding="utf-8", errors="replace") as f:
        for ligne in f:
            m = rx_host.search(ligne)
            if not m:
                continue
            ip = m.group(1)
            ports = []
            for champ in m.group(2).split(","):
                bout = champ.strip().split("/")
                if len(bout) >= 5 and bout[1] == "open":
                    ports.append({"port": int(bout[0]), "proto": bout[2],
                                  "service": bout[4], "produit": "", "version": ""})
            if ports:
                hotes.append({"ip": ip, "noms": [], "ports": sorted(ports, key=lambda x: x["port"])})
    return hotes, {"source": chemin}


def trouver_scans(chemin):
    """chemin = fichier ou dossier -> liste de (type, fichier)."""
    if os.path.isfile(chemin):
        if chemin.endswith(".xml"):
            return [("xml", chemin)]
        if chemin.endswith(".gnmap"):
            return [("gnmap", chemin)]
        return []
    res = []
    for x in sorted(glob.glob(os.path.join(chemin, "**", "*.xml"), recursive=True)):
        # ne garder que les XML nmap
        try:
            with open(x, encoding="utf-8", errors="replace") as f:
                tete = f.read(2048)  # la balise <nmaprun arrive apres un long commentaire d'en-tete (nmap Windows)
            if "nmaprun" in tete:
                res.append(("xml", x))
        except OSError:
            pass
    # le .gnmap (ligne par hote) resiste a la troncature : on le prend AUSSI, la fusion dedoublonne
    for g in sorted(glob.glob(os.path.join(chemin, "**", "*.gnmap"), recursive=True)):
        res.append(("gnmap", g))
    return res


def evaluer(hotes):
    """Construit la liste priorisee des points d'attention."""
    points = []
    for h in hotes:
        for p in h["ports"]:
            etiq, sev, note = RISQUE.get(p["port"], (p["service"] or "service", "AUTRE", ""))
            points.append({
                "ip": h["ip"], "noms": h["noms"], "port": p["port"], "proto": p["proto"],
                "service": p["service"], "produit": p["produit"], "version": p["version"],
                "etiquette": etiq, "severite": sev, "remediation": note,
            })
    points.sort(key=lambda x: (ORDRE.get(x["severite"], 9), x["ip"], x["port"]))
    return points


def rendre_markdown(hotes, points, meta):
    out = []
    out.append("# Analyse defensive de scan reseau — EXEMPLE")
    src = meta[0].get("source", "") if isinstance(meta, list) and meta else ""
    out.append("")
    out.append("_Source(s) : %d fichier(s) de scan. Analyse LECTURE SEULE (aucun scan lance)._" % (len(meta) if isinstance(meta, list) else 1))
    nb_crit = sum(1 for p in points if p["severite"] == "CRITIQUE")
    nb_elev = sum(1 for p in points if p["severite"] == "ELEVE")
    out.append("")
    out.append("## Synthese")
    out.append("- Hotes actifs avec ports ouverts : **%d**" % len(hotes))
    out.append("- Ports ouverts au total : **%d**" % len(points))
    out.append("- Points CRITIQUES : **%d** | ELEVES : **%d**" % (nb_crit, nb_elev))
    out.append("")
    out.append("## Points d'attention prioritaires (a corriger en premier)")
    prioritaires = [p for p in points if p["severite"] in ("CRITIQUE", "ELEVE")]
    if not prioritaires:
        out.append("_Aucun port critique/eleve selon la table de risque. Verifier les ports « AUTRE » ci-dessous._")
    else:
        out.append("")
        out.append("| Severite | Hote | Port | Service | A corriger |")
        out.append("|---|---|---|---|---|")
        for p in prioritaires:
            svc = p["etiquette"]
            if p["produit"]:
                svc += " (%s %s)" % (p["produit"], p["version"])
            hote = p["ip"] + ((" / " + p["noms"][0]) if p["noms"] else "")
            out.append("| %s | %s | %d/%s | %s | %s |" % (
                p["severite"], hote, p["port"], p["proto"], svc, p["remediation"]))
    out.append("")
    out.append("## Detail par hote")
    for h in hotes:
        hdr = h["ip"] + ((" (" + ", ".join(h["noms"]) + ")") if h["noms"] else "")
        out.append("")
        out.append("### %s — %d port(s) ouvert(s)" % (hdr, len(h["ports"])))
        for p in h["ports"]:
            etiq, sev, _ = RISQUE.get(p["port"], (p["service"] or "?", "AUTRE", ""))
            det = "%d/%s %s" % (p["port"], p["proto"], etiq)
            if p["produit"]:
                det += " — %s %s" % (p["produit"], p["version"])
            marque = {"CRITIQUE": " **[CRITIQUE]**", "ELEVE": " **[ELEVE]**"}.get(sev, "")
            out.append("- %s%s" % (det, marque))
    out.append("")
    out.append("_Rappel : surface d'exposition a confirmer selon le VLAN source du scan. "
               "L'absence de port ne prouve pas le cloisonnement._")
    return "\n".join(out)


def narratif(markdown, modele):
    """Resume redige par le modele local (Ollama). Echoue proprement si injoignable."""
    import urllib.request
    prompt = (
        "Tu es analyste securite pour EXEMPLE. A partir de ces FAITS de scan reseau "
        "(deja extraits, ne rien inventer), redige une synthese de remediation priorisee, "
        "concrete et courte, en francais. N'ajoute aucun hote ou port absent des faits.\n\n"
        + markdown
    )
    corps = json.dumps({
        "model": modele, "prompt": prompt, "stream": False,
        "options": {"temperature": 0.2},
    }).encode("utf-8")
    req = urllib.request.Request("http://127.0.0.1:11434/api/generate", data=corps,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=180) as r:
            return json.loads(r.read().decode("utf-8")).get("response", "").strip()
    except Exception as e:  # noqa
        return "_(narratif indisponible : %s)_" % e


def main():
    ap = argparse.ArgumentParser(prog="si-scan-analyse",
                                 description="Analyse defensive de resultats de scan (ne scanne rien).")
    ap.add_argument("chemin", help="fichier .xml/.gnmap nmap, ou dossier de resultats")
    ap.add_argument("--json", action="store_true", help="sortie structuree JSON")
    ap.add_argument("--narratif", action="store_true", help="ajoute une synthese redigee par le modele local")
    ap.add_argument("--modele", default="si-assistant-open", help="modele Ollama pour --narratif")
    args = ap.parse_args()

    if not os.path.exists(args.chemin):
        print("chemin introuvable : %s" % args.chemin, file=sys.stderr)
        return 2
    scans = trouver_scans(args.chemin)
    if not scans:
        print("aucun scan nmap (.xml/.gnmap) trouve sous : %s" % args.chemin, file=sys.stderr)
        return 1

    tous_hotes, metas = {}, []
    for typ, fich in scans:
        h, m = parse_nmap_xml(fich) if typ == "xml" else parse_gnmap(fich)
        metas.append(m)
        for host in h:
            cle = host["ip"]
            if cle in tous_hotes:
                vus = {(p["port"], p["proto"]) for p in tous_hotes[cle]["ports"]}
                for p in host["ports"]:
                    if (p["port"], p["proto"]) not in vus:
                        tous_hotes[cle]["ports"].append(p)
                tous_hotes[cle]["ports"].sort(key=lambda x: x["port"])
                for n in host["noms"]:
                    if n not in tous_hotes[cle]["noms"]:
                        tous_hotes[cle]["noms"].append(n)
            else:
                tous_hotes[cle] = host
    hotes = sorted(tous_hotes.values(), key=lambda x: x["ip"])
    points = evaluer(hotes)

    if args.json:
        print(json.dumps({"hotes": hotes, "points": points,
                          "sources": [m.get("source") for m in metas]},
                         ensure_ascii=False, indent=2))
        return 0

    md = rendre_markdown(hotes, points, metas)
    print(md)
    if args.narratif:
        print("\n## Synthese redigee (modele local %s)\n" % args.modele)
        print(narratif(md, args.modele))
    return 0


if __name__ == "__main__":
    sys.exit(main())
