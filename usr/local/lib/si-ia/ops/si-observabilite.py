#!/opt/si-ia/venv/bin/python
# -*- coding: utf-8 -*-
"""si-observabilite : tableau de bord d'observabilite de la station IA locale (page HTML statique autonome).

09/12/2026 (demande de l’administrateur) 

LECTURE SEULE : lit les journaux du routeur et du pont MCP, l'etat Ollama, systemd, le sysfs GPU ; n'ecrit qu'UN fichier
HTML (ecriture atomique) dans le dossier de sortie. Bibliotheque standard uniquement (aucun pip install).

Donnees agregees uniquement. Jamais lus ni affiches : contenu des prompts, champ « args » / « reference » / « sortie » du
journal MCP, secrets. Seuls les champs listes dans CHAMPS_* ci-dessous sont extraits. Le budget claude est lu dans
l'environnement (ROUTER_CLAUDE_BUDGET_USD) ou, a defaut, dans /etc/si-ia/si-ia.env (cette seule cle), defaut 20.

Usage :
  si-observabilite.py [--jours 7] [--sortie /srv/si-app/observabilite/index.html]
  si-observabilite.py --demo --sortie exemple.html     (donnees factices, aucun acces a la station)
"""
import argparse, collections, datetime as dt, html, json, os, random, re, statistics, subprocess, sys, tempfile, urllib.request

ROUTEUR_AUTO = "/srv/si-kb/99_ADMIN/router/auto.jsonl"
ROUTEUR_JOURNAL = "/srv/si-kb/99_ADMIN/router/journal.jsonl"
JOURNAL_MCP = "/srv/si-kb/99_ADMIN/journal-mcp.jsonl"
ENV_FILE = "/etc/si-ia/si-ia.env"
OLLAMA_PS = "http://127.0.0.1:11434/api/ps"
# Champs autorises (liste blanche) : tout le reste est ignore.
CHAMPS_AUTO = ("horodatage", "evenement", "niveau", "classe", "score", "raisons")
CHAMPS_APPEL = ("horodatage", "resultat", "alias", "modele", "jetons_entree", "jetons_sortie", "cout_usd", "duree_s", "appelant")
CHAMPS_MCP = ("horodatage", "outil", "client", "niveau", "duree_s", "ok")


# ---------------------------------------------------------------- lecture
def lire_jsonl(chemin, champs, depuis):
    """Retourne la liste des enregistrements (liste blanche de champs) plus recents que `depuis`. Tolere lignes invalides."""
    sortie, ignorees = [], 0
    try:
        f = open(chemin, "r", encoding="utf-8", errors="replace")
    except OSError as e:
        return None, "illisible (%s)" % e.strerror
    with f:
        for ligne in f:
            try:
                d = json.loads(ligne)
                t = dt.datetime.fromisoformat(d["horodatage"])
            except Exception:
                ignorees += 1
                continue
            if t.tzinfo is None:
                t = t.astimezone()
            if t < depuis:
                continue
            r = {k: d.get(k) for k in champs}
            r["_t"] = t
            sortie.append(r)
    return sortie, ("%d ligne(s) invalide(s) ignoree(s)" % ignorees if ignorees else "")


def num(v, defaut=0.0):
    try:
        return float(v)
    except (TypeError, ValueError):
        return defaut


def budget_claude():
    v = os.environ.get("ROUTER_CLAUDE_BUDGET_USD")
    if v is None:
        try:
            with open(ENV_FILE, encoding="utf-8", errors="replace") as f:
                for l in f:
                    m = re.match(r"\s*ROUTER_CLAUDE_BUDGET_USD\s*=\s*['\"]?([0-9.]+)", l)
                    if m:
                        v = m.group(1)
        except OSError:
            pass
    return num(v, 20.0)


def etat_ollama():
    try:
        with urllib.request.urlopen(OLLAMA_PS, timeout=5) as r:  # GET /api/ps : ne charge aucun modele
            d = json.load(r)
        return [{"nom": m.get("name", "?"), "taille": m.get("size", 0), "vram": m.get("size_vram", 0),
                 "ctx": m.get("context_length", 0), "expire": m.get("expires_at", "")} for m in d.get("models", [])], ""
    except Exception as e:
        return None, "Ollama injoignable (%s)" % type(e).__name__


def etat_vram():
    """Carte dediee = la plus grande VRAM >= 4 Gio (l'iGPU n'a que 512 Mo)."""
    best = None
    try:
        for c in sorted(os.listdir("/sys/class/drm")):
            if not re.fullmatch(r"card\d+", c):
                continue
            d = "/sys/class/drm/%s/device/" % c
            try:
                tot = int(open(d + "mem_info_vram_total").read())
                use = int(open(d + "mem_info_vram_used").read())
            except (OSError, ValueError):
                continue
            if tot >= 4 * 2**30 and (best is None or tot > best[1]):
                best = (use, tot)
    except OSError:
        pass
    return best


def etat_services():
    """Liste (nom, type, etat, sous-etat, resultat) des services si-* + nombre de timers actifs."""
    try:
        out = subprocess.run(["systemctl", "list-units", "--all", "--plain", "--no-legend", "--type=service", "si-*"],
                             capture_output=True, text=True, timeout=20).stdout
        noms = [l.split()[0] for l in out.splitlines() if l.strip()]
        res = []
        if noms:
            show = subprocess.run(["systemctl", "show", "-p", "Id,Type,ActiveState,SubState,Result"] + noms,
                                  capture_output=True, text=True, timeout=30).stdout
            for bloc in show.strip().split("\n\n"):
                p = dict(l.split("=", 1) for l in bloc.splitlines() if "=" in l)
                if p.get("Id"):
                    res.append((p["Id"], p.get("Type", ""), p.get("ActiveState", ""), p.get("SubState", ""), p.get("Result", "")))
        tm = subprocess.run(["systemctl", "list-units", "--all", "--plain", "--no-legend", "--type=timer", "si-*"],
                            capture_output=True, text=True, timeout=20).stdout
        timers = sum(1 for l in tm.splitlines() if " active " in l)
        return sorted(res), timers
    except Exception:
        return None, 0


def classer_service(s):
    _, typ, act, sub, resu = s
    if act == "failed" or (resu not in ("", "success") and act != "active"):
        return "alerte"
    if act in ("activating", "deactivating", "reloading"):
        return "attention"
    return "ok"


# ---------------------------------------------------------------- donnees factices (--demo)
def donnees_demo(depuis):
    rnd = random.Random(20261209)
    now = dt.datetime.now().astimezone()
    autos, appels, mcp = [], [], []
    niveaux = [("rapide", "rapide", 0.62), ("reflexion", "reflexion", 0.2), ("code", "code", 0.09), ("agent", "rapide", 0.05), ("vision", "vision", 0.04)]
    alias_m = {"rapide": ("si-rapide", "si-assistant"), "reflexion": ("si-reflexion", "si-assistant"), "code": ("si-code", "modele-code-demo"),
               "agent": ("si-agent", "si-agent"), "vision": ("si-vision", "modele-vision-demo")}
    raisons = ["demande courte", "tache simple", "demande longue", "outils:agent (rapide)", "code detecte"]
    for i in range(900):
        t = now - dt.timedelta(minutes=rnd.randint(0, 7 * 24 * 60))
        n, c, _ = rnd.choices(niveaux, [x[2] for x in niveaux])[0]
        autos.append({"horodatage": t.isoformat(), "evenement": "auto", "niveau": n, "classe": c, "score": rnd.randint(-4, 6),
                      "raisons": rnd.sample(raisons, 2), "_t": t})
        a, m = alias_m[n]
        cloud = rnd.random() < 0.015
        if cloud:
            a, m = "si-claude", "claude-demo"
        ji, jo = rnd.randint(200, 6000), rnd.randint(10, 900)
        appels.append({"horodatage": t.isoformat(), "resultat": "echec" if rnd.random() < 0.02 else "ok", "alias": a, "modele": m,
                       "jetons_entree": ji, "jetons_sortie": jo, "cout_usd": round((ji * 3 + jo * 15) / 1e6, 5) if cloud else 0.0,
                       "duree_s": round(rnd.lognormvariate(1.8 if not cloud else 1.2, 0.8), 2),
                       "appelant": rnd.choice(["utilisateur-demo-1", "utilisateur-demo-1", "cle-maitre"]), "_t": t})
    for i in range(120):
        t = now - dt.timedelta(minutes=rnd.randint(0, 7 * 24 * 60))
        o = rnd.choices(["kb_search", "docs_contenu", "web_search", "docs_creer_docx", "si-drift", "omnisloth.etat"], [8, 6, 4, 3, 2, 2])[0]
        mcp.append({"horodatage": t.isoformat(), "outil": o, "client": rnd.choice(["local", "local", "claude"]), "niveau": None,
                    "duree_s": round(rnd.lognormvariate(0.3, 1.0), 2), "ok": rnd.random() > 0.03, "_t": t})
    services = [(n, "simple", "active", "running", "success") for n in ("si-router.service", "si-agent.service", "si-mcpo.service", "si-alertes.service", "si-web-passerelle.service")]
    services += [(n, "oneshot", "inactive", "dead", "success") for n in ("si-sante.service", "si-metriques.service", "si-drift.service")]
    services += [("si-gpu-cache.service", "oneshot", "activating", "start", "success"), ("si-openwebui-update.service", "oneshot", "failed", "failed", "exit-code")]
    return autos, appels, mcp, services, 6, [{"nom": "modele-demo:latest", "taille": 12827293121, "vram": 12827293121, "ctx": 98304,
                                              "expire": (now + dt.timedelta(minutes=29)).isoformat()}], (15679533056, 17163091968), 20.0


# ---------------------------------------------------------------- agregation
def pct(valeurs, p):
    if not valeurs:
        return None
    v = sorted(valeurs)
    return v[min(len(v) - 1, int(round(p / 100 * (len(v) - 1))))]


def est_cloud(r):
    return "claude" in (r.get("alias") or "").lower() or "claude" in (r.get("modele") or "").lower() or num(r.get("cout_usd")) > 0


def agreger(autos, appels, mcp, jours, now):
    A = {}
    auto = [r for r in (autos or []) if r.get("evenement") == "auto"]
    A["niveaux"] = collections.Counter(r.get("niveau") or "?" for r in auto)
    A["classes"] = collections.Counter(r.get("classe") or "?" for r in auto)
    rc = collections.Counter()
    for r in auto:
        rs = r.get("raisons")
        for x in (rs if isinstance(rs, list) else []):
            x = str(x)[:60]
            rc[x] += 1
    A["raisons"] = [(k, v) for k, v in rc.most_common(8) if v >= 3]   # seuil : pas de motif rare/identifiant
    sc = [num(r.get("score")) for r in auto]
    A["score_moy"] = statistics.mean(sc) if sc else None
    A["n_auto"] = len(auto)
    ap = appels or []
    A["n_appels"] = len(ap)
    A["echecs"] = sum(1 for r in ap if r.get("resultat") != "ok")
    par_alias = collections.defaultdict(lambda: {"n": 0, "ji": 0, "jo": 0, "cout": 0.0, "d": [], "ech": 0, "cloud": False})
    for r in ap:
        a = par_alias[r.get("alias") or "?"]
        a["n"] += 1
        a["ji"] += int(num(r.get("jetons_entree")))
        a["jo"] += int(num(r.get("jetons_sortie")))
        a["cout"] += num(r.get("cout_usd"))
        a["d"].append(num(r.get("duree_s")))
        a["ech"] += r.get("resultat") != "ok"
        a["cloud"] = a["cloud"] or est_cloud(r)
    A["alias"] = sorted(par_alias.items(), key=lambda kv: -kv[1]["n"])
    par_modele = collections.Counter(r.get("modele") or "?" for r in ap)
    A["modeles"] = par_modele.most_common(8)
    tot = {"local": {"n": 0, "j": 0, "cout": 0.0}, "cloud": {"n": 0, "j": 0, "cout": 0.0}}
    for r in ap:
        k = tot["cloud" if est_cloud(r) else "local"]
        k["n"] += 1
        k["j"] += int(num(r.get("jetons_entree"))) + int(num(r.get("jetons_sortie")))
        k["cout"] += num(r.get("cout_usd"))
    A["tot"] = tot
    A["appelants"] = collections.Counter(r.get("appelant") or "?" for r in ap).most_common(5)
    debut_mois = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    A["depense_mois"] = sum(num(r.get("cout_usd")) for r in ap if r["_t"] >= debut_mois and est_cloud(r))
    A["mois_partiel"] = (now - dt.timedelta(days=jours)) > debut_mois   # fenetre plus courte que le mois : depense sous-estimee
    jour = collections.defaultdict(lambda: [0, 0])
    for r in ap:
        jour[r["_t"].astimezone().date()][1 if est_cloud(r) else 0] += 1
    A["jours"] = [(d, jour[d][0], jour[d][1]) for d in sorted(jour)]
    heures = [0] * 24
    for r in ap:
        heures[r["_t"].astimezone().hour] += 1
    A["heures"] = heures
    om = collections.defaultdict(lambda: {"n": 0, "d": [], "ko": 0})
    for r in (mcp or []):
        o = om[r.get("outil") or "?"]
        o["n"] += 1
        if r.get("duree_s") is not None:
            o["d"].append(num(r.get("duree_s")))
        o["ko"] += r.get("ok") is False
    A["outils"] = sorted(om.items(), key=lambda kv: -kv[1]["n"])
    A["clients"] = collections.Counter(r.get("client") or "?" for r in (mcp or [])).most_common(5)
    A["n_mcp"] = len(mcp or [])
    lat = [num(r.get("duree_s")) for r in ap if r.get("resultat") == "ok"]
    A["lat"] = (pct(lat, 50), pct(lat, 95), pct(lat, 99))
    return A


# ---------------------------------------------------------------- rendu SVG / HTML
E = html.escape
C_LOCAL, C_CLOUD, C_GRIS, C_ALERTE, C_ATT = "#1f3a5f", "#b5651d", "#8a94a3", "#b3261e", "#c28a00"


def fmt_n(n):
    return "{:,}".format(int(n)).replace(",", " ")


def fmt_s(v):
    return "n/d" if v is None else ("%.1f s" % v if v < 100 else "%.0f s" % v)


def barres(items, couleur=C_LOCAL, unite="", largeur=520):
    """Barres horizontales SVG. items = [(libelle, valeur)]."""
    if not items:
        return '<p class="vide">Aucune donnee sur la periode.</p>'
    mx = max(v for _, v in items) or 1
    h = 24
    out = ['<svg viewBox="0 0 %d %d" role="img" width="100%%" aria-label="barres">' % (largeur, h * len(items) + 4)]
    for i, (l, v) in enumerate(items):
        y = i * h + 2
        w = max(1, (largeur - 250) * v / mx)
        out.append('<text x="0" y="%d" class="lb">%s</text>' % (y + 15, E(str(l)[:30])))
        out.append('<rect x="190" y="%d" width="%.1f" height="16" fill="%s" rx="2"/>' % (y + 2, w, couleur))
        out.append('<text x="%.1f" y="%d" class="vl">%s%s</text>' % (190 + w + 6, y + 15, fmt_n(v), unite))
    out.append("</svg>")
    return "".join(out)


def colonnes_jours(jours):
    if not jours:
        return '<p class="vide">Aucune donnee sur la periode.</p>'
    W, H, base = 560, 150, 125
    mx = max(a + b for _, a, b in jours) or 1
    pas = (W - 40) / len(jours)
    out = ['<svg viewBox="0 0 %d %d" role="img" width="100%%" aria-label="appels par jour">' % (W, H)]
    for i, (d, a, b) in enumerate(jours):
        x = 30 + i * pas
        bw = pas * 0.6
        ha, hb = 100 * a / mx, 100 * b / mx
        out.append('<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" fill="%s"><title>%s : %d local, %d cloud</title></rect>'
                   % (x, base - ha, bw, ha, C_LOCAL, d.strftime("%d/%m"), a, b))
        if b:
            out.append('<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" fill="%s"/>' % (x, base - ha - hb, bw, hb, C_CLOUD))
        out.append('<text x="%.1f" y="%d" class="ax" text-anchor="middle">%s</text>' % (x + bw / 2, base + 14, d.strftime("%d/%m")))
        out.append('<text x="%.1f" y="%.1f" class="ax" text-anchor="middle">%d</text>' % (x + bw / 2, base - ha - hb - 3, a + b))
    out.append("</svg>")
    return "".join(out)


def colonnes_heures(h):
    W, H, base = 560, 110, 85
    mx = max(h) or 1
    out = ['<svg viewBox="0 0 %d %d" role="img" width="100%%" aria-label="appels par heure">' % (W, H)]
    for i, v in enumerate(h):
        x = 20 + i * 22
        hh = 70 * v / mx
        out.append('<rect x="%d" y="%.1f" width="14" height="%.1f" fill="%s"><title>%02d h : %d</title></rect>' % (x, base - hh, hh, C_LOCAL, i, v))
        if i % 3 == 0:
            out.append('<text x="%d" y="%d" class="ax" text-anchor="middle">%02d</text>' % (x + 7, base + 14, i))
    out.append("</svg>")
    return "".join(out)


def jauge(val, tot, libelle, detail, seuils=(0.7, 0.9)):
    r = (val / tot) if tot else 0
    c = C_LOCAL if r < seuils[0] else (C_ATT if r < seuils[1] else C_ALERTE)
    return ('<div class="jauge"><div class="jl"><b>%s</b><span>%s</span></div><svg viewBox="0 0 300 14" width="100%%" role="img" aria-label="%s %.0f %%">'
            '<rect width="300" height="14" rx="3" fill="#e4e8ee"/><rect width="%.1f" height="14" rx="3" fill="%s"/></svg></div>'
            % (E(libelle), E(detail), E(libelle), r * 100, min(r, 1) * 300, c))


def tuile(titre, valeur, sous=""):
    return '<div class="tuile"><div class="tt">%s</div><div class="tv">%s</div><div class="ts">%s</div></div>' % (E(titre), valeur, E(sous))


def go(n):
    return "%.1f Gio" % (n / 2**30)


def page(A, services, timers, ollama, vram, budget, jours, now, notes, demo):
    el = []
    cl, lo = A["tot"]["cloud"], A["tot"]["local"]
    jt = cl["j"] + lo["j"]
    p50, p95, p99 = A["lat"]
    svc_cls = collections.Counter(classer_service(s) for s in (services or []))
    # tuiles
    tu = [tuile("Appels modeles", fmt_n(A["n_appels"]), "%d echec(s)" % A["echecs"]),
          tuile("Decisions de routage", fmt_n(A["n_auto"]), "score moyen %s" % ("n/d" if A["score_moy"] is None else "%.1f" % A["score_moy"])),
          tuile("Jetons (local / cloud)", "%s / %s" % (fmt_n(lo["j"]), fmt_n(cl["j"])), "%.1f %% cloud" % (100 * cl["j"] / jt if jt else 0)),
          tuile("Cout cloud (fenetre)", "%.2f USD" % cl["cout"], "local : 0 USD (electricite hors perimetre)"),
          tuile("Latence p50 / p95", "%s / %s" % (fmt_s(p50), fmt_s(p95)), "appels reussis, p99 %s" % fmt_s(p99)),
          tuile("Services si-*", "%d ok" % svc_cls["ok"], "%d attention, %d en echec, %d timers actifs" % (svc_cls["attention"], svc_cls["alerte"], timers))]
    el.append('<section class="tuiles">%s</section>' % "".join(tu))
    # budget + vram
    j = []
    mois_note = " (fenetre %d j < mois : minimum)" % jours if A["mois_partiel"] else ""
    j.append(jauge(A["depense_mois"], budget, "Budget claude du mois", "%.2f / %.2f USD%s" % (A["depense_mois"], budget, mois_note)))
    if vram:
        j.append(jauge(vram[0], vram[1], "VRAM carte dediee", "%s / %s" % (go(vram[0]), go(vram[1])), (0.85, 0.95)))
    else:
        j.append('<p class="vide">VRAM : carte dediee introuvable.</p>')
    el.append('<section><h2>Budget et VRAM</h2>%s</section>' % "".join(j))
    # ollama
    if ollama:
        lg = "".join("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
                     % (E(m["nom"]), go(m["taille"]), "%.0f %%" % (100 * m["vram"] / m["taille"] if m["taille"] else 0), fmt_n(m["ctx"]), E(m["expire"][11:16] or "")) for m in ollama)
        el.append('<section><h2>Ollama : modeles charges</h2><table><tr><th>Modele</th><th>Taille</th><th>En VRAM</th><th>Contexte</th><th>Dechargement</th></tr>%s</table></section>' % lg)
    else:
        el.append('<section><h2>Ollama : modeles charges</h2><p class="vide">Aucun modele charge%s.</p></section>' % ("" if ollama is not None else " ou Ollama injoignable"))
    # routage
    ordre = ["rapide", "reflexion", "code", "vision", "agent"]
    niv = sorted(A["niveaux"].items(), key=lambda kv: (ordre.index(kv[0]) if kv[0] in ordre else 99, -kv[1]))
    el.append('<section class="deux"><div><h2>Niveaux de routage</h2>%s</div><div><h2>Classes</h2>%s</div></section>'
              % (barres(niv), barres(A["classes"].most_common())))
    el.append('<section><h2>Motifs de routage les plus frequents</h2>%s<p class="note">Libelles generiques du classifieur, affiches a partir de 3 occurrences.</p></section>'
              % barres(A["raisons"], C_GRIS))
    # alias
    lg = []
    for a, d in A["alias"]:
        lg.append("<tr><td>%s%s</td><td class=n>%s</td><td class=n>%s</td><td class=n>%s</td><td class=n>%.4f</td><td class=n>%s</td><td class=n>%s</td><td class=n>%d</td></tr>"
                  % (E(a), ' <span class="cl">cloud</span>' if d["cloud"] else "", fmt_n(d["n"]), fmt_n(d["ji"]), fmt_n(d["jo"]), d["cout"],
                     fmt_s(pct(d["d"], 50)), fmt_s(pct(d["d"], 95)), d["ech"]))
    el.append('<section><h2>Alias : appels, jetons, cout, latence</h2><table><tr><th>Alias</th><th>Appels</th><th>Jetons entree</th><th>Jetons sortie</th>'
              '<th>Cout USD</th><th>p50</th><th>p95</th><th>Echecs</th></tr>%s</table></section>' % "".join(lg))
    el.append('<section class="deux"><div><h2>Top modeles (appels)</h2>%s</div><div><h2>Appelants</h2>%s</div></section>'
              % (barres(A["modeles"]), barres(A["appelants"], C_GRIS)))
    el.append('<section><h2>Appels par jour <span class="lg"><i style="background:%s"></i>local <i style="background:%s"></i>cloud</span></h2>%s</section>' % (C_LOCAL, C_CLOUD, colonnes_jours(A["jours"])))
    el.append('<section><h2>Appels par heure de la journee</h2>%s</section>' % colonnes_heures(A["heures"]))
    # mcp
    lg = "".join("<tr><td>%s</td><td class=n>%d</td><td class=n>%s</td><td class=n>%s</td><td class=n>%d</td></tr>"
                 % (E(o), d["n"], fmt_s(statistics.median(d["d"]) if d["d"] else None), fmt_s(pct(d["d"], 95)), d["ko"]) for o, d in A["outils"][:12])
    el.append('<section><h2>Outils MCP les plus appeles (%d appels)</h2><table><tr><th>Outil</th><th>Appels</th><th>Mediane</th><th>p95</th><th>Echecs</th></tr>%s</table>'
              '<p class="note">Clients : %s. Aucun argument ni resultat n\'est lu.</p></section>'
              % (A["n_mcp"], lg or "<tr><td colspan=5 class=vide>Aucune donnee</td></tr>", E(", ".join("%s (%d)" % kv for kv in A["clients"]) or "n/d")))
    # services
    if services is None:
        el.append('<section><h2>Sante des services</h2><p class="vide">systemctl indisponible.</p></section>')
    else:
        rang = {"alerte": 0, "attention": 1, "ok": 2}
        tri = sorted(services, key=lambda s: (rang[classer_service(s)], s[0]))
        lg = []
        for s in tri:
            c = classer_service(s)
            lg.append('<tr><td>%s</td><td>%s</td><td>%s/%s</td><td>%s</td><td><span class="pastille %s">%s</span></td></tr>'
                      % (E(s[0]), E(s[1]), E(s[2]), E(s[3]), E(s[4]), c, {"ok": "OK", "attention": "Attention", "alerte": "Echec"}[c]))
        el.append('<section><h2>Sante des services si-*</h2><table><tr><th>Service</th><th>Type</th><th>Etat</th><th>Resultat</th><th></th></tr>%s</table>'
                  '<p class="note">Les services « oneshot » arretes avec le resultat success sont normaux (declenches par timer).</p></section>' % "".join(lg))
    avert = "".join("<li>%s</li>" % E(n) for n in notes)
    pied = ('<footer>%sGenere le %s - fenetre : %d jour(s) - lecture seule, donnees agregees, aucun contenu de prompt ni secret.</footer>'
            % ('<div class="demo">DONNEES FACTICES (exemple de rendu)</div>' if demo else "", now.strftime("%d/%m/%Y %H:%M"), jours))
    return ('<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            '<meta http-equiv="refresh" content="300"><meta name="robots" content="noindex"><title>Station IA - observabilite</title><style>%s</style></head><body>'
            '<header><h1>Station IA EXEMPLE - observabilite</h1><span>%s</span></header><main>%s%s</main>%s</body></html>'
            % (CSS, now.strftime("%d/%m/%Y %H:%M"), ('<ul class="avert">%s</ul>' % avert) if avert else "", "".join(el), pied))


CSS = """
:root{--b:#1f3a5f;--t:#1d2733;--g:#5b6675;--l:#d9dee6;--f:#f5f7fa}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 "Segoe UI",system-ui,Arial,sans-serif;color:var(--t);background:var(--f)}
header{background:var(--b);color:#fff;padding:14px 24px;display:flex;justify-content:space-between;align-items:baseline}
header h1{font-size:18px;margin:0;font-weight:600}header span{opacity:.8;font-size:13px}
main{max-width:1100px;margin:0 auto;padding:18px}section{background:#fff;border:1px solid var(--l);border-radius:6px;padding:14px 18px;margin-bottom:14px}
h2{font-size:15px;margin:0 0 10px;color:var(--b)}.deux{display:grid;grid-template-columns:1fr 1fr;gap:24px}
.tuiles{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;background:none;border:0;padding:0}
.tuile{background:#fff;border:1px solid var(--l);border-radius:6px;padding:12px 16px}.tt{color:var(--g);font-size:12px}.tv{font-size:22px;font-weight:600;color:var(--b)}.ts{color:var(--g);font-size:12px}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:5px 8px;border-bottom:1px solid var(--l)}th{color:var(--g);font-weight:600;font-size:12px}td.n{text-align:right;font-variant-numeric:tabular-nums}
svg .lb{font-size:12px;fill:var(--t)}svg .vl{font-size:12px;fill:var(--g)}svg .ax{font-size:10px;fill:var(--g)}
.jauge{margin-bottom:10px}.jl{display:flex;justify-content:space-between;font-size:13px}.jl span{color:var(--g)}
.pastille{padding:1px 8px;border-radius:10px;font-size:12px;color:#fff;background:#3b7a57}.pastille.attention{background:#c28a00}.pastille.alerte{background:#b3261e}
.cl{font-size:11px;color:#fff;background:#b5651d;padding:0 6px;border-radius:8px}.lg{font-size:12px;color:var(--g);font-weight:400;margin-left:12px}.lg i{display:inline-block;width:10px;height:10px;margin:0 4px 0 10px}
.note,.vide{color:var(--g);font-size:12px}.avert{background:#fff4e0;border:1px solid #e6c27a;border-radius:6px;padding:8px 8px 8px 28px;margin:0 0 14px}
.demo{background:#b3261e;color:#fff;text-align:center;padding:4px;font-weight:600}footer{text-align:center;color:var(--g);font-size:12px;padding:14px}
@media(max-width:800px){.tuiles{grid-template-columns:1fr 1fr}.deux{grid-template-columns:1fr}}
"""


# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="Genere la page d'observabilite (lecture seule).")
    ap.add_argument("--jours", type=int, default=7)
    ap.add_argument("--sortie", default="/srv/si-app/observabilite/index.html")
    ap.add_argument("--demo", action="store_true", help="donnees factices, aucun acces a la station")
    a = ap.parse_args()
    now = dt.datetime.now().astimezone()
    depuis = now - dt.timedelta(days=a.jours)
    notes = []
    if a.demo:
        autos, appels, mcp, services, timers, ollama, vram, budget = donnees_demo(depuis)
    else:
        autos, n1 = lire_jsonl(ROUTEUR_AUTO, CHAMPS_AUTO, depuis)
        appels, n2 = lire_jsonl(ROUTEUR_JOURNAL, CHAMPS_APPEL, depuis)
        mcp, n3 = lire_jsonl(JOURNAL_MCP, CHAMPS_MCP, depuis)
        for nom, d, n in (("Decisions de routage", autos, n1), ("Journal des appels", appels, n2), ("Journal MCP", mcp, n3)):
            if d is None:
                notes.append("%s : %s" % (nom, n))
            elif n:
                notes.append("%s : %s" % (nom, n))
        ollama, no = etat_ollama()
        if ollama is None:
            notes.append(no)
        services, timers = etat_services()
        vram = etat_vram()
        budget = budget_claude()
    A = agreger(autos, appels, mcp, a.jours, now)
    sortie = page(A, services, timers, ollama, vram, budget, a.jours, now, notes, a.demo)
    os.makedirs(os.path.dirname(os.path.abspath(a.sortie)), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(a.sortie)), prefix=".obs-")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(sortie)
    os.chmod(tmp, 0o644)
    os.replace(tmp, a.sortie)     # ecriture atomique
    print("ecrit : %s (%d octets)" % (a.sortie, len(sortie.encode())))


if __name__ == "__main__":
    main()
