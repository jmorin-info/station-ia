"""Choix automatique du niveau de modèle selon la difficulté de la demande (docs/intelligence.md §3).

Module PUR (bibliothèque standard seulement, aucun appel réseau) : utilisé par
  - le crochet du routeur LiteLLM (router/si_auto.py, alias « si-auto ») ;
  - common.chat_detail(..., niveau="auto") ;
  - les tests hors GPU (kb/tests/test_niveaux.py).

Niveaux → alias du routeur :
  rapide    si-rapide     gpt-oss (si-assistant), think=low     — défaut, ~89 tok/s, déjà en VRAM
  reflexion si-reflexion  gpt-oss (si-assistant), think=high    — même modèle chargé : AUCUN rechargement
  profond   si-profond    qwen3.5:35b-a3b                       — rechargement ~11 s (et ~4 à 11 s pour revenir)
  code      si-code       qwen3-coder:30b                       — génération / correction de code
  vision    si-vision     qwen3-vl:8b                           — seul niveau qui voit les images

09/12/2026 : AUTO_PROFOND=regle (AUTO_PROFOND_MIN_CAR, AUTO_PROFOND_PAUSE_S) : profond sans préchargement si le score atteint
le seuil, que la demande n'est pas courte et que le dernier rechargement date ; sinon réflexion. Autres politiques inchangées.

Classement par heuristiques peu coûteuses (< 1 ms) : pas d'appel au modèle pour décider (un classement par gpt-oss
coûterait 1 à 3 s de raisonnement à chaque message et mobiliserait le GPU pour rien).
"""
import re
import time
import unicodedata

NIVEAUX = ("rapide", "reflexion", "profond", "code", "vision")
ALIAS = {"rapide": "si-rapide", "reflexion": "si-reflexion", "profond": "si-profond",
         "code": "si-code", "vision": "si-vision"}

# Réglages par défaut (surchargés par si-ia.env : AUTO_*)
DEFAUTS = {
    "AUTO_SEUIL_REFLEXION": 3,       # score ≥ seuil → réflexion
    "AUTO_SEUIL_PROFOND": 6,         # score ≥ seuil → profond… si la politique le permet
    "AUTO_PROFOND": "si_charge",     # jamais | si_charge (déjà en VRAM) | toujours
    "AUTO_CODE": "oui",              # oui | non (non : le code va en réflexion/rapide)
    # 09/12/2026 (demande de l’administrateur) : AUTO_PROFOND=regle -> règle lisible (voir classer) ; ignorés pour les autres politiques
    "AUTO_PROFOND_MIN_CAR": 1500,    # regle : longueur minimale du dernier message pour accepter le rechargement de qwen3.5
    "AUTO_PROFOND_PAUSE_S": 600,     # regle : pas de nouveau rechargement décidé avant ce délai (anti-aller-retour)
}
_PROFOND = {"t": -1e9}               # horodatage (monotonic) du dernier rechargement de profond décidé par la règle


def _sans_accents(s):
    return "".join(c for c in unicodedata.normalize("NFD", s) if unicodedata.category(c) != "Mn").lower()


def _rx(*motifs):
    return re.compile(r"(?<![\w])(" + "|".join(motifs) + r")", re.I)


# Mots-clés recherchés dans le texte SANS accents, en minuscules. FORT : 3 points (suffit seul pour la réflexion) ;
# INDICE : 1 point (il en faut plusieurs, ou d'autres indices : journaux, longueur…).
FORT = _rx(r"analys", r"pourquoi", r"compar", r"plan(s\b|ifi|\b)", r"strateg", r"architectur", r"diagnosti",
           r"causes? (racine|probable|premiere)", r"root cause", r"arbitr", r"justifi", r"demontr", r"post-?mortem",
           r"etape par etape", r"avantages? et inconvenients?", r"que se passe-t-il si", r"meilleure (option|solution|approche)",
           r"quelle (option|solution|approche)", r"incoherenc", r"contradic")
INDICE = _rx(r"cause", r"evalu", r"recommand", r"migration", r"migrer", r"impact", r"risque", r"conformit",
             r"iso ?27001", r"nis ?2", r"compromis", r"raisonn", r"hypothese", r"optimis", r"dimensionn", r"prioris",
             r"scenario", r"incident", r"faille", r"vulnerabilit", r"menace", r"attaque", r"securis", r"durci")
FACILE = _rx(r"resum", r"tradui", r"reformul", r"corrige (l'|les )?(orthographe|faute)", r"extrai", r"liste[rz]? ",
             r"c'est quoi", r"qu'est-ce que", r"definition", r"donne(-moi)? (la |le )?(date|heure|commande)",
             r"bonjour", r"merci", r"salut", r"titre", r"mots?-cles")
DOC_LONG = _rx(r"these", r"memoire", r"manuscrit", r"monographie", r"ouvrage complet",
               r"document long", r"rapport complet", r"livre complet")
DOC_ACTION = _rx(r"redig", r"ecri", r"produi", r"cre[eé]", r"gen[eé]r", r"continu", r"encha[iî]n",
                 r"reprend", r"complete", r"defini", r"fais[- ]le", r"commence", r"tout le document", r"integral")
GEN_CODE = _rx(r"ecri[st]", r"redige", r"genere", r"cree", r"code[rz]?\b", r"developpe", r"implement", r"corrige",
               r"debogue", r"debugg?", r"refactor", r"complete", r"modifie", r"ajoute", r"convertis", r"porte ",
               r"optimise")
OBJET_CODE = _rx(r"script", r"fonction", r"classe", r"methode", r"module", r"programme", r"regex", r"expression reguliere",
                 r"requete sql", r"sql", r"python", r"powershell", r"bash", r"shell", r"ansible", r"playbook",
                 r"terraform", r"dockerfile", r"docker-compose", r"yaml", r"json", r"javascript", r"typescript",
                 r"\bgo\b", r"rust", r"html", r"css", r"test(s)? unitaire", r"code", r"cmdlet", r"\.ps1",
                 r"\.py", r"\.sh")
# Présence de code ou de journaux (indices structurels, sur le texte brut)
BLOC_CODE = re.compile(r"```|^\s{4,}\S.*\n\s{4,}\S", re.M)
LIGNE_CODE = re.compile(r"^\s*(def |class |import |from \S+ import|function |\$\w+\s*=|Get-\w+|Set-\w+|"
                        r"if \(|for \(|#include|SELECT |INSERT |UPDATE |public |private |\w+\(.*\)\s*\{)", re.M)
LIGNE_JOURNAL = re.compile(r"^\s*(\[?\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}|\w{3} [ \d]\d \d{2}:\d{2}:\d{2}|"
                           r"\d{2}/\d{2}/\d{4} \d{2}:\d{2}|.*\b(ERROR|WARN(ING)?|CRITICAL|FATAL|Exception|Traceback|"
                           r"EventID|Event ID|errno)\b)", re.M)
ANNEXE_WEBUI = re.compile(r"^\s*###\s*Task:", re.I)       # titres, étiquettes, suggestions d'Open WebUI
FORCAGE = re.compile(r"^\s*/(rapide|reflexion|réflexion|profond|code|vision)\b[ \t]*\n?", re.I)
POINTS = re.compile(r"(^|\n)\s*(\d+[.)]|-|\*)\s+\S")


def _texte(contenu):
    """Texte d'un champ « content » OpenAI (chaîne ou liste de parties) + présence d'image."""
    if isinstance(contenu, str):
        return contenu, False
    texte, image = [], False
    if isinstance(contenu, list):
        for p in contenu:
            if isinstance(p, dict):
                t = p.get("type")
                if t in ("image_url", "input_image", "image"):
                    image = True
                elif isinstance(p.get("text"), str):
                    texte.append(p["text"])
            elif isinstance(p, str):
                texte.append(p)
    return "\n".join(texte), image


def _entier(v, d):
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return d


def classer(messages, charges=(), cfg=None):
    """Classe une conversation (liste de messages OpenAI/Ollama). Renvoie
    {"niveau", "alias", "score", "raisons": [...], "force": bool}. « charges » : noms des modèles déjà en VRAM
    (ollama ps) ; « cfg » : dictionnaire de réglages (si-ia.env), clés AUTO_*."""
    cfg = {**DEFAUTS, **{k: v for k, v in (cfg or {}).items() if k in DEFAUTS and str(v).strip()}}
    seuil_r = _entier(cfg["AUTO_SEUIL_REFLEXION"], 3)
    seuil_p = _entier(cfg["AUTO_SEUIL_PROFOND"], 6)
    politique = str(cfg["AUTO_PROFOND"]).strip().lower()
    code_ok = str(cfg["AUTO_CODE"]).strip().lower() in ("oui", "yes", "1", "true", "on")
    min_car = _entier(cfg["AUTO_PROFOND_MIN_CAR"], 1500)
    pause_s = _entier(cfg["AUTO_PROFOND_PAUSE_S"], 600)

    def res(niveau, score, raisons, force=False):
        return {"niveau": niveau, "alias": ALIAS[niveau], "score": score, "raisons": raisons, "force": force}

    msgs = [m for m in (messages or []) if isinstance(m, dict)]
    image = any(_texte(m.get("content"))[1] or m.get("images") for m in msgs if m.get("role") == "user")
    dernier = next((m for m in reversed(msgs) if m.get("role") == "user"), None)
    brut = _texte(dernier.get("content"))[0] if dernier else ""

    m = FORCAGE.match(brut)
    if m:
        n = _sans_accents(m.group(1))
        return res(n, 0, [f"forçage /{n}"], force=True)
    if image:
        return res("vision", 0, ["image dans la demande"])
    if ANNEXE_WEBUI.match(brut):
        return res("rapide", 0, ["tâche annexe d'Open WebUI (titre, étiquettes, suggestions)"])

    # Les relances (« continue », « définis toi-même », « fais-le ») sont souvent très courtes :
    # classifier uniquement le dernier message les envoyait au modèle rapide et perdait la nature
    # longue du projet. Garder le contexte utilisateur du fil, sans laisser un ancien sujet suffire
    # à lui seul : le dernier message doit demander une action de rédaction/continuation.
    contexte_user = "\n".join(_texte(m.get("content"))[0] for m in msgs if m.get("role") == "user")
    contexte_norm = _sans_accents(contexte_user)
    dernier_norm = _sans_accents(brut)
    if DOC_LONG.search(contexte_norm) and DOC_ACTION.search(dernier_norm):
        return res("reflexion", 6, ["rédaction longue (contexte du fil conservé)"])

    raisons, score = [], 0
    n_code = len(LIGNE_CODE.findall(brut)) + (3 if BLOC_CODE.search(brut) else 0)
    n_journal = len(LIGNE_JOURNAL.findall(brut))
    # partie « consigne » : le texte hors blocs de code / lignes de journal (ce que l'utilisateur demande)
    sans_blocs = re.sub(r"```.*?(```|$)", " ", brut, flags=re.S)
    consigne = _sans_accents("\n".join(li for li in sans_blocs.splitlines() if not LIGNE_JOURNAL.match(li)))[:4000]

    # Code : verbe de production + objet de code, dans la consigne (pas dans le code collé)
    demande_code = bool(GEN_CODE.search(consigne) and OBJET_CODE.search(consigne))
    forts = sorted({x.group(1).strip() for x in FORT.finditer(consigne)})
    indices = sorted({x.group(1).strip() for x in INDICE.finditer(consigne)} - set(forts))
    mots_diff = forts + indices
    if demande_code and code_ok and not re.search(r"pourquoi|explique|analys|compar|cause", consigne):
        if len(brut) >= 60 or n_code:
            return res("code", 0, ["demande de production de code"])

    if mots_diff:
        score += min(5, 3 * len(forts) + len(indices))
        raisons.append("mots-clés : " + ", ".join(mots_diff[:5]))
    if n_journal >= 3:
        score += 3
        raisons.append(f"journaux collés ({n_journal} lignes)")
    if n_code >= 3:
        score += 1
        raisons.append("code collé")
    longueur = len(brut)
    if longueur > 6000:
        score += 2
        raisons.append(f"demande longue ({longueur} car.)")
    elif longueur > 1500:
        score += 1
        raisons.append(f"demande assez longue ({longueur} car.)")
    questions = consigne.count("?")
    if questions >= 3:
        score += 1
        raisons.append(f"{questions} questions")
    if len(POINTS.findall(consigne)) >= 3:
        score += 1
        raisons.append("consigne en plusieurs points")
    if FACILE.search(consigne[:300]) and not mots_diff:
        score -= 2
        raisons.append("tâche simple (résumé, traduction, extraction…)")
    if longueur < 120 and not mots_diff and n_journal < 3:
        score -= 1
        raisons.append("demande courte")
    # contexte : conversation déjà longue (beaucoup d'éléments à concilier)
    total = sum(len(_texte(x.get("content"))[0]) for x in msgs if x.get("role") != "system")
    if total > 30000:
        score += 1
        raisons.append(f"conversation longue ({total} car.)")

    if score >= seuil_p:
        charge = any(str(c).startswith(("qwen3.5", "si-profond")) for c in charges)
        if politique == "regle":             # 09/12/2026 (demande de l’administrateur) : règle v2
            if charge:
                return res("profond", score, raisons + ["profond déjà chargé"])
            if longueur < min_car:
                raisons.append(f"profond refusé : demande courte ({longueur} < {min_car} car.), évite ~25 s de bascule")
                return res("reflexion", score, raisons)
            depuis = time.monotonic() - _PROFOND["t"]
            if depuis < pause_s:
                raisons.append(f"profond refusé : dernier rechargement décidé il y a {int(depuis)} s (< {pause_s} s)")
                return res("reflexion", score, raisons)
            _PROFOND["t"] = time.monotonic()
            return res("profond", score, raisons + [f"profond par règle (score {score} >= {seuil_p}, {longueur} car. >= {min_car}) :"
                                                    " rechargement ~11-14 s accepté"])
        if politique == "toujours" or (politique == "si_charge" and charge):
            return res("profond", score, raisons + ["profond " + ("déjà chargé" if charge else "imposé (AUTO_PROFOND)")])
        raisons.append("profond non chargé : réflexion (évite ~2 × 11 s de rechargement)")
        return res("reflexion", score, raisons)
    if score >= seuil_r:
        return res("reflexion", score, raisons)
    return res("rapide", score, raisons or ["aucun indice de difficulté"])


def retirer_forcage(messages):
    """Copie des messages sans le préfixe /niveau du dernier message utilisateur (le modèle ne le voit pas)."""
    out = [dict(m) if isinstance(m, dict) else m for m in (messages or [])]
    for m in reversed(out):
        if isinstance(m, dict) and m.get("role") == "user":
            c = m.get("content")
            if isinstance(c, str):
                m["content"] = FORCAGE.sub("", c, count=1)
            elif isinstance(c, list):
                c = [dict(p) if isinstance(p, dict) else p for p in c]
                for p in c:
                    if isinstance(p, dict) and isinstance(p.get("text"), str):
                        p["text"] = FORCAGE.sub("", p["text"], count=1)
                        break
                m["content"] = c
            break
    return out
