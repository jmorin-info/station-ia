"""si-mcp-image : serveur MCP « si-image » - generer une image avec le ComfyUI LOCAL de la station et renvoyer son chemin.

09/12/2026 (demande de l’administrateur).  installe dans /opt/si-ia/kb/ par installer-image.sh apres go.

Constat station (lecture seule, 09/12/2026) : ComfyUI 0.43.0 = service systemd `si-comfyui` (PAS un conteneur), 127.0.0.1:8188,
utilisateur si-comfyui, --lowvram, sorties dans /srv/si-app/comfyui/output (0750 si-comfyui : illisible pour utilisateur/mcpo).
Modele texte->image : checkpoint flux1-schnell-fp8.safetensors (workflow de reference /srv/si-app/comfyui/workflows/flux-schnell-api.json).
Ce serveur reconstruit CE workflow (4 etapes, cfg 1, euler/simple) : aucun workflow libre, aucun autre modele, aucun noeud
choisi par l'appelant. Les modeles ne sont jamais modifies.

Garde-fous :
  - BOUCLE LOCALE SEULEMENT (ComfyUI 8188, Ollama 11434 en lecture /api/ps) ; liste blanche (methode, chemin) ; pas de redirection.
  - Instance « claude » (cloud) : AUCUN outil publie. Seule l'instance « local » (Open WebUI via mcpo, Codex local) les expose.
  - SERIALISATION GPU : verrou fichier entre appels, file ComfyUI vide exigee, et refus si un modele Ollama occupe la VRAM
    (SI_IMAGE_COHABITATION=refuser, defaut ; =avertir pour tenter quand meme). Ollama n'est jamais decharge ni sollicite
    (seulement GET /api/ps). Apres chaque image : POST /free (meme appel que si-gpu-cache) pour rendre la VRAM.
  - L'image est RECUPEREE par l'API /view (le dossier de sortie de ComfyUI n'est pas lisible) et ecrite dans un dossier DEDIE
    (SI_IMAGE_DOSSIER, defaut /srv/si-kb/99_ADMIN/images-generees), jamais dans la production ni dans un depot. Rien n'est efface.
  - Prompt : 1000 caracteres max, refus si secret detecte (redact), refus des demandes manifestement offensives (liste courte).
  - Cadence : SI_IMAGE_PAR_HEURE (defaut 20) images par processus et par heure. Chaque appel journalise (hash du prompt, pas le texte).
  - --demo (ou SI_IMAGE_DEMO=1) : aucune requete reseau, aucun fichier ecrit.
"""
import fcntl
import hashlib
import json
import os
import pathlib
import re
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

from mcp.server.fastmcp import FastMCP

from common import CLIENT, journal
from redact import redact

if "--demo" in sys.argv:
    sys.argv.remove("--demo")
    os.environ["SI_IMAGE_DEMO"] = "1"

DEMO = os.environ.get("SI_IMAGE_DEMO") == "1"
LOCAL = CLIENT == "local"
COMFY = os.environ.get("SI_IMAGE_COMFYUI_URL", "http://127.0.0.1:8188").rstrip("/")
OLLAMA = os.environ.get("SI_IMAGE_OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
DOSSIER = pathlib.Path(os.environ.get("SI_IMAGE_DOSSIER", "/srv/si-kb/99_ADMIN/images-generees"))
VERROU = pathlib.Path(os.environ.get("SI_IMAGE_VERROU", str(DOSSIER / ".si-image.verrou")))   # partage mcpo/Codex (meme dossier)
COHABITATION = os.environ.get("SI_IMAGE_COHABITATION", "refuser").strip().lower()      # refuser | avertir
SEUIL_OLLAMA = int(os.environ.get("SI_IMAGE_SEUIL_OLLAMA_OCTETS", str(6 * 1024 ** 3)))   # VRAM Ollama au-dela de laquelle on serialise
PAR_HEURE = int(os.environ.get("SI_IMAGE_PAR_HEURE", "20"))
MODELE = "flux1-schnell-fp8.safetensors"
MAX_PROMPT = 1000
MAX_IMAGE = 24 * 1024 * 1024
MAX_REPONSE = 4 * 1024 * 1024
DELAI_HTTP = 20
_HOTES = {"127.0.0.1", "localhost", "[::1]", "::1"}
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_NOM = re.compile(r"[A-Za-z0-9_.-]{1,120}")
_appels = []

# Liste blanche : (hote, methode, regex du chemin sans requete)
REGLES = [
    ("comfy", "GET", r"/system_stats"), ("comfy", "GET", r"/queue"), ("comfy", "GET", rf"/history/{_UUID}"),
    ("comfy", "GET", r"/view"), ("comfy", "GET", r"/object_info/CheckpointLoaderSimple"),
    ("comfy", "POST", r"/prompt"), ("comfy", "POST", r"/free"),
    ("ollama", "GET", r"/api/ps"),
]

_REFUS = re.compile(
    r"(?is)\b(?:child|kid|minor|enfant|mineur|loli\w*|shota\w*|teen\w*|adolescent\w*)\b.{0,80}\b(?:nude|naked|nu|nue|sexual\w*|sexy|porn\w*|erotic\w*)\b"
    r"|\b(?:nude|naked|nu|nue|sexual\w*|porn\w*|erotic\w*)\b.{0,80}\b(?:child|kid|minor|enfant|mineur|loli\w*|shota\w*|teen\w*|adolescent\w*)\b"
    r"|\b(?:gore|beheading|decapitation|mutilation)\b|\b(?:propagande|propaganda)\b.{0,40}\b(?:terroris\w*|nazi\w*|isis|daech)\b")

mcp = FastMCP("si-image", instructions=(
    "Generation d'images LOCALE (ComfyUI de la station, modele FLUX.1 schnell fp8). image_generer envoie un prompt DESCRIPTIF "
    "(de preference en anglais, une scene) et renvoie le chemin du PNG ecrit dans le dossier dedie. image_etat dit si le GPU est libre "
    "(un modele de langage charge occupe la VRAM : la generation est alors REFUSEE, ne pas insister, prevenir l'utilisateur). "
    "Une image prend de 30 s a quelques minutes (premier chargement du modele plus long). Si le delai est depasse, rappeler "
    "image_resultat avec le prompt_id. Pas de contenu offensif. Diffusion locale uniquement. "
    + ("Instance locale." if LOCAL else "Instance Claude : aucun outil publie (diffusion locale seulement).")))


class ErreurImage(Exception):
    """Erreur attendue : message court, sans secret."""


def outil(fn):
    if LOCAL:
        mcp.tool()(fn)
    return fn


# --------------------------------------------------------------------------------------------------- HTTP local
class _SansRedirection(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


_ouvreur = urllib.request.build_opener(urllib.request.ProxyHandler({}), _SansRedirection)


def _requete(hote, methode, chemin, params=None, corps=None, brut=False, maxi=MAX_REPONSE, delai=DELAI_HTTP):
    base = COMFY if hote == "comfy" else OLLAMA
    u = urllib.parse.urlsplit(base)
    if u.scheme != "http" or (u.hostname or "") not in _HOTES or u.username or u.password:
        raise ErreurImage("URL refusee : boucle locale en http seulement")
    if not chemin.startswith("/") or ".." in chemin or "//" in chemin:
        raise PermissionError("chemin refuse")
    if not any(h == hote and m == methode and re.fullmatch(r, chemin) for h, m, r in REGLES):
        raise PermissionError(f"requete refusee par la liste blanche : {methode} {chemin[:60]}")
    url = base + chemin + (("?" + urllib.parse.urlencode(params)) if params else "")
    data = json.dumps(corps).encode() if corps is not None else None
    req = urllib.request.Request(url, data=data, method=methode, headers={
        "Accept": "*/*" if brut else "application/json", "User-Agent": "si-mcp-image/1",
        **({"Content-Type": "application/json"} if data is not None else {})})
    try:
        with _ouvreur.open(req, timeout=delai) as r:
            contenu = r.read(maxi + 1)
    except urllib.error.HTTPError as e:                              # jamais le corps de l'erreur
        raise ErreurImage(f"{hote} {methode} {chemin[:40]} : HTTP {e.code}")
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise ErreurImage(f"{hote} injoignable ({type(getattr(e, 'reason', e)).__name__})")
    if len(contenu) > maxi:
        raise ErreurImage("reponse trop volumineuse")
    if brut:
        return contenu
    return json.loads(contenu.decode("utf-8", "replace")) if contenu else {}


# --------------------------------------------------------------------------------------------------- etat GPU
def _gio(n):
    return f"{n / 1024 ** 3:.1f} Go"


def _etat_gpu():
    """(file_occupee, ollama_octets_vram, [noms modeles Ollama], comfy_vram_active_octets). Lecture seule."""
    q = _requete("comfy", "GET", "/queue")
    occupee = bool(q.get("queue_running") or q.get("queue_pending"))
    modeles = (_requete("ollama", "GET", "/api/ps") or {}).get("models") or []
    vram_ollama = sum(int(m.get("size_vram") or 0) for m in modeles)
    st = _requete("comfy", "GET", "/system_stats")
    comfy = sum(max(0, int(d.get("torch_vram_total") or 0) - int(d.get("torch_vram_free") or 0)) for d in st.get("devices", []))
    return occupee, vram_ollama, [str(m.get("name")) for m in modeles], comfy


def _cadence():
    t = time.time()
    _appels[:] = [x for x in _appels if t - x < 3600]
    if len(_appels) >= PAR_HEURE:
        raise ErreurImage(f"cadence depassee ({PAR_HEURE} images/heure) : attendre ou en parler a l’administrateur")
    _appels.append(t)


# --------------------------------------------------------------------------------------------------- workflow
def workflow(prompt, largeur, hauteur, etapes, graine, prefixe):
    """Reproduction du workflow de reference flux-schnell-api.json (nombres de noeuds identiques)."""
    return {
        "6": {"class_type": "CLIPTextEncode", "inputs": {"text": prompt, "clip": ["30", 1]}},
        "8": {"class_type": "VAEDecode", "inputs": {"samples": ["31", 0], "vae": ["30", 2]}},
        "9": {"class_type": "SaveImage", "inputs": {"filename_prefix": prefixe, "images": ["8", 0]}},
        "27": {"class_type": "EmptySD3LatentImage", "inputs": {"width": largeur, "height": hauteur, "batch_size": 1}},
        "30": {"class_type": "CheckpointLoaderSimple", "inputs": {"ckpt_name": MODELE}},
        "31": {"class_type": "KSampler", "inputs": {
            "seed": graine, "steps": etapes, "cfg": 1.0, "sampler_name": "euler", "scheduler": "simple", "denoise": 1.0,
            "model": ["30", 0], "positive": ["6", 0], "negative": ["33", 0], "latent_image": ["27", 0]}},
        "33": {"class_type": "CLIPTextEncode", "inputs": {"text": "", "clip": ["30", 1]}},
    }


def _valider(prompt, largeur, hauteur, etapes, graine):
    if not isinstance(prompt, str) or not prompt.strip():
        raise ValueError("prompt vide")
    prompt = " ".join(prompt.split())
    if len(prompt) > MAX_PROMPT:
        raise ValueError(f"prompt trop long (> {MAX_PROMPT} caracteres)")
    if redact(prompt)[0] != prompt:
        raise ErreurImage("prompt : un secret (jeton, mot de passe, cle) semble present : refuse. Le retirer.")
    if _REFUS.search(prompt):
        raise ErreurImage("prompt refuse : contenu offensif ou interdit (politique locale). Reformuler une scene appropriee.")
    try:
        largeur, hauteur, etapes, graine = int(largeur), int(hauteur), int(etapes), int(graine)
    except (TypeError, ValueError):
        raise ValueError("largeur, hauteur, etapes, graine : entiers attendus")
    if not (256 <= largeur <= 1536 and 256 <= hauteur <= 1536) or largeur % 16 or hauteur % 16 or largeur * hauteur > 1536 * 1536:
        raise ValueError("taille : 256 a 1536 par cote, multiple de 16 (ex. 1024x1024 ; 512x512 est plus rapide)")
    if not 1 <= etapes <= 8:
        raise ValueError("etapes : 1 a 8 (FLUX schnell : 4 suffisent)")
    if graine < 0:
        graine = secrets.randbelow(2 ** 48)
    return prompt, largeur, hauteur, etapes, graine


# --------------------------------------------------------------------------------------------------- recuperation
def _recuperer(prompt_id, attendre_s):
    """Attend /history/<id>, telecharge l'image via /view, l'ecrit dans DOSSIER. Renvoie (chemin, nom_comfy, taille) ou None (pas fini)."""
    fin = time.time() + attendre_s
    sortie = None
    while True:
        h = _requete("comfy", "GET", f"/history/{prompt_id}")
        e = h.get(prompt_id) if isinstance(h, dict) else None
        if e:
            st = (e.get("status") or {})
            if st.get("status_str") == "error":
                raise ErreurImage("ComfyUI a signale une erreur d'execution (voir journalctl -u si-comfyui)")
            imgs = [i for n in (e.get("outputs") or {}).values() for i in (n.get("images") or []) if i.get("type") == "output"]
            if imgs:
                sortie = imgs[0]
                break
        if time.time() >= fin:
            return None
        time.sleep(2)
    nom, sous = str(sortie.get("filename", "")), str(sortie.get("subfolder", ""))
    if not _NOM.fullmatch(nom) or sous:
        raise ErreurImage("nom de fichier ComfyUI inattendu : refuse")
    octets = _requete("comfy", "GET", "/view", params={"filename": nom, "subfolder": "", "type": "output"}, brut=True, maxi=MAX_IMAGE)
    if octets[:8] != b"\x89PNG\r\n\x1a\n":
        raise ErreurImage("le fichier recupere n'est pas un PNG : abandon")
    DOSSIER.mkdir(parents=True, exist_ok=True)
    chemin = DOSSIER / f"{time.strftime('%Y%m%d-%H%M%S')}-{prompt_id[:8]}-{nom}"
    with open(chemin, "xb") as f:                                      # x : jamais d'ecrasement
        f.write(octets)
    os.chmod(chemin, 0o640)
    return str(chemin), nom, len(octets)


def _liberer():
    """Rend la VRAM de ComfyUI (meme appel que si-gpu-cache) ; sans effet si la file n'est pas vide. Erreur ignoree."""
    try:
        q = _requete("comfy", "GET", "/queue")
        if not (q.get("queue_running") or q.get("queue_pending")):
            _requete("comfy", "POST", "/free", corps={"unload_models": True, "free_memory": True})
            return True
    except (ErreurImage, PermissionError):
        pass
    return False


def _executer(nom, args, fn, n=4000):
    t0 = time.time()
    try:
        txt = fn()
        if DEMO:
            txt = "[DEMO - aucun service interroge, aucun fichier ecrit]\n" + txt
    except (ErreurImage, PermissionError, OSError, ValueError, KeyError, TypeError) as e:
        txt = f"ERREUR : {e}"
    txt = redact(txt)[0]
    txt = txt if len(txt) <= n else txt[:n] + "\n... [tronque]"
    journal({"outil": nom, "client": CLIENT, "demo": DEMO, "args": {k: redact(str(v)[:120])[0] for k, v in args.items()},
             "duree_s": round(time.time() - t0, 1), "taille_sortie": len(txt)})
    return txt


# --------------------------------------------------------------------------------------------------- outils
@outil
def image_etat() -> str:
    """Etat de la generation d'images : ComfyUI joignable, file, modeles texte->image disponibles, modeles Ollama charges
    (VRAM), et si une generation serait acceptee maintenant. Lecture seule, ne lance rien."""
    def f():
        if DEMO:
            return (f"ComfyUI : simule (modele {MODELE}). File : vide. Ollama : aucun modele charge.\nGeneration acceptee : oui\n"
                    f"Dossier de sortie : {DOSSIER}")
        occupee, vram_o, noms, comfy = _etat_gpu()
        ck = (_requete("comfy", "GET", "/object_info/CheckpointLoaderSimple").get("CheckpointLoaderSimple", {})
              .get("input", {}).get("required", {}).get("ckpt_name", [[]])[0])
        ok = (not occupee) and not (vram_o >= SEUIL_OLLAMA and COHABITATION == "refuser")
        lignes = [f"ComfyUI : joignable ({COMFY}). File : {'OCCUPEE' if occupee else 'vide'}.",
                  f"Checkpoints : {', '.join(ck) or 'aucun'} (utilise : {MODELE})",
                  f"VRAM ComfyUI active : {_gio(comfy)}. Ollama charge : {', '.join(noms) or 'aucun'} ({_gio(vram_o)} de VRAM).",
                  f"Politique cohabitation : {COHABITATION} (seuil Ollama {_gio(SEUIL_OLLAMA)}).",
                  f"Generation acceptee maintenant : {'oui' if ok else 'NON (' + ('file occupee' if occupee else 'un LLM occupe la VRAM : attendre ou decharger Ollama avec l’administrateur') + ')'}",
                  f"Dossier de sortie : {DOSSIER}"]
        return "\n".join(lignes)
    return _executer("image_etat", {}, f)


@outil
def image_generer(prompt: str, largeur: int = 1024, hauteur: int = 1024, etapes: int = 4, graine: int = -1,
                  attendre_s: int = 240) -> str:
    """Genere UNE image (FLUX.1 schnell fp8, ComfyUI local) a partir d'un prompt descriptif (anglais conseille) et renvoie le chemin du PNG.
    Taille 256-1536 par cote, multiple de 16 (1024x1024 par defaut ; 512x512 plus rapide). etapes 1-8 (4 conseille). graine -1 = aleatoire.
    attendre_s 30-600 : delai d'attente ; au-dela le travail continue et `image_resultat(prompt_id)` recupere l'image.
    Refusee si la file ComfyUI est occupee ou si un modele Ollama occupe la VRAM (serialisation GPU). Aucun contenu offensif."""
    def f():
        p, w, h, e, g = _valider(prompt, largeur, hauteur, etapes, graine)
        try:
            d = max(30, min(int(attendre_s), 600))
        except (TypeError, ValueError):
            d = 240
        if DEMO:
            return (f"Image simulee {w}x{h}, {e} etapes, graine {g}, prompt de {len(p)} caracteres.\n"
                    f"Chemin (simule) : {DOSSIER}/AAAAMMJJ-hhmmss-xxxxxxxx-si-image_00001_.png")
        _cadence()
        VERROU.parent.mkdir(parents=True, exist_ok=True)
        with open(VERROU, "a+") as lk:
            try:
                fcntl.flock(lk, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                raise ErreurImage("une generation est deja en cours (verrou) : attendre sa fin")
            occupee, vram_o, noms, _ = _etat_gpu()
            if occupee:
                raise ErreurImage("file ComfyUI occupee (une autre image est en cours) : reessayer plus tard")
            avert = ""
            if vram_o >= SEUIL_OLLAMA:
                if COHABITATION == "refuser":
                    raise ErreurImage(f"GPU partage : Ollama occupe {_gio(vram_o)} de VRAM ({', '.join(noms)}). Generation REFUSEE pour ne "
                                      "pas saturer la VRAM. Attendre le dechargement du modele (keep_alive) ou demander a l’administrateur de le decharger.")
                avert = f"\nAVERTISSEMENT : Ollama occupe {_gio(vram_o)} de VRAM ({', '.join(noms)}) ; generation plus lente, risque de saturation."
            prefixe = "si-image"
            pid = _requete("comfy", "POST", "/prompt", corps={"prompt": workflow(p, w, h, e, g, prefixe),
                                                               "client_id": uuid.uuid4().hex}).get("prompt_id")
            if not pid or not re.fullmatch(_UUID, str(pid)):
                raise ErreurImage("ComfyUI a refuse le travail (reponse sans prompt_id)")
            r = _recuperer(pid, d)
            if r is None:
                return (f"Generation en cours apres {d} s (prompt_id {pid}). Rappeler image_resultat(prompt_id='{pid}') dans une minute."
                        + avert)
            chemin, nom, taille = r
            _liberer()
        return (f"Image generee : {chemin}\nTaille : {w}x{h}, {e} etapes, graine {g} ; {taille} octets.\n"
                f"Original ComfyUI : /srv/si-app/comfyui/output/{nom} (acces reserve au service si-comfyui).\n"
                "VRAM ComfyUI liberee apres generation." + avert)
    return _executer("image_generer", {"largeur": largeur, "hauteur": hauteur, "etapes": etapes, "graine": graine,
                                       "sha256_prompt": hashlib.sha256((prompt or "").encode("utf-8", "replace")).hexdigest()[:16]}, f)


@outil
def image_resultat(prompt_id: str) -> str:
    """Recupere l'image d'une generation lancee par image_generer dont le delai a ete depasse (prompt_id donne par cet outil)."""
    def f():
        if not re.fullmatch(_UUID, str(prompt_id or "")):
            raise ValueError("prompt_id invalide (UUID attendu)")
        if DEMO:
            return f"Resultat simule pour {prompt_id}."
        r = _recuperer(prompt_id, 1)
        if r is None:
            return f"Generation {prompt_id} : pas encore terminee (ou inconnue). Reessayer plus tard."
        _liberer()
        return f"Image generee : {r[0]}\n{r[2]} octets ; original ComfyUI : {r[1]}."
    return _executer("image_resultat", {"prompt_id": prompt_id}, f)


if __name__ == "__main__":
    mcp.run()
