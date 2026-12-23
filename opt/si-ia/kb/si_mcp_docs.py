"""si-mcp-docs : serveur MCP « si-docs » — production de documents, conversion de formats et OCR (étape 64).

Deux usages :
  - Open WebUI, par mcpo (SI_MCP_CLIENT=local) : route /si-docs ; les fichiers sont rangés dans
    $SI_ROOT/99_ADMIN/production/<date>/ (non indexé). Pour que l'utilisateur les RÉCUPÈRE dans la conversation, l'outil
    Python Open WebUI production/openwebui/si_docs_outil.py appelle ces mêmes outils puis téléverse le fichier dans
    Open WebUI (pièce jointe de la réponse, aperçu et téléchargement) ; il lit le fichier par la route séparée
    /si-docs-fichiers (SI_DOCS_MODE=fichiers : seul docs_contenu, jamais déclarée comme serveur d'outils du modèle).
  - Claude Code (SI_MCP_CLIENT=claude, portée utilisateur) : fichiers dans 99_ADMIN/production/claude/<date>/ ; conversion
    et OCR limités aux fichiers de production/claude/ (dont claude/pour-claude/, dépôt volontaire de l'utilisateur) : l'instance
    Claude ne lit jamais la base ni les productions du modèle local (classification « local »).

Garde-fous (kb/si_docs.py) : écriture confinée, noms assainis, tailles maximales, texte expurgé, formules en liste
blanche, HTML nettoyé ; chaque appel journalisé dans 99_ADMIN/journal-mcp.jsonl (sans le contenu).
"""
import json
import os
import pathlib
import sys
import time

from mcp.server.fastmcp import FastMCP

import si_docs
from common import CLIENT, journal

MODE = os.environ.get("SI_DOCS_MODE", "outils").strip().lower()
LOCAL = CLIENT == "local"

mcp = FastMCP("si-docs-fichiers" if MODE == "fichiers" else "si-docs", instructions=(
    "Production de documents bureautiques EXEMPLE : docs_creer_docx (rapport, procédure, note), docs_creer_xlsx "
    "(tableaux chiffrés, plusieurs feuilles, formules simples), docs_creer_csv, docs_creer_pptx (présentation), "
    "docs_creer_drawio (diagramme diagrams.net éditable), "
    "docs_creer_pdf, docs_creer_markdown ; docs_convertir (changement de format, ou extraction Markdown expurgée) ; "
    "docs_ocr (PDF scanné ou image → PDF interrogeable + texte). Le contenu se donne en Markdown : titres #, listes -, "
    "tableaux | a | b |, **gras**. Les fichiers sont rangés sur la station (99_ADMIN/production) ; la réponse indique "
    "la référence du fichier. Ne jamais mettre de secret dans un document (il serait expurgé)."
    + ("" if LOCAL else " Instance Claude : conversion et OCR limités à 99_ADMIN/production/claude/ "
       "(dépôt : claude/pour-claude/).")))


def _rep(outil, args, fn):
    t0 = time.time()
    try:
        r = fn()
    except si_docs.Refus as e:
        r = {"ok": False, "refus": str(e)}
    except (OSError, ValueError, KeyError, TypeError) as e:
        r = {"ok": False, "erreur": f"{type(e).__name__} : {str(e)[:300]}"}
    trace = {k: (v if isinstance(v, (int, bool)) else str(v)[:120]) for k, v in args.items()
             if k not in ("contenu", "feuilles", "lignes", "entetes")}
    trace.update({k: len(str(args[k])) for k in ("contenu", "feuilles", "lignes") if k in args})
    journal({"outil": outil, "client": CLIENT, "args": trace, "duree_s": round(time.time() - t0, 1),
             "ok": r.get("ok"), "reference": r.get("reference", "")})
    return json.dumps(r, ensure_ascii=False)


def _source(chemin):
    """Fichier source autorisé pour conversion / OCR selon le client."""
    racine = si_docs.racine_client(CLIENT).resolve()
    s = str(chemin or "").strip()
    if not s:
        raise si_docs.Refus("chemin vide")
    candidats = [pathlib.Path(s)] if os.path.isabs(s) else [si_docs.PROD_DIR / s, racine / s]
    for c in candidats:
        p = c.resolve()
        if p.is_relative_to(racine) and p.is_file():
            break
    else:
        if not LOCAL:
            raise si_docs.Refus("instance Claude : seuls les fichiers de 99_ADMIN/production/claude/ sont lisibles "
                                "(déposer le fichier dans production/claude/pour-claude/)")
        from common import resolve, verifier_diffusion
        try:
            p = resolve(s)                       # base de connaissances (zones indexées), jamais secrets/restreint
            verifier_diffusion(p)
        except PermissionError as e:
            raise si_docs.Refus(str(e)) from e
        if not p.is_file():
            raise si_docs.Refus(f"fichier introuvable : {s}")
    import si_convert
    if not si_convert.autorise(p):
        raise si_docs.Refus("zone interdite (secrets, restreint, clés)")
    if p.stat().st_size > si_docs.MAX_OCTETS:
        raise si_docs.Refus("fichier trop volumineux (PRODUCTION_MAX_MO)")
    return p


if MODE == "fichiers":
    @mcp.tool()
    def docs_contenu(reference: str) -> str:
        """Contenu base64 d'un fichier PRODUIT (référence relative à 99_ADMIN/production), pour l'outil Open WebUI qui
        le joint à la conversation. Jamais d'autre dossier."""
        return _rep("docs_contenu", {"reference": reference},
                    lambda: si_docs.contenu_base64(reference, CLIENT))
else:
    @mcp.tool()
    def docs_creer_docx(titre: str, contenu: str, nom_fichier: str = "", entete_exemple: bool = True,
                        classification: str = "", reference_doc: str = "", version: str = "", auteur: str = "",
                        sommaire: bool = False) -> str:
        """Crée un document Word (.docx). contenu : Markdown (# Titre, ## Sous-titre, listes « - » ou « 1. »,
        tableaux « | a | b | » avec ligne « |---|---| », **gras**, *italique*, `code`, blocs ```, > citation,
        \\pagebreak). entete_exemple : en-tête EXEMPLE + classification + pied « page X / Y ». reference_doc ex.
        PRO_SAUV_03 ; classification ex. « Diffusion interne », « Confidentiel » ; sommaire : table des matières."""
        return _rep("docs_creer_docx", locals(), lambda: si_docs.creer_docx(
            titre, contenu, nom_fichier, CLIENT, entete=entete_exemple, classification=classification,
            reference_doc=reference_doc, version=version, auteur=auteur, sommaire=sommaire))

    @mcp.tool()
    def docs_creer_xlsx(feuilles: str = "", contenu: str = "", nom_fichier: str = "", titre: str = "") -> str:
        """Crée un classeur Excel (.xlsx). feuilles : JSON, liste de feuilles
        [{"nom": "Sauvegardes", "entetes": ["VM", "Taille Go", "Date"], "lignes": [["SQL-01", 120.5, "2026-10-25"]],
          "formats": {"B": "#,##0.0", "C": "DD/MM/YYYY"}, "largeurs": {"A": 30}, "total": true}].
        Nombres et dates ISO convertis ; formules « =SUM(B2:B9) » autorisées (fonctions courantes seulement) ;
        en-têtes en gras figés, filtre automatique. Variante : tableaux Markdown dans « contenu » (un titre ## avant
        chaque tableau = nom de la feuille)."""
        return _rep("docs_creer_xlsx", locals(), lambda: si_docs.creer_xlsx(feuilles, contenu, nom_fichier, titre,
                                                                             CLIENT))

    @mcp.tool()
    def docs_creer_csv(entetes: str = "", lignes: str = "", contenu: str = "", nom_fichier: str = "",
                       separateur: str = ";") -> str:
        """Crée un fichier CSV (UTF-8 avec BOM, lisible par Excel en français). entetes : JSON ["Nom","Valeur"] ;
        lignes : JSON [["a", 1], ["b", 2]] ; ou un tableau Markdown dans « contenu ». separateur : ; (défaut) , tab |."""
        return _rep("docs_creer_csv", locals(), lambda: si_docs.creer_csv(entetes or None, lignes or None, contenu,
                                                                           nom_fichier, separateur, CLIENT))

    @mcp.tool()
    def docs_creer_pptx(titre: str, contenu: str, nom_fichier: str = "", sous_titre: str = "",
                        entete_exemple: bool = True) -> str:
        """Crée une présentation PowerPoint (.pptx, 16:9). Diapositive de titre automatique ; puis chaque titre
        « ## » (ou « # ») ouvre une diapositive : listes « - » (niveaux par indentation), un tableau Markdown par
        diapositive, « > Notes : … » = notes de l'orateur ; « --- » sépare aussi deux diapositives."""
        return _rep("docs_creer_pptx", locals(), lambda: si_docs.creer_pptx(titre, contenu, nom_fichier, sous_titre,
                                                                             entete_exemple, CLIENT))

    @mcp.tool()
    def docs_creer_pdf(titre: str, contenu: str, nom_fichier: str = "", source: str = "markdown",
                       entete_exemple: bool = True, classification: str = "", reference_doc: str = "",
                       version: str = "") -> str:
        """Crée un PDF. source='markdown' (défaut : même mise en forme que docs_creer_docx, rendu LibreOffice) ou
        'html' (HTML autonome ; scripts et ressources distantes retirés)."""
        return _rep("docs_creer_pdf", locals(), lambda: si_docs.creer_pdf(
            titre, contenu, nom_fichier, "html" if source == "html" else "markdown", CLIENT,
            **({} if source == "html" else {"entete": entete_exemple, "classification": classification,
                                            "reference_doc": reference_doc, "version": version})))

    @mcp.tool()
    def docs_creer_drawio(titre: str, elements_json: str, nom_fichier: str = "") -> str:
        """Crée un diagramme diagrams.net éditable (.drawio) et le joint à la réponse.

        Fournis TOUJOURS les trois arguments de la fonction : titre, elements_json et nom_fichier (ce dernier peut
        être une chaîne vide). elements_json doit être une CHAÎNE JSON, avec les clés racine "noeuds" et
        "liaisons", et éventuellement "orientation" ("TB" haut-bas ou "LR" gauche-droite). Exemple valide :
        {"noeuds":[{"id":"node1","texte":"Départ","type":"start"},
        {"id":"node2","texte":"Traitement","type":"process"}],
        "liaisons":[{"de":"node1","vers":"node2","texte":"suite"}]}.

        Chaque noeud doit avoir un id unique commençant par une lettre (puis lettres, chiffres, _, . ou - ; 1 à
        40 caractères), et un texte non vide de 240 caractères maximum. Le type est facultatif et vaut process par
        défaut ; valeurs admises : process, decision, start, end, data, document. Chaque liaison utilise les clés
        de et vers dont les valeurs sont des ids existants ; texte est facultatif. x et y doivent être fournis
        ensemble, en pixels. Sans coordonnées, placement selon les liaisons et dimensions adaptées au texte.
        Préférer ce placement automatique. Maximum : 120 noeuds et 240 liaisons.
        """
        return _rep("docs_creer_drawio", locals(), lambda: si_docs.creer_drawio(
            titre, elements_json, nom_fichier, CLIENT))

    @mcp.tool()
    def docs_creer_markdown(titre: str, contenu: str, nom_fichier: str = "") -> str:
        """Crée un fichier Markdown (.md)."""
        return _rep("docs_creer_markdown", locals(), lambda: si_docs.creer_markdown(titre, contenu, nom_fichier,
                                                                                     CLIENT))

    def docs_convertir(chemin: str, format_cible: str) -> str:
        """Convertit un fichier. format_cible : pdf, docx, odt, xlsx, ods, pptx, odp, html, txt, csv (LibreOffice,
        contenu inchangé) ou md (extraction Markdown EXPURGÉE par la chaîne si-convert : Docling, LibreOffice, OCR).
        chemin : référence d'un fichier produit (ex. 2026-10-25/rapport.docx), fichier du dossier d'échange
        (echange/…)."""

        def faire():
            p = _source(chemin)
            cible = format_cible.lower().lstrip(".")
            if cible in ("md", "markdown"):
                import si_convert
                r = si_convert.convertir(p)
                if not r.get("texte"):
                    raise si_docs.Refus("conversion impossible : " + "; ".join(r.get("avertissements") or [])[:300])
                out = si_docs.creer_markdown("", r["texte"], p.stem, CLIENT)
                out.update(convertisseur=r.get("convertisseur"), secrets_expurges=r.get("secrets"),
                           extrait=r["texte"][:4000] + ("\n… [tronqué]" if len(r["texte"]) > 4000 else ""))
                return out
            return si_docs.convertir_format(p, cible, CLIENT)
        return _rep("docs_convertir", {"chemin": chemin, "format_cible": format_cible}, faire)

    docs_convertir.__doc__ += (" Accepte aussi un document de la base (ex. 30_DOCUMENTATION/procedures/x.pdf)."
                               if LOCAL else " Instance Claude : 99_ADMIN/production/claude/ seulement.")
    mcp.tool()(docs_convertir)

    @mcp.tool()
    def docs_ocr(chemin: str, langues: str = "fra+eng", forcer: bool = False) -> str:
        """OCR d'un PDF scanné ou d'une image (png, jpg, tif) : produit un PDF interrogeable (texte sélectionnable)
        et un .txt, renvoie un extrait expurgé du texte reconnu. forcer=true : refait l'OCR même si le PDF contient
        déjà du texte. Lent (≈ 2 à 10 s par page)."""
        return _rep("docs_ocr", {"chemin": chemin, "langues": langues, "forcer": forcer},
                    lambda: si_docs.ocr(_source(chemin), langues, CLIENT, forcer))

    @mcp.tool()
    def docs_lister(jours: int = 7) -> str:
        """Fichiers produits ces derniers jours (références à réutiliser avec docs_convertir ou pour les joindre)."""
        return _rep("docs_lister", {"jours": jours},
                    lambda: {"ok": True, "fichiers": si_docs.lister(max(1, min(jours, 90)), CLIENT)})


def selftest():
    print(f"  [..]  client {CLIENT}, mode {MODE}, dossier {si_docs.racine_client(CLIENT)}")
    return si_docs.selftest()


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        sys.exit(selftest())
    mcp.run()
