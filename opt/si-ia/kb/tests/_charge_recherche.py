"""Chargement isolé des fonctions de recherche de si_mcp.py (sans serveur MCP, sans Ollama ni Qdrant réels).
Le fichier testé est celui du dossier kb voisin des tests (copie d'essai ou /opt/si-ia/kb une fois déployé)."""
import ast
import json
import math
import re
import time
import types
from pathlib import Path

SI_MCP = Path(__file__).resolve().parents[1] / "si_mcp.py"
NOMS = {"EXACT", "RECHERCHE_V2", "POIDS_LEXICAL", "MAX_PAR_FICHIER", "FUSION", "RRF_K", "TERME_RARE", "SITES",
        "SYNONYMES", "MOTS_VIDES", "_IDF", "_N_POINTS", "_sans_accents", "site_canonique", "termes_requete",
        "_texte_mots", "_present", "_nb_points", "_df", "ponderer", "score_lexical", "diversifier",
        "filtre_recherche", "_recherche", "_reformulations"}


def _oui(v, defaut=False):
    s = str(v if v is not None else "").strip().lower()
    return defaut if not s else s in ("yes", "oui", "true", "1", "on", "o", "y")


def _nombre(v, defaut, typ=int):
    try:
        return typ(str(v).strip())
    except (TypeError, ValueError):
        return defaut


def charger(qdrant=None, embed=None, cfg=None, chat=None, **extra):
    arbre = ast.parse(SI_MCP.read_text(encoding="utf-8"))
    choisis = [n for n in arbre.body if
               isinstance(n, ast.FunctionDef) and n.name in NOMS or
               isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id in NOMS for t in n.targets)]
    scope = {"re": re, "json": json, "math": math, "time": time, "CFG": cfg or {}, "oui": _oui, "_nombre": _nombre,
             "MULTI_REQUETES": False, "RERANK_ON": False, "RERANK_CANDIDATS": 30, "DIFFUSIONS": ["cloud-ok", "local"],
             "COLLECTION": "test", "INDEX_DIRS": ["00_LISEZMOI", "20_NORMALISE", "30_DOCUMENTATION",
                                                  "40_CONFIGURATIONS/EXPURGE", "50_OBSERVABILITE"],
             "qdrant": qdrant, "embed": embed, "chat": chat, "reclasser": lambda q, t: None,
             "httpx": types.SimpleNamespace(HTTPError=RuntimeError)}
    scope.update(extra)
    exec(compile(ast.Module(body=choisis, type_ignores=[]), str(SI_MCP), "exec"), scope)
    return scope
