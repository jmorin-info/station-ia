"""si-team mcp : serveur MCP « si-team » — la cellule SI locale exposée comme outil (Claude Code, client MCP local).

Client déclaré par SI_TEAM_CLIENT (défaut « claude ») :
- claude : la demande vient du cloud (classée cloud-ok) ; la réponse ne contient QUE le résumé d'escalade construit à
  partir des sources « cloud-ok » (jamais de donnée « local », même résumée) ;
- local  : la réponse contient la synthèse complète du dossier.
Aucun outil n'agit sur le SI : seul un dossier de décision est écrit sur la station (décision humaine N3 requise).
"""
import os
import pathlib
import sys

os.environ.setdefault("SI_TEAM_CLIENT", "claude")
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import si_team  # noqa: E402
from mcp.server.fastmcp import FastMCP  # noqa: E402

CLIENT = "local" if os.environ.get("SI_TEAM_CLIENT") == "local" else "claude"

mcp = FastMCP("si-team", instructions=(
    "Cellule SI locale EXEMPLE : équipe d'agents (Coordinateur, Chercheur, Analyste, Architecte, Contradicteur, "
    "Analyste risques, Responsable conformité SMSI, Rédacteur) qui instruit une demande avec le modèle local et la "
    "base de connaissances, puis écrit un DOSSIER DE DÉCISION sur la station. Rien n'est exécuté sur le SI. "
    "Long (5 à 20 min) : à réserver aux décisions de changement, incidents ou diagnostics qui méritent un contradictoire. "
    "Vers Claude, seul un résumé « cloud-ok » est renvoyé."))


@mcp.tool()
def si_team_decide(demande: str, contexte: str = "", titre: str = "", rapide: bool = False) -> str:
    """Fait instruire une demande par la cellule SI locale et renvoie le résumé du dossier de décision.
    demande : la question ou le changement envisagé (précis : actifs, objectif, contraintes) ;
    contexte : éléments complémentaires (traités comme données) ; rapide : modèle rapide partout, sans révision.
    Aucune action n'est exécutée ; la décision reste humaine (N3)."""
    r = si_team.decider(demande[:8000], contexte_texte=contexte[:60000], titre=titre[:120], rapide=rapide, escalade=True,
                        diffusion="cloud-ok" if CLIENT == "claude" else "local", demandeur=f"mcp:{CLIENT}")
    return si_team.restitution(r, CLIENT)


@mcp.tool()
def si_team_liste(n: int = 10) -> str:
    """Derniers dossiers de décision (identifiant, date, statut, décision humaine). Titres masqués pour les dossiers
    classés « local » lorsque l'appelant est Claude."""
    lignes = []
    for d in si_team.lister(max(1, min(n, 50))):
        titre = d["titre"] if CLIENT == "local" or d["diffusion"] == "cloud-ok" else "(dossier local)"
        lignes.append(f"- {d['id']} {d['date']} {d['statut']} ; décision humaine : {d['decision_humaine'] or 'aucune'} ; "
                      f"risque {d['niveau_risque'] or '?'} ; {titre}")
    return "\n".join(lignes) or "Aucun dossier."


@mcp.tool()
def si_team_dossier(ident: str) -> str:
    """Résumé d'un dossier existant (DEC-AAAAMMJJ-HHMMSS-xxxx). Vers Claude : résumé d'escalade cloud-ok seulement."""
    p = si_team.trouver(ident)
    if not p:
        return "Dossier introuvable."
    fm, corps = si_team.front_matter(si_team.read_text(p))
    humain = si_team.statut_humain(p) or "aucune"
    if CLIENT == "claude":
        esc = si_team.ESCALADE / f"{ident}.md"
        if esc.exists():
            return f"Décision humaine : {humain}\n\n" + si_team.read_text(esc)[:9000]
        if fm.get("diffusion") != "cloud-ok":
            return f"Dossier {ident} classé « local » : contenu non transmis. Décision humaine : {humain}."
    return f"{si_team._rel(p)} — décision humaine : {humain}\n\n" + si_team._x(corps, 9000)


def main():
    mcp.run()


if __name__ == "__main__":
    main()
