"""si-mcp-graph : serveur MCP « si-graph » — graphe du SI et écarts de configuration, en LECTURE SEULE.

Serveur séparé de « si-local » (si_mcp.py inchangé). Mêmes règles : sorties expurgées (redact.py) et plafonnées,
chaque appel journalisé dans 99_ADMIN/journal-mcp.jsonl, classification par SI_MCP_CLIENT :
  claude (défaut, instance déclarée dans Claude Code) → seulement les entités, attributs et relations issus de sources
         « diffusion: cloud-ok » ; pour les écarts, la synthèse cloud-ok (comptages) uniquement ;
  local  (modèle local / Open WebUI)                  → cloud-ok + local (jamais « restreint », jamais lu par si-graph).
Aucun outil n'agit sur le SI ni n'écrit dans la base : le graphe est construit par « si-graph construire » (timer).
"""
import sys
import time

from mcp.server.fastmcp import FastMCP

import si_drift
import si_graph
from common import CLIENT, DIFFUSIONS, journal, read_text, resolve, verifier_diffusion
from redact import MASQUE, redact
from si_ingest import front_matter

MAX_OUT = 6000
TOUT = "local" in DIFFUSIONS          # instance locale : cloud-ok + local ; instance Claude : cloud-ok seulement

mcp = FastMCP("si-graph", instructions=(
    "Graphe du SI EXEMPLE (VM, hôtes, datastores, jobs Veeam, VLAN, sous-réseaux, ports de switch, règles et objets "
    "FortiGate, GPO, OU, groupes, comptes de service, applications, certificats) construit à partir des collectes "
    "déposées sur la station, et détection des écarts de configuration. graph_impact : ce qui dépend d'une entité "
    "(ou ses dépendances, sens='aval') ; graph_path : VLAN et règle FortiGate qui autorise un flux ; "
    "graph_backup_coverage : VM sans job de sauvegarde actif ; drift_latest : derniers changements de configuration "
    "et part non déclarée. Résultats déduits des configurations collectées (date de construction indiquée) : à "
    "confirmer sur l'équipement avant toute action. "
    + ("Instance Claude : seules les données classées diffusion=cloud-ok sont visibles ; une entité absente peut être "
       "« local » (à consulter sur la station)." if not TOUT else "Instance locale : données cloud-ok et local.")))


def _cap(s, n=MAX_OUT):
    return s if len(s) <= n else s[:n] + f"\n… [tronqué : {len(s) - n} caractères de plus ; affiner la demande]"


def _trace(outil, args, t0, sortie):
    journal({"outil": outil, "client": CLIENT, "args": {k: str(v)[:200] for k, v in args.items()},
             "duree_s": round(time.time() - t0, 1), "taille_sortie": len(sortie)})
    return sortie


def _requete(outil, args, fn):
    t0 = time.time()
    try:
        db = si_graph.ouvrir()
    except FileNotFoundError as e:
        return _trace(outil, args, t0, f"{e}. Le graphe est reconstruit chaque jour par si-drift.timer.")
    try:
        date = db.execute("select valeur from meta where cle = 'construit_le'").fetchone()
        sortie = f"[graphe construit le {date[0] if date else '?'}]\n" + fn(db)
    except ValueError as e:
        sortie = f"Requête refusée : {e}"
    finally:
        db.close()
    return _trace(outil, args, t0, _cap(redact(sortie)[0]))


@mcp.tool()
def graph_impact(cible: str, profondeur: int = 4, sens: str = "amont") -> str:
    """Analyse d'impact dans le graphe du SI. cible : nom ou identifiant d'entité (ex. 'SQL-01-VM', 'DS-EXEMPLE-01',
    'vlan:site-a:910', 'GG_PILOTE_EXEMPLE', 'regle:fw01:680'). sens='amont' (défaut) : ce qui dépend de la cible
    (« qu'est-ce qui casse si… ») ; sens='aval' : ce dont la cible dépend. profondeur : 1 à 8."""
    if sens not in ("amont", "aval"):
        return "sens : 'amont' ou 'aval'"
    return _requete("graph_impact", {"cible": cible, "profondeur": profondeur, "sens": sens},
                    lambda db: si_graph.texte_parcours(db, cible, max(1, min(profondeur, 8)), TOUT, sens, 60))


@mcp.tool()
def graph_path(source: str, destination: str, port: str = "", pare_feu: str = "") -> str:
    """Chemin de flux d'après les configurations collectées : sous-réseau et VLAN de chaque extrémité, interfaces
    FortiGate, puis première règle qui correspond (verdict accept/deny ou refus implicite) ; règles non évaluables
    hors ligne signalées. source / destination : IP, réseau CIDR ou nom d'entité ayant une IP ; port : '443/tcp',
    'udp/53', '3389' ou 'icmp' (vide = toutes les règles correspondant aux adresses) ; pare_feu : nom facultatif."""
    return _requete("graph_path", {"source": source, "destination": destination, "port": port, "pare_feu": pare_feu},
                    lambda db: si_graph.texte_flux(db, source, destination, port, pare_feu, TOUT))


@mcp.tool()
def graph_backup_coverage(site: str = "") -> str:
    """Couverture de sauvegarde déduite des jobs Veeam et de l'inventaire vCenter : VM allumées sans job, VM couvertes
    seulement par des jobs désactivés, VM exclues, exclusions déclarées au registre, objets de job absents de vCenter,
    jobs en échec. site : site-a | site-b | sc (vide = tous)."""
    return _requete("graph_backup_coverage", {"site": site}, lambda db: si_graph.texte_couverture(db, TOUT, site, 40))


@mcp.tool()
def drift_latest(detail: bool = False) -> str:
    """Dernière détection d'écarts de configuration (si-drift) : changements depuis la collecte précédente, classés
    par criticité, et part NON déclarée (aucun dossier de décision approuvé ni journal de changement correspondant).
    Instance Claude : synthèse cloud-ok seulement (comptages, sans nom d'équipement ni détail). detail=true : liste
    des changements (instance locale uniquement)."""
    t0 = time.time()
    d = si_drift.dernier()
    if not d:
        return _trace("drift_latest", {"detail": detail}, t0,
                      "Aucune analyse d'écarts (lancer « si-drift » ou attendre si-drift.timer).")
    if TOUT and detail:
        sortie = si_drift.texte_detail(d, 40)
    else:
        sortie = si_drift.texte_compteurs(d)
        if d.get("synthese"):
            try:
                p = resolve(d["synthese"])
                verifier_diffusion(p)
                sortie = front_matter(read_text(p, 200000).replace("\r\n", "\n"))[1]
            except (OSError, PermissionError) as e:
                sortie += f"\n(synthèse non transmise : {e})"
        if detail and not TOUT:
            sortie += "\n\nDétail réservé à l'instance locale (rapport classé « local », à consulter sur la station)."
    return _trace("drift_latest", {"detail": detail}, t0, _cap(redact(sortie)[0]))


def selftest():
    rc = max(si_graph.selftest(), si_drift.selftest())
    t = redact("set password ENC abcdefgh")[0]
    ok = MASQUE in t and "abcdefgh" not in t
    print(f"  [{'OK' if ok else 'KO'}]  expurgation des sorties")
    print(f"  [..]  client MCP {CLIENT} : diffusion lisible {', '.join(DIFFUSIONS)}")
    return 0 if rc == 0 and ok else 1


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        sys.exit(selftest())
    mcp.run()
