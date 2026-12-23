"""Recherche hybride v2 de kb_search : termes, filtres tolérants, canal lexical IDF, diversité, relâchement."""
import unittest

from _charge_recherche import charger


class FauxQdrant:
    """Mini Qdrant : points {id, rel, text, site, source, categorie, diffusion, vec(score dense)} ; filtres
    must / should / min_should / match value|any|text (mots en minuscules), comme l'index plein texte « word »."""

    def __init__(self, points):
        self.points, self.appels = points, []

    def _cond(self, p, c):
        if "should" in c:
            return any(self._cond(p, x) for x in c["should"])
        if "must" in c:
            return all(self._cond(p, x) for x in c["must"])
        if "min_should" in c:
            m = c["min_should"]
            return sum(self._cond(p, x) for x in m["conditions"]) >= m["min_count"]
        v, m = p.get(c["key"], ""), c["match"]
        if "any" in m:
            return v in m["any"]
        if "text" in m:
            import re
            mots = set(re.findall(r"\w+", str(v).lower()))
            return all(t in mots for t in re.findall(r"\w+", m["text"].lower()))
        return v == m["value"]

    def _ok(self, p, flt):
        return all(self._cond(p, c) for c in (flt or {}).get("must", []))

    def __call__(self, methode, chemin, corps=None):
        self.appels.append((chemin.rsplit("/", 1)[-1], corps))
        flt = (corps or {}).get("filter")
        sel = [p for p in self.points if self._ok(p, flt)]
        if chemin.endswith("/count"):
            return {"count": len(sel)}
        if chemin.endswith("/scroll"):
            return {"points": [{"id": p["id"], "payload": p} for p in sel[:corps["limit"]]]}
        sel.sort(key=lambda p: p["vec"], reverse=True)
        return [{"id": p["id"], "score": p["vec"], "payload": p} for p in sel[:corps["limit"]]]


def pt(i, rel, text, vec, site="", diffusion="local"):
    return {"id": i, "rel": rel, "text": text, "vec": vec, "site": site, "diffusion": diffusion,
            "source": rel.split("/")[0], "categorie": rel.split("/")[1] if rel.count("/") >= 2 else ""}


class Termes(unittest.TestCase):
    def setUp(self):
        self.s = charger()

    def test_mots_vides_identifiants_pluriel_synonymes(self):
        g = self.s["termes_requete"]("Quel VLAN est utilisé pour les maquettes à Site A ?")
        premiers = [x["termes"][0] for x in g]
        self.assertEqual(premiers, ["vlan", "maquettes", "site-a"])
        self.assertTrue(g[0]["ident"])
        self.assertIn("maquette", g[1]["termes"])
        self.assertIn("sa", g[2]["termes"])

    def test_mots_composes_et_identifiants(self):
        g = self.s["termes_requete"]("Quel est le sous-réseau ? doit-il ? SW-ACC-04 et bge-m3")
        premiers = [x["termes"][0] for x in g]
        self.assertIn("réseau", premiers)
        self.assertNotIn("doit-il", premiers)
        self.assertIn("sw-acc-04", premiers)
        self.assertIn("bge-m3", premiers)

    def test_site_canonique(self):
        f = self.s["site_canonique"]
        self.assertEqual([f("Site A"), f("SA"), f("Site C"), f("site-c"), f("SB"), f("")],
                         ["site-a", "site-a", "sc", "sc", "site-b", ""])


class Filtres(unittest.TestCase):
    def setUp(self):
        self.s = charger()

    def test_site_tolere_alias_et_documents_transverses(self):
        flt, pref = self.s["filtre_recherche"]("", "Site A")
        self.assertEqual(flt["must"][0], {"key": "diffusion", "match": {"any": ["cloud-ok", "local"]}})
        self.assertIn({"should": [{"key": "site", "match": {"value": "site-a"}},
                                  {"key": "site", "match": {"value": ""}}]}, flt["must"])
        self.assertEqual(pref, "")

    def test_source_debut_de_chemin_et_casse(self):
        flt, pref = self.s["filtre_recherche"]("30_documentation/architecture/sous", "")
        self.assertIn({"key": "source", "match": {"value": "30_DOCUMENTATION"}}, flt["must"])
        self.assertIn({"key": "categorie", "match": {"value": "architecture"}}, flt["must"])
        self.assertEqual(pref, "30_DOCUMENTATION/architecture/sous")
        flt, pref = self.s["filtre_recherche"]("conversations", "")
        self.assertEqual(flt["must"][1]["should"][1], {"key": "categorie", "match": {"value": "conversations"}})


class Classement(unittest.TestCase):
    def base(self):
        pts = [pt(i, f"20_NORMALISE/dc/bruit{i}.json.md", "journal sans rapport site-a", 0.60 - i * 0.001, "site-a")
               for i in range(1, 40)]
        pts.append(pt(100, "30_DOCUMENTATION/architecture/00-Architecture.md",
                      "Réseau : VLAN 920 maquettes, VLAN 910 administration (SA, SB, SC)", 0.48))
        pts.append(pt(101, "00_LISEZMOI/cloud.md", "VLAN 920 maquettes", 0.47, diffusion="cloud-ok"))
        return pts

    def test_terme_rare_remonte_un_fragment_peu_dense(self):
        q = FauxQdrant(self.base())
        s = charger(qdrant=q, embed=lambda t: [[0.0]] * len(t))
        res = s["_recherche"]("Quel VLAN est utilisé pour les maquettes à Site A ?", 6)
        self.assertEqual(res[0]["rel"], "30_DOCUMENTATION/architecture/00-Architecture.md")
        self.assertTrue(all("score" in r and not any(k.startswith("_") for k in r) for r in res))

    def test_diffusion_claude_appliquee_partout(self):
        q = FauxQdrant(self.base())
        s = charger(qdrant=q, embed=lambda t: [[0.0]] * len(t), DIFFUSIONS=["cloud-ok"])
        res = s["_recherche"]("VLAN des maquettes", 6)
        self.assertEqual({r["diffusion"] for r in res}, {"cloud-ok"})
        for nom, corps in q.appels:
            if nom in ("search", "scroll"):
                self.assertEqual(corps["filter"]["must"][0], {"key": "diffusion", "match": {"any": ["cloud-ok"]}})

    def test_au_plus_deux_fragments_par_fichier(self):
        pts = [pt(i, "20_NORMALISE/dc/AppLocker.txt.md", "powershell winrm erreur", 0.6) for i in range(10)]
        pts += [pt(50 + i, f"30_DOCUMENTATION/doc{i}.md", "powershell winrm", 0.5) for i in range(5)]
        s = charger(qdrant=FauxQdrant(pts), embed=lambda t: [[0.0]] * len(t))
        res = s["_recherche"]("commande powershell via winrm", 6)
        self.assertEqual(sum(r["rel"].endswith("AppLocker.txt.md") for r in res), 2)
        self.assertEqual(len(res), 6)

    def test_filtres_vides_relaches(self):
        s = charger(qdrant=FauxQdrant(self.base()), embed=lambda t: [[0.0]] * len(t))
        det = {}
        res = s["_recherche"]("maquettes VLAN", 4, source="inexistant", details=det)
        self.assertTrue(res)
        self.assertTrue(det["filtres_relaches"])

    def test_retour_arriere_v1(self):
        q = FauxQdrant(self.base())
        s = charger(qdrant=q, embed=lambda t: [[0.0]] * len(t), cfg={"RECHERCHE_V2": "no"})
        self.assertFalse(s["RECHERCHE_V2"])
        s["_recherche"]("VLAN des maquettes", 6)
        self.assertNotIn("count", [n for n, _ in q.appels])

    def test_score_lexical_pondere(self):
        s = charger()
        g = [{"termes": ["vlan"], "poids": 1.0}, {"termes": ["maquettes", "maquette"], "poids": 3.0}]
        self.assertAlmostEqual(s["score_lexical"](g, "La maquette du VLAN"), 1.0)
        self.assertAlmostEqual(s["score_lexical"](g, "vlan seul"), 0.25)
        self.assertEqual(s["score_lexical"]([], "x"), 0.0)


if __name__ == "__main__":
    unittest.main()
