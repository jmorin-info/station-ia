"""Mesure « contenu » de si-eval : indépendante des motifs de chemin, sans conserver de texte."""
import ast
import re
import unicodedata
import unittest
from pathlib import Path

SI_EVAL = Path(__file__).resolve().parents[1] / "si_eval.py"


def charger():
    arbre = ast.parse(SI_EVAL.read_text(encoding="utf-8"))
    sel = [n for n in arbre.body if isinstance(n, ast.FunctionDef) and n.name in ("_norm", "score_contenu")]
    scope = {"re": re, "unicodedata": unicodedata}
    exec(compile(ast.Module(body=sel, type_ignores=[]), str(SI_EVAL), "exec"), scope)
    return scope["score_contenu"]


class Contenu(unittest.TestCase):
    def test_part_et_rang(self):
        f = charger()
        hits = [{"text": "rien"}, {"text": "Le VLAN 920 sert aux maquettes"}, {"text": "décommissionné"}]
        self.assertEqual(f(hits, ["120", ["maquette", "lab"]]), {"contenu": 1.0, "mrr_contenu": 0.5})
        self.assertEqual(f(hits, ["120", "Décommissionné"]), {"contenu": 1.0, "mrr_contenu": 0.0})
        self.assertEqual(f(hits, ["999"]), {"contenu": 0.0, "mrr_contenu": 0.0})
        self.assertEqual(f(hits, []), {"contenu": None, "mrr_contenu": None})


if __name__ == "__main__":
    unittest.main()
