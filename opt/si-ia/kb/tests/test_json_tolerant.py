"""Tests de si_docs.json_tolerant et des replis Markdown (défauts JSON des petits modèles, audit du 31/10/2026).
Lancer : /opt/si-ia/venv/bin/python -m unittest kb.tests.test_json_tolerant (depuis /opt/si-ia)."""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import si_docs  # noqa: E402

# Appel réel de gpt-oss (S04, 31/10) : « ] » final manquant, répété huit fois par le modèle
FEUILLES_GPT_OSS = ('[{"nom":"Inventaire","entetes":["Nom","Rôle"],"lignes":[["DC01","Contrôleur de domaine"],'
                    '["FW01","Pare-feu"],["DC02","Contrôleur de domaine"]]}')
MARKDOWN = "## Inventaire\n\n| Nom | Rôle |\n|---|---|\n| DC01 | Contrôleur de domaine |\n| FW01 | Pare-feu |"


class JsonTolerant(unittest.TestCase):
    def test_valide_inchange(self):
        self.assertEqual(si_docs.json_tolerant('[1, {"a": "b"}]'), [1, {"a": "b"}])

    def test_crochet_final_manquant(self):
        d = si_docs.json_tolerant(FEUILLES_GPT_OSS)
        self.assertEqual(d[0]["lignes"][2][0], "DC02")

    def test_virgule_finale_et_bloc_code(self):
        self.assertEqual(si_docs.json_tolerant('```json\n[["a", 1], ["b", 2],]\n```'), [["a", 1], ["b", 2]])

    def test_guillemet_echappe_et_crochet_dans_chaine(self):
        self.assertEqual(si_docs.json_tolerant('[["dit \\"oui]\\"", "x"]'), [['dit "oui]"', "x"]])

    def test_illisible_refuse(self):
        with self.assertRaises(si_docs.Refus):
            si_docs.json_tolerant("ceci n'est pas du JSON", "feuilles")


class Replis(unittest.TestCase):
    def test_feuilles_reparees(self):
        f = si_docs._feuilles(FEUILLES_GPT_OSS)
        self.assertEqual((f[0]["nom"], len(f[0]["lignes"])), ("Inventaire", 3))

    def test_feuilles_illisibles_repli_markdown(self):
        f = si_docs._feuilles("{nom: Inventaire", MARKDOWN)
        self.assertEqual((f[0]["nom"], f[0]["entetes"], len(f[0]["lignes"])), ("Inventaire", ["Nom", "Rôle"], 2))

    def test_feuilles_illisibles_sans_markdown_refusees(self):
        with self.assertRaises(si_docs.Refus):
            si_docs._feuilles("{nom: Inventaire")


if __name__ == "__main__":
    unittest.main()
