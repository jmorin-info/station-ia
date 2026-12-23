"""Tests hors GPU du choix automatique de niveau (kb/niveaux.py), de common.reglage_raisonnement et du crochet routeur
(router/si_auto.py). Lancer depuis la racine du package : python3 -m unittest discover -s kb/tests -v
(bibliothèque standard seule ; avec /opt/si-ia/venv/bin/python, les tests de common.py s'exécutent aussi)."""
import asyncio
import pathlib
import sys
import unittest

RACINE = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(RACINE / "kb"))
sys.path.insert(0, str(RACINE / "router"))

import niveaux  # noqa: E402

JOURNAL = """2026-10-24 01:12:03 ERROR NTDS Replication 1722 RPC server unavailable DC01
2026-10-24 01:14:03 ERROR NTDS Replication 1722 RPC server unavailable DC01
2026-10-24 01:20:44 WARNING DFSR 5002 connection lost DC02
2026-10-24 02:58:10 ERROR NTDS Replication 1722 RPC server unavailable DC01"""


def u(texte):
    return [{"role": "user", "content": texte}]


def niveau(texte, **kw):
    return niveaux.classer(u(texte), **kw)["niveau"]


class Classement(unittest.TestCase):
    def test_simple_rapide(self):
        for q in ("Bonjour, ça va ?", "Résume ce paragraphe en 3 lignes : la sauvegarde Veeam a réussi.",
                  "Traduis en anglais : le pare-feu est à jour.", "Quelle est l'IP de DC01 ?",
                  "Donne la commande pour lister les partages SMB", "Liste les VLAN du site de Site A."):
            self.assertEqual(niveau(q), "rapide", q)

    def test_mots_cles_reflexion(self):
        for q in ("Pourquoi la réplication AD échoue-t-elle la nuit ?",
                  "Compare Veeam et Commvault pour notre contexte.",
                  "Analyse la configuration du FortiGate et donne les écarts.",
                  "Propose un plan de migration de vCenter 7 vers 8.",
                  "Quelle est la meilleure approche pour segmenter le réseau des invités ?"):
            self.assertEqual(niveau(q), "reflexion", q)

    def test_redaction_these_longue_et_relance_conservent_le_contexte(self):
        q = "Rédige une thèse complète d'environ 50 pages sur les dysfonctions ostéopathiques du Whippet."
        self.assertEqual(niveau(q), "reflexion")
        fil = [{"role": "user", "content": "Je veux un mémoire complet d'environ 50 pages sur ce sujet."},
               {"role": "assistant", "content": "Je peux préparer le plan."},
               {"role": "user", "content": "Définis toi-même les informations manquantes et rédige la thèse complète."}]
        result = niveaux.classer(fil)
        self.assertEqual(result["niveau"], "reflexion")
        self.assertIn("rédaction longue", result["raisons"][0])
        # Une question de suivi sans demande de production ne déclenche pas la voie rédaction longue.
        fil[-1] = {"role": "user", "content": "Pourquoi ?"}
        self.assertNotIn("rédaction longue (contexte du fil conservé)", niveaux.classer(fil)["raisons"])

    def test_indices_faibles_seuls_rapide(self):
        self.assertEqual(niveau("Quel est l'impact ?"), "rapide")

    def test_journaux_avec_question(self):
        r = niveaux.classer(u("Que se passe-t-il dans ces journaux ?\n" + JOURNAL))
        self.assertEqual(r["niveau"], "reflexion")
        self.assertTrue(any("journaux" in x for x in r["raisons"]))

    def test_journaux_resume_reste_rapide(self):
        self.assertEqual(niveau("Résume :\n" + "\n".join(JOURNAL.splitlines()[:2])), "rapide")

    def test_code_generation(self):
        self.assertEqual(niveau("Écris un script PowerShell qui liste les comptes AD inactifs depuis 90 jours."), "code")
        self.assertEqual(niveau("Corrige cette fonction :\n```python\ndef f(x):\n    return x+\n```"), "code")

    def test_code_pourquoi_va_en_reflexion(self):
        self.assertEqual(niveau("Pourquoi ce script plante ?\n```powershell\nGet-ADUser -Filter *\n```"), "reflexion")

    def test_code_desactive(self):
        q = "Écris un script PowerShell qui liste les comptes AD inactifs depuis 90 jours."
        self.assertNotEqual(niveau(q, cfg={"AUTO_CODE": "non"}), "code")

    def test_image_vision(self):
        msg = [{"role": "user", "content": [{"type": "text", "text": "Que montre cette capture ?"},
                                            {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}}]}]
        self.assertEqual(niveaux.classer(msg)["niveau"], "vision")
        self.assertEqual(niveaux.classer([{"role": "user", "content": "x", "images": ["AAAA"]}])["niveau"], "vision")

    def test_image_dans_historique(self):
        msg = [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": "data:,"}}]},
               {"role": "assistant", "content": "C'est un schéma réseau."},
               {"role": "user", "content": "Et le VLAN 20 ?"}]
        self.assertEqual(niveaux.classer(msg)["niveau"], "vision")

    def test_tache_annexe_openwebui(self):
        q = "### Task:\nGenerate a concise title. Analyse pourquoi compare plan\n### Chat History: ..."
        self.assertEqual(niveau(q), "rapide")

    def test_forcage(self):
        r = niveaux.classer(u("/reflexion Bonjour"))
        self.assertEqual((r["niveau"], r["force"]), ("reflexion", True))
        self.assertEqual(niveau("/Réflexion\nBonjour"), "reflexion")
        self.assertEqual(niveau("/profond analyse"), "profond")
        self.assertEqual(niveaux.retirer_forcage(u("/profond analyse ceci"))[0]["content"], "analyse ceci")
        self.assertEqual(niveau("/inconnu Bonjour"), "rapide")

    def test_profond_seulement_si_charge(self):
        q = ("Analyse et compare les deux architectures, justifie le plan de migration, évalue les risques, "
             "l'impact sur la conformité ISO 27001 et la stratégie de retour arrière ?\n" + JOURNAL + "\n" + "x" * 2000)
        r = niveaux.classer(u(q))
        self.assertEqual(r["niveau"], "reflexion")
        self.assertGreaterEqual(r["score"], niveaux.DEFAUTS["AUTO_SEUIL_PROFOND"])
        self.assertEqual(niveaux.classer(u(q), charges=["qwen3.5:35b-a3b"])["niveau"], "profond")
        self.assertEqual(niveaux.classer(u(q), cfg={"AUTO_PROFOND": "toujours"})["niveau"], "profond")
        self.assertEqual(niveaux.classer(u(q), charges=["qwen3.5:35b-a3b"],
                                         cfg={"AUTO_PROFOND": "jamais"})["niveau"], "reflexion")

    def test_seuils_configurables(self):
        self.assertEqual(niveau("Pourquoi ?", cfg={"AUTO_SEUIL_REFLEXION": "9"}), "rapide")
        self.assertEqual(niveau("Pourquoi ?", cfg={"AUTO_SEUIL_REFLEXION": ""}), "reflexion")   # vide = défaut

    def test_robustesse(self):
        for m in ([], None, [{"role": "system", "content": "x"}], [{"role": "user", "content": None}],
                  [{"role": "user"}], ["texte"], [{"role": "user", "content": [None, 3, "brut"]}]):
            self.assertIn(niveaux.classer(m)["niveau"], niveaux.NIVEAUX)
        for n in niveaux.NIVEAUX:
            self.assertIn(n, niveaux.ALIAS)


try:
    import common
except ImportError:          # httpx absent (python système) : lancer avec /opt/si-ia/venv/bin/python
    common = None


@unittest.skipIf(common is None, "common.py nécessite httpx")
class ReglageRaisonnement(unittest.TestCase):
    def setUp(self):
        self.ancien = dict(common.CFG)
        common.CFG["LLM_MODEL"] = "gpt-oss:20b"

    def tearDown(self):
        common.CFG.clear()
        common.CFG.update(self.ancien)

    def test_retrocompatible(self):
        self.assertEqual(common.reglage_raisonnement("gpt-oss:20b", 1000), ("low", 1000 + common.RESERVE_RAISONNEMENT))
        self.assertEqual(common.reglage_raisonnement("qwen3:14b", 1000), (False, 1000))

    def test_niveaux_gpt_oss(self):
        for alias in ("si-rapide", "si-reflexion", common.LLM):
            self.assertEqual(common.reglage_raisonnement(alias, 1000, "reflexion"),
                             ("high", 1000 + common.RESERVE_REFLEXION))
        self.assertEqual(common.reglage_raisonnement("gpt-oss:20b", 1000, "moyen")[0], "medium")

    def test_reflexion_autre_modele(self):
        self.assertEqual(common.reglage_raisonnement("qwen3:14b", 1000, "reflexion"),
                         (True, 1000 + common.RESERVE_REFLEXION))

    def test_modele_niveau(self):
        self.assertEqual(common.modele_niveau(None), common.LLM)
        self.assertEqual(common.modele_niveau("reflexion"), common.LLM)
        self.assertEqual(common.modele_niveau("profond"), common.LLM_ALT or common.LLM)


class CrochetRouteur(unittest.TestCase):
    """router/si_auto.py sans LiteLLM : on vérifie la réécriture de la requête."""

    @classmethod
    def setUpClass(cls):
        import si_auto
        cls.m = si_auto
        si_auto._charges_cache.update(t=1e18, v=[])      # pas d'appel à Ollama pendant les tests
        si_auto.JOURNAL = None
        si_auto.DISPO = {n: True for n in niveaux.NIVEAUX}
        # Comportement de base du crochet, indépendant de /etc/si-ia/si-ia.env : les agents spécialisés
        # (AGENTS_SPECIALISES=yes depuis le 31/10) ont leurs propres tests (agents/specialises/test_si_agents.py).
        cls._agents = si_auto.CFG.get("AGENTS_SPECIALISES")
        si_auto.CFG["AGENTS_SPECIALISES"] = "no"

    @classmethod
    def tearDownClass(cls):
        if cls._agents is None:
            cls.m.CFG.pop("AGENTS_SPECIALISES", None)
        else:
            cls.m.CFG["AGENTS_SPECIALISES"] = cls._agents

    def appel(self, data):
        return asyncio.run(self.m.auto.async_pre_call_hook(None, None, data, "acompletion"))

    def test_autre_alias_inchange(self):
        d = {"model": "si-rapide", "messages": u("Pourquoi ?"), "max_tokens": 10}
        self.assertEqual(self.appel(dict(d)), d)

    def test_auto_reflexion_et_reserve(self):
        d = self.appel({"model": "si-auto", "messages": u("Pourquoi la réplication échoue ?"), "max_tokens": 500})
        self.assertEqual(d["model"], "si-reflexion")
        self.assertEqual(d["max_tokens"], 500 + self.m.RESERVES["reflexion"])
        self.assertEqual(d["metadata"]["si_niveau"], "reflexion")

    def test_auto_sans_max_tokens(self):
        d = self.appel({"model": "si-auto", "messages": u("Bonjour")})
        self.assertEqual(d["model"], "si-rapide")
        self.assertNotIn("max_tokens", d)

    def test_auto_forcage_retire(self):
        d = self.appel({"model": "si-auto", "messages": u("/code fais ça")})
        self.assertEqual(d["model"], "si-code")
        self.assertEqual(d["messages"][0]["content"], "fais ça")

    def test_repli_si_modele_absent(self):
        ancien = dict(self.m.DISPO)
        try:
            self.m.DISPO.update(code=False, vision=False, profond=False)
            self.assertEqual(self.appel({"model": "si-auto", "messages": u("/code x")})["model"], "si-reflexion")
            self.assertEqual(self.appel({"model": "si-auto", "messages": u("/vision x")})["model"], "si-reflexion")
        finally:
            self.m.DISPO = ancien

    def test_auto_jamais_claude(self):
        for q in ("/claude test", "Écris un script", "Pourquoi ?"):
            self.assertNotEqual(self.appel({"model": "si-auto", "messages": u(q)})["model"], "claude")

    @staticmethod
    def outils(names):
        return [{'type': 'function', 'function': {'name': name}} for name in names]

    def test_remote_diagnostic_uses_operational_catalogue(self):
        tools=self.outils(['moyens','commande_systeme','kb_search','search_knowledge_files','fichiers'])
        result=self.appel({'model':'si-auto','messages':u('Sur 198.18.10.250, exécute le diagnostic WinRM fixe en lecture seule.'),'tools':tools})
        self.assertEqual({x['function']['name'] for x in result['tools']},{'moyens','commande_systeme','fichiers'})

    def test_remote_documentary_request_keeps_knowledge_tools(self):
        tools=self.outils(['moyens','commande_systeme','kb_search'])
        for text in ('Explique le guide WinRM pour 198.18.10.250 et son diagnostic.',
                     'Exécute le diagnostic WinRM sur 198.18.10.250 après kb_search.'):
            with self.subTest(text=text):
                self.assertEqual(self.m.outils_operationnels(u(text),tools)[0],tools)

    def test_remote_forced_knowledge_tool_is_preserved(self):
        tools=self.outils(['moyens','commande_systeme','kb_search'])
        choice={'type':'function','function':{'name':'kb_search'}}
        self.assertEqual(self.m.outils_operationnels(u('Diagnostic WinRM sur 198.18.10.250'),tools,choice)[0],tools)

    def test_remote_filter_does_not_apply_without_execution_tools(self):
        tools=self.outils(['kb_search','fichiers'])
        self.assertEqual(self.m.outils_operationnels(u('Diagnostic WinRM sur 198.18.10.250'),tools)[0],tools)

    def test_code_prefers_current_tools_and_keeps_other_capabilities(self):
        names = ['orchestrer', 'shell_local', 'fichiers', 'web_search', 'suivi_projet', 'realiser_tache', 'executer_code']
        request = {'model': 'si-auto', 'messages': u('Développe un projet Python complet avec des tests et une archive ZIP.'),
                   'tools': self.outils(names)}
        result = self.appel(request)
        self.assertEqual(result['model'], 'si-rapide')
        remaining = {x['function']['name'] for x in result['tools']}
        self.assertEqual(remaining, set(names) - {'realiser_tache', 'executer_code'})

    def test_explicit_legacy_tool_is_preserved(self):
        tools = self.outils(['orchestrer', 'shell_local', 'realiser_tache', 'executer_code'])
        result, _ = self.m.outils_developpement(u('Développe ce projet avec realiser_tache.'), tools)
        self.assertIn('realiser_tache', {x['function']['name'] for x in result})

    def test_old_installation_keeps_legacy_tools(self):
        tools = self.outils(['realiser_tache', 'executer_code'])
        self.assertEqual(self.m.outils_developpement(u('Développe un projet Python'), tools), (tools, []))

    def test_explicit_legacy_choice_is_preserved(self):
        tools = self.outils(['orchestrer', 'shell_local', 'realiser_tache'])
        result = self.appel({'model': 'si-auto', 'messages': u('Développe un projet Python complet avec des tests.'),
                            'tools': tools, 'tool_choice': {'type': 'function', 'function': {'name': 'realiser_tache'}}})
        self.assertEqual(result['tools'], tools)


if __name__ == "__main__":
    unittest.main()
