import importlib.util
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    'document_sources', '/usr/local/lib/si-ia/execution/documents.py')
docs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(docs)


class SourceChecks(unittest.TestCase):
    def test_empty_results_table_needs_no_artificial_citation(self):
        spec = {'sources': [{'id': 'S1', 'texte': '', 'url': ''}]}
        unit = {'objectif_mots': 100, 'titre_chapitre': 'Résultats à compléter',
                'consignes': 'Pas de données disponibles.'}
        text = 'Données à recueillir. ' + 'Champ vide à renseigner après recueil. ' * 20
        self.assertNotIn('aucun renvoi explicite aux sources fournies', docs.issues(text, spec, unit))
        unit['titre_chapitre'] = 'Revue scientifique'
        self.assertIn('aucun renvoi explicite aux sources fournies', docs.issues(text, spec, unit))

    def setUp(self):
        self.spec = {'sujet': 'Sujet de contrôle', 'sources': [
            {'id': 'S1', 'texte': 'Mesure fournie : 12 kg et 2,5 Hz.', 'url': '', 'date': ''}]}

    def test_citation_does_not_validate_invented_measurements(self):
        text = 'La vitesse est de 70 km/h et la fréquence de 4 Hz [S1].'
        self.assertEqual(docs.unsupported_measurements(text, self.spec), ['4 Hz', '70 km/h'])

    def test_supplied_measurement_and_decimal_comma(self):
        self.assertEqual(docs.unsupported_measurements('12 kg ; 2.5 Hz [S1]', self.spec), [])

    def test_explicit_proposed_parameter(self):
        text = 'Attendre 20 minutes [Paramètre proposé à valider].'
        self.assertEqual(docs.unsupported_measurements(text, self.spec), [])
        self.assertEqual(docs.unsupported_measurements('Attendre 20 minutes.', self.spec), ['20 minutes'])

    def test_bibliography_and_section_numbers_are_not_measurements(self):
        self.assertEqual(docs.unsupported_measurements('### 1.2 Résultats\nAuteur 2026, 210:208–216 [S1]', self.spec), [])

    def test_metres_are_checked(self):
        self.assertEqual(docs.unsupported_measurements('Une course de 60 m.', self.spec), ['60 m'])

    def test_redaction_never_substitutes_an_invented_value(self):
        text, values = docs.redact_unsupported_measurements('Masse 12 kg ; vitesse 70 km/h [S1].', self.spec)
        self.assertIn('12 kg', text)
        self.assertNotIn('70 km/h', text)
        self.assertIn('[Mesure absente du corpus — à compléter]', text)
        self.assertEqual(values, ['70 km/h'])

    def test_redaction_keeps_explicit_proposed_parameters(self):
        text = 'Proposition : 20 minutes [Paramètre proposé à valider].'
        self.assertEqual(docs.redact_unsupported_measurements(text, self.spec), (text, []))

    def test_short_sources_are_kept_whole_next_to_a_long_regulation(self):
        source = {'id': 'S2', 'titre': 'Standard', 'url': '', 'date': '',
                  'texte': 'Description. ' * 350 + 'DETAIL_FINAL_A_CONSERVER'}
        large = {'id': 'S3', 'titre': 'Règlement', 'url': '', 'date': '', 'texte': 'Règle. ' * 20000}
        spec = {'sujet': 'Sujet', 'sources': [source, large]}
        corpus = docs.source_corpus(spec, {'titre': 'Section', 'titre_chapitre': 'Chapitre'})
        self.assertIn(source['texte'], corpus)
        self.assertEqual(corpus.count('DETAIL_FINAL_A_CONSERVER'), 1)
        self.assertLess(len(corpus), 52000)

    def test_review_problems_are_propagated(self):
        self.spec['sources'][0]['titre'] = 'Extrait fourni'
        with patch.object(docs, 'llm', return_value='{"problemes":[{"passage":1,"raison":"Comparaison absente des extraits"}]}'):
            problems = docs.review_sources('Brouillon', self.spec, {'titre': 'Section', 'titre_chapitre': 'Chapitre'}, lambda: False)
        self.assertEqual(problems, ['Relecture des sources (passage 1) : « Brouillon » — Comparaison absente des extraits'])

    def test_review_cannot_invent_a_passage(self):
        self.spec['sources'][0]['titre'] = 'Extrait fourni'
        with patch.object(docs, 'llm', return_value='{"problemes":[{"passage":99,"raison":"Non étayée"}]}'):
            with self.assertRaises(RuntimeError):
                docs.review_sources('Brouillon', self.spec, {'titre': 'Section', 'titre_chapitre': 'Chapitre'}, lambda: False)

    def test_review_uses_exact_passage_without_generated_quote(self):
        self.spec['sources'][0]['titre'] = 'Extrait fourni'
        with patch.object(docs, 'llm', return_value='{"problemes":[{"passage":1,"raison":"Non étayée"}]}'):
            result = docs.review_sources('Une\u202fphrase', self.spec, {'titre': 'Section', 'titre_chapitre': 'Chapitre'}, lambda: False)
        self.assertEqual(len(result), 1)
        self.assertIn("Une\u202fphrase",result[0])

    def test_review_retries_an_invalid_response(self):
        self.spec['sources'][0]['titre'] = 'Extrait fourni'
        with patch.object(docs, 'llm', side_effect=['invalide', '{"problemes":[]}']) as call:
            result = docs.review_sources('Brouillon', self.spec, {'titre': 'Section', 'titre_chapitre': 'Chapitre'}, lambda: False)
        self.assertEqual(result, [])
        self.assertEqual(call.call_count, 2)

    def test_invalid_review_is_not_an_approval(self):
        self.spec['sources'][0]['titre'] = 'Extrait fourni'
        with patch.object(docs, 'llm', return_value='Réponse incomplète'):
            with self.assertRaises(RuntimeError):
                docs.review_sources('Brouillon', self.spec, {'titre': 'Section', 'titre_chapitre': 'Chapitre'}, lambda: False)


    def test_empty_reason_is_not_silently_approved(self):
        self.spec['sources'][0]['titre'] = 'Extrait fourni'
        with patch.object(docs, 'llm', return_value='{"problemes":[{"passage":1,"raison":" "}]}'):
            with self.assertRaises(RuntimeError):
                docs.review_sources('Brouillon', self.spec, {'titre':'Section','titre_chapitre':'Chapitre'},lambda:False)

    def test_review_sends_schema_with_valid_passage_ids(self):
        self.spec['sources'][0]['titre'] = 'Extrait fourni'
        with patch.object(docs, 'llm', return_value='{"problemes":[]}') as call:
            docs.review_sources('Premier.\n\nSecond.',self.spec,{'titre':'Section','titre_chapitre':'Chapitre'},lambda:False)
        schema=call.call_args.kwargs['schema']
        self.assertEqual(schema['properties']['problemes']['items']['properties']['passage']['enum'],[1,2])
        self.assertIn('PASSAGE 2:',call.call_args.args[0][1]['content'])

    def test_universal_absence_is_not_inferred_from_one_source(self):
        self.assertTrue(docs.unsupported_universal_absence("Aucune étude systématique n’a encore évalué ce phénomène [S1]."))
        self.assertTrue(docs.unsupported_universal_absence("Il n'existe aucune publication sur ce sujet."))

    def test_absence_scoped_to_the_consulted_corpus_is_allowed(self):
        self.assertEqual(docs.unsupported_universal_absence("Dans les extraits consultés, aucune étude n’a évalué ce phénomène."),[])
        self.assertEqual(docs.unsupported_universal_absence("Le corpus ne décrit pas ce phénomène."),[])

    def test_universal_absence_is_replaced_with_a_neutral_limit(self):
        text = "À ce jour, aucune étude n’a évalué ce phénomène. Une autre phrase reste inchangée."
        bounded, count = docs.bound_universal_absences(text)
        self.assertEqual(count, 1)
        self.assertNotIn("aucune étude", bounded)
        self.assertIn("ne permettent pas d’établir l’état des recherches", bounded)
        self.assertIn("Une autre phrase reste inchangée.", bounded)
        self.assertEqual(docs.unsupported_universal_absence(bounded), [])

    def test_cited_standard_claim_is_kept_but_universal_claim_is_removed(self):
        text = "Le standard FCI ne mentionne pas la PVL, et aucune recherche publiée n’a abordé ce sujet [S1]."
        bounded, count = docs.bound_universal_absences(text)
        self.assertEqual(count, 1)
        self.assertIn("Le standard FCI ne mentionne pas la PVL [S1].", bounded)
        self.assertNotIn("aucune recherche publiée", bounded)
        self.assertIn("ne permettent pas d’établir l’état des recherches", bounded)

    def test_rejected_source_passage_becomes_visible_todo(self):
        text = "Texte appuyé [S1].\n\n### Sous-section\n\nAffirmation non étayée [S2].\n\nConclusion appuyée [S1]."
        corrected, replaced = docs.replace_rejected_passages(
            text, ['Relecture des sources (passage 3) : passage non étayé'])
        self.assertEqual(replaced, [3])
        self.assertIn("### Sous-section", corrected)
        self.assertNotIn("Affirmation non étayée", corrected)
        self.assertIn("[À SOURCER / REFORMULER :", corrected)
        self.assertIn("Conclusion appuyée [S1].", corrected)

    def test_rejected_passage_without_reference_does_not_modify_text(self):
        text = "Texte à conserver."
        self.assertEqual(docs.replace_rejected_passages(text, ['section trop courte']), (text, []))


if __name__ == '__main__':
    unittest.main()
