import importlib.util
from pathlib import Path
import re
import tempfile
import unittest
from types import SimpleNamespace

spec = importlib.util.spec_from_file_location(
    'document_recovery', '/usr/local/lib/si-ia/execution/document_recovery.py')
recovery = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recovery)


def fake_documents(tmp_path, states):
    for ident in states:
        (tmp_path / ident).mkdir()
    events = []
    return SimpleNamespace(STATE=tmp_path, ID_RX=re.compile(r'doc-[0-9a-f]{24}'),
                           status=lambda ident: {'statut': states[ident]},
                           event=lambda *a, **kw: events.append((a, kw))), events


def case_only_interrupted_is_resumed(tmp_path):
    states = {'doc-' + str(i) * 24: s for i, s in enumerate(
        ['interrompu', 'en_cours', 'termine', 'echec', 'arrete', 'prepare'])}
    docs, events = fake_documents(tmp_path, states)
    calls = []
    def run(command, **kwargs):
        calls.append(command)
        return SimpleNamespace(returncode=0, stdout='{"worker_lance":true}', stderr='')
    result = recovery.recover(docs, run, arrets=[])
    assert len(calls) == 1
    assert calls[0][-2:] == ['document-reprendre', 'doc-' + '0' * 24]
    assert result[0]['worker_lance'] is True
    assert events[0][0][1] == 'recuperation_automatique'


def case_global_and_per_document_stops(tmp_path):
    ident = 'doc-' + 'a' * 24
    docs, _ = fake_documents(tmp_path, {ident: 'interrompu'})
    def forbidden(*a, **kw):
        raise AssertionError('aucune relance attendue')
    (tmp_path / ident / 'ARRET').touch()
    assert recovery.recover(docs, forbidden, arrets=[]) == []
    stop = tmp_path / 'ARRET'
    stop.touch()
    assert recovery.recover(docs, forbidden, arrets=[stop])[0]['statut'] == 'suspendu'


def case_refusal_remains_visible(tmp_path):
    docs, events = fake_documents(tmp_path, {'doc-' + 'b' * 24: 'interrompu'})
    result = recovery.recover(docs, lambda *a, **kw: SimpleNamespace(
        returncode=2, stdout='', stderr='refus serveur'), arrets=[])
    assert result[0]['code_retour'] == 2
    assert result[0]['erreur'] == 'refus serveur'
    assert len(events) == 1


class DocumentRecoveryTests(unittest.TestCase):
    def run_case(self, case):
        with tempfile.TemporaryDirectory() as temp:
            case(Path(temp))

    def test_only_interrupted(self):
        self.run_case(case_only_interrupted_is_resumed)

    def test_stop_markers(self):
        self.run_case(case_global_and_per_document_stops)

    def test_refusal(self):
        self.run_case(case_refusal_remains_visible)


if __name__ == '__main__':
    unittest.main()
