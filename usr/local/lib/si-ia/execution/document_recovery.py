#!/usr/bin/python3
"""Reprendre les rédactions dont le worker a disparu, via le contrôle existant."""
import fcntl
import importlib.util
import json
from pathlib import Path
import subprocess

ARRETS = (Path('/etc/si-ia/agent/ARRET'), Path('/var/lib/si-agent/ARRET'))


def recover(documents, run=subprocess.run, arrets=ARRETS):
    results = []
    if any(p.exists() for p in arrets):
        return [{'statut': 'suspendu', 'raison': 'arrêt global actif'}]
    for folder in sorted(documents.STATE.glob('doc-*')):
        if not documents.ID_RX.fullmatch(folder.name):
            continue
        try:
            if (folder / 'ARRET').exists():
                continue
            state = documents.status(folder.name)
            # Jamais de relance des erreurs de génération ni des arrêts explicites.
            if state.get('statut') != 'interrompu':
                continue
            if any(p.exists() for p in arrets):
                break
            command = ['/usr/bin/sudo', '-n', '-u', 'si-agent', '/usr/bin/sudo', '-n',
                       '/usr/local/sbin/si-agent-station', 'executer',
                       'document-reprendre', folder.name]
            result = run(command, capture_output=True, text=True, timeout=90, check=False)
            entry = {'id': folder.name, 'code_retour': result.returncode}
            if result.returncode == 0:
                data = json.loads(result.stdout)
                entry['worker_lance'] = bool(data.get('worker_lance'))
            else:
                entry['erreur'] = (result.stderr or result.stdout)[-1000:]
            results.append(entry)
            documents.event(folder, 'recuperation_automatique', **entry)
        except Exception as exc:
            results.append({'id': folder.name, 'erreur': str(exc)[:500]})
    return results


def main():
    with open('/run/lock/si-documents-recovery.lock', 'a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        spec = importlib.util.spec_from_file_location(
            'si_documents', '/usr/local/lib/si-ia/execution/documents.py')
        documents = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(documents)
        print(json.dumps(recover(documents), ensure_ascii=False))


if __name__ == '__main__':
    main()
