#!/usr/bin/python3
"""Libérer le cache ComfyUI inactif lorsqu'un modèle Ollama partage le GPU."""
import json
from pathlib import Path
import time
import urllib.request

STATE = Path('/var/lib/si-ia/gpu-cache/etat.json')


def decision(previous, queue, stats, models, now, boot):
    state = dict(previous) if previous.get('boot') == boot else {}
    state.update(boot=boot, maj=now)
    busy = bool(queue['queue_running'] or queue['queue_pending'])
    loaded = any(int(m.get('size_vram') or 0) >= 1024**3 for m in models)
    used = sum(max(0, int(d.get('torch_vram_total') or 0) - int(d.get('torch_vram_free') or 0))
               for d in stats['devices'])
    state.update(comfy_octets_actifs=used, ollama_charge=loaded)
    if busy or not loaded or used < 512 * 1024**2:
        state.pop('inactif_depuis', None)
        return state, False
    state.setdefault('inactif_depuis', now)
    release = now - state['inactif_depuis'] >= 60 and now - state.get('derniere_demande', 0) >= 120
    return state, release


def api(url, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, headers={'Content-Type': 'application/json'})
    # Loopback API only; never inherit a proxy for these local calls.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=5) as response:
        raw = response.read(2 * 1024 * 1024)
        return json.loads(raw) if raw else {}


def main():
    previous = json.loads(STATE.read_text()) if STATE.exists() else {}
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    now = time.time()
    try:
        state, release = decision(previous, api('http://127.0.0.1:8188/queue'),
                                  api('http://127.0.0.1:8188/system_stats'),
                                  api('http://127.0.0.1:11434/api/ps')['models'], now, boot)
        if release:
            # Check the queue again immediately before requesting a cache release.
            queue = api('http://127.0.0.1:8188/queue')
            if not queue['queue_running'] and not queue['queue_pending']:
                api('http://127.0.0.1:8188/free', {'unload_models': True, 'free_memory': True})
                state['derniere_demande'] = now
                print(json.dumps({'evenement': 'cache_comfy_liberation_demandee',
                                  'date_epoch': now, 'octets_actifs_avant': state['comfy_octets_actifs']}))
    except Exception as exc:
        state = {'boot': boot, 'maj': now, 'erreur': type(exc).__name__}
        print(json.dumps({'evenement': 'cache_gpu_non_verifie', 'erreur': type(exc).__name__}))
    temporary = STATE.with_suffix('.tmp')
    temporary.write_text(json.dumps(state))
    temporary.replace(STATE)


if __name__ == '__main__':
    main()
