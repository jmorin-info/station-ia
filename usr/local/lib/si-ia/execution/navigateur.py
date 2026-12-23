#!/usr/bin/env python3
"""Chromium authentifié : sessions headless/visibles, profils persistants et reprise.

La clé reste un credential systemd ; aucun cookie n'est renvoyé à Open WebUI.
Les interactions mutantes gardent le parcours de validation de l'outil appelant.
`suivre_lien` suit exclusivement un href HTTP(S), sans exécuter onclick ni soumettre de formulaire.
"""
import datetime
import hmac
import json
import os
from pathlib import Path
import re
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from playwright.sync_api import sync_playwright

TOKEN = Path(os.environ['CREDENTIALS_DIRECTORY'] + '/jeton').read_text().strip()
BASE = Path('/var/lib/si-browser')
OUT = Path('/srv/si-kb/99_ADMIN/production/echange')
sessions = {}
pw = None


def horodatage():
    return datetime.datetime.now().astimezone().isoformat(timespec='seconds')


def profile(owner, ident):
    if not re.fullmatch(r'web-[0-9a-f]{16}', str(ident)):
        raise ValueError('identifiant de session invalide')
    return BASE / owner / ident


def lire_meta(owner, ident):
    p = profile(owner, ident)
    if not p.is_dir():
        raise ValueError('profil inconnu pour cet utilisateur')
    f = p / 'si-session.json'
    if f.exists():
        d = json.loads(f.read_text())
    else:
        # Profils conservés par la version antérieure : aucune donnée supprimée.
        d = {'session': ident, 'utilisateur': owner, 'visible': False, 'url': '',
             'titre': '', 'statut': 'profil_conserve', 'reprenable': True}
    d['active'] = ident in sessions and sessions[ident][0] == owner and not sessions[ident][2].is_closed()
    return d


def sauvegarder(owner, ident, page=None, **extra):
    d = lire_meta(owner, ident)
    if page is not None and not page.is_closed():
        d.update(url=page.url, titre=page.title())
    d.update(extra, maj=horodatage(), session=ident, utilisateur=owner, reprenable=True)
    p = profile(owner, ident) / 'si-session.json'
    tmp = p.with_suffix('.tmp')
    tmp.write_text(json.dumps(d, ensure_ascii=False))
    os.replace(tmp, p)
    return d


def ouvrir(owner, ident, visible=False, reprise=False):
    if ident in sessions:
        if sessions[ident][0] != owner:
            raise ValueError('session inconnue pour cet utilisateur')
        if not sessions[ident][2].is_closed():
            return sessions[ident][1], sessions[ident][2]
        try:
            sessions[ident][1].close()
        except Exception:
            pass
        del sessions[ident]
    if len(sessions) >= 3:
        raise ValueError('trois sessions actives ; fermer une session')
    p = profile(owner, ident)
    if not reprise:
        p.mkdir(parents=True, mode=0o700)
    meta = lire_meta(owner, ident)
    args = ['--ozone-platform=wayland'] if visible else []
    if visible and not Path(os.environ.get('XDG_RUNTIME_DIR', '') + '/' + os.environ.get('WAYLAND_DISPLAY', '')).is_socket():
        raise ValueError('session graphique Wayland indisponible ; utiliser visible=false')
    ctx = pw.chromium.launch_persistent_context(str(p), headless=not visible,
        args=args, accept_downloads=True, viewport={'width': 1440, 'height': 1000})
    page = ctx.pages[0] if ctx.pages else ctx.new_page()
    sessions[ident] = (owner, ctx, page)
    page.set_default_timeout(15000)
    # L'URL est une donnée de reprise, jamais une instruction provenant de la page.
    if reprise and meta.get('url') and meta['url'].startswith(('https://', 'http://')):
        page.goto(meta['url'], wait_until='domcontentloaded', timeout=30000)
    sauvegarder(owner, ident, page, visible=visible, statut='ouverte')
    return ctx, page


def url_http(url):
    s = str(url)
    p = urllib.parse.urlsplit(s)
    if p.scheme not in ('http', 'https') or not p.hostname or p.username or p.password:
        raise ValueError('URL HTTP(S) sans identifiant intégré requise')
    return s


def agir(d):
    owner = str(d.get('utilisateur', ''))
    if not re.fullmatch(r'[A-Za-z0-9-]{1,80}', owner):
        raise ValueError('identité requise')
    act = d.get('action')
    if act == 'lister':
        base = BASE / owner
        return {'sessions': [lire_meta(owner, p.name) for p in sorted(base.glob('web-*'))
                             if p.is_dir() and re.fullmatch(r'web-[0-9a-f]{16}', p.name)]}
    if act == 'ouvrir':
        if not isinstance(d.get('visible', False), bool):
            raise ValueError('visible doit être un booléen')
        ident = 'web-' + uuid.uuid4().hex[:16]
        ctx, page = ouvrir(owner, ident, d.get('visible', False))
    elif act == 'reprendre':
        ident = d.get('session', '')
        meta = lire_meta(owner, ident)
        visible = d.get('visible', meta.get('visible', False))
        if not isinstance(visible, bool):
            raise ValueError('visible doit être un booléen')
        ctx, page = ouvrir(owner, ident, visible, reprise=True)
    else:
        ident = d.get('session', '')
        if ident not in sessions or sessions[ident][0] != owner:
            raise ValueError('session inactive ou inconnue ; utiliser lister puis reprendre')
        _, ctx, page = sessions[ident]
    page.set_default_timeout(15000)
    if act in ('ouvrir', 'aller') and d.get('url'):
        page.goto(url_http(d['url']), wait_until='domcontentloaded', timeout=30000)
    elif act == 'suivre_lien':
        href = page.locator(d['selecteur']).first.get_attribute('href')
        if not href:
            raise ValueError('ce sélecteur ne désigne pas un lien href ; utiliser une interaction validée')
        target = url_http(urllib.parse.urljoin(page.url, href))
        page.goto(target, wait_until='domcontentloaded', timeout=30000)
    elif act == 'cliquer':
        page.locator(d['selecteur']).click()
    elif act == 'remplir':
        page.locator(d['selecteur']).fill(str(d.get('texte', '')))
    elif act == 'touche':
        page.locator(d.get('selecteur') or 'body').press(d.get('texte', 'Enter'))
    elif act == 'fermer':
        sauvegarder(owner, ident, page, statut='fermee')
        ctx.close()
        del sessions[ident]
        return {'session': ident, 'statut': 'fermee', 'profil_conserve': True}
    elif act not in ('ouvrir', 'reprendre', 'aller', 'lire', 'capture', 'sauver', 'telecharger', 'fenetre'):
        raise ValueError('action inconnue')
    meta = sauvegarder(owner, ident, page, statut='ouverte')
    result = {'session': ident, 'url': page.url, 'titre': page.title(), 'visible': meta.get('visible', False)}
    if act == 'fenetre':
        cdp = ctx.new_cdp_session(page)
        try:
            result['fenetre'] = cdp.send('Browser.getWindowForTarget')
        finally:
            cdp.detach()
    if act in ('ouvrir', 'reprendre', 'aller', 'lire', 'suivre_lien'):
        result['texte'] = page.locator('body').inner_text()[:16000]
    if act in ('capture', 'sauver', 'telecharger'):
        name = 'chromium-' + ident + '-' + uuid.uuid4().hex[:6]
        if act == 'capture':
            f = OUT / (name + '.png')
            page.screenshot(path=str(f), full_page=True)
        elif act == 'sauver':
            f = OUT / (name + '.md')
            f.write_text('# ' + page.title() + '\n\nSource à vérifier : ' + page.url + '\nConsultée le : ' + horodatage() + '\n\n' + page.locator('body').inner_text())
        else:
            with page.expect_download(timeout=30000) as wait:
                page.locator(d['selecteur']).click()
            dl = wait.value
            f = OUT / (name + '-' + Path(dl.suggested_filename).name)
            dl.save_as(f)
        result['fichier'] = 'production:echange/' + f.name
    return result


class H(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_POST(self):
        if self.path != '/v1/naviguer':
            return self.rep(404, {'erreur': 'chemin inconnu'})
        if not hmac.compare_digest(self.headers.get('Authorization', ''), 'Bearer ' + TOKEN):
            return self.rep(401, {'erreur': 'authentification requise'})
        try:
            n = int(self.headers.get('Content-Length', 0))
            if not 0 < n <= 64000:
                raise ValueError('taille invalide')
            d = json.loads(self.rfile.read(n))
            r = agir(d)
            print(json.dumps({'event': 'navigation', 'action': d.get('action'), 'utilisateur': d.get('utilisateur'),
                              'session': r.get('session')}), flush=True)
            self.rep(200, r)
        except Exception as e:
            self.rep(400, {'erreur': str(e)[:600]})

    def rep(self, status, data):
        b = json.dumps(data, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(b)))
        self.end_headers()
        self.wfile.write(b)


if __name__ == '__main__':
    with sync_playwright() as pw:
        try:
            HTTPServer(('127.0.0.1', 8107), H).serve_forever()
        finally:
            for ident, (owner, ctx, page) in list(sessions.items()):
                try:
                    sauvegarder(owner, ident, page, statut='interrompue_reprise_possible')
                finally:
                    ctx.close()
