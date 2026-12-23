"""Expurgation des secrets avant indexation ou restitution au modèle.

Deux mécanismes complémentaires :
1. motifs (clés privées, lignes de configuration FortiOS / Aruba, mots de passe en paramètre PowerShell,
   jetons, clés API, « mot de passe : xxx » dans les conversations) ;
2. empreintes de secrets connus (/etc/si-ia/secrets-connus.sha256, alimenté par « si-secret add ») :
   tout mot dont le SHA-256 figure dans la liste est remplacé, même sans contexte (ex. mot de passe collé
   seul dans une conversation). Les valeurs ne sont jamais stockées, seulement leur empreinte.
"""
import hashlib
import re

MASQUE = "‹SECRET-EXPURGÉ›"
KNOWN_FILE = "/etc/si-ia/secrets-connus.sha256"

_SUBS = [
    # blocs de clé privée
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.S), MASQUE),
    # FortiOS : set password ENC xxx / set psksecret ENC xxx / set private-key "..."
    (re.compile(r"(?im)^(\s*set\s+(?:password|passwd|psksecret|secret|key|private-key|passphrase|auth-password|"
                r"priv-password|radius-secret|sso-password|ldap-password|server-key)\s+).*$"), r"\1" + MASQUE),
    # Aruba / ProCurve : password manager user-name x plaintext|sha1 yyy ; radius-server key ; snmp community
    (re.compile(r"(?i)(\b(?:plaintext|sha1|sha256|encrypted-key|encrypted)\s+)(\"?)(?!‹)[^\s\"]+\2"), r"\1" + MASQUE),
    (re.compile(r"(?im)^(\s*(?:radius-server|tacacs-server)\b.*?\bkey\s+)(\"?)[^\s\"]+\2"), r"\1" + MASQUE),
    (re.compile(r"(?im)^(\s*snmp-server\s+community\s+)(\"?)[^\s\"]+\2"), r"\1" + MASQUE),
    # PowerShell : -Pwd 'x' / -Password "x" / ConvertTo-SecureString 'x' -AsPlainText
    (re.compile(r"(?i)(-(?:Pwd|Password|Passwd|Secret|Token|ApiKey|ClientSecret)\s+)([\"'])(.+?)\2"), r"\1\2" + MASQUE + r"\2"),
    (re.compile(r"(?i)(ConvertTo-SecureString\s+)([\"'])(.+?)\2"), r"\1\2" + MASQUE + r"\2"),
    # en-têtes et jetons
    (re.compile(r"(?i)(\bbearer\s+)[A-Za-z0-9._~+/=-]{16,}"), r"\1" + MASQUE),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), MASQUE),
    (re.compile(r"\b(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{32,}|gh[pousr]_[A-Za-z0-9]{30,}|"
                r"xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35})\b"), MASQUE),
    # clé=valeur / « mot de passe : xxx » / « mdp xxx » (prose, configs, conversations)
    # mots de passe GPP (Groups.xml, ScheduledTasks.xml… dans les sauvegardes de GPO)
    (re.compile(r"(?i)(\bcpassword\s*=\s*\")[^\"]+\""), r"\1" + MASQUE + "\""),
    (re.compile(r"(?i)\b(password|passwd|pwd|mdp|mot de passe|secret|token|api[_-]?key|apikey|client[_-]?secret|"
                r"psk|passphrase|community)\b(\s*(?:[:=]|est|is|:=)?\s*)([\"']?)(?!‹)([^\s\"',;<>‹›]{6,})\3"),
     r"\1\2\3" + MASQUE + r"\3"),
]
_TOKEN = re.compile(r"[^\s\"'`,;()<>\[\]{}]{8,}")
_known = None


def _load_known():
    global _known
    if _known is None:
        try:
            _known = {l.strip().lower() for l in open(KNOWN_FILE, encoding="utf-8") if re.fullmatch(r"\s*[0-9a-fA-F]{64}\s*", l)}
        except OSError:
            _known = set()
    return _known


def sha(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def redact(text):
    """Renvoie (texte_expurgé, nombre_de_remplacements)."""
    n = 0
    for rx, rep in _SUBS:
        text, k = rx.subn(rep, text)
        n += k
    known = _load_known()
    if known:
        def _k(m):
            nonlocal n
            t = m.group(0)
            for cand in (t, t.rstrip(".,:;!?)"), t.strip("'\"")):
                if sha(cand) in known:
                    n += 1
                    return m.group(0).replace(cand, MASQUE)
            return t
        text = _TOKEN.sub(_k, text)
    return text, n
