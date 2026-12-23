#!/opt/si-ia/venv-mcpo/bin/python3
"""Pass the systemd credential to the official mcpo CLI without argv/env secrets."""
import os
from pathlib import Path
import sys


def main():
    # Force a single credential source; never accept a value in process arguments.
    if any(arg in ('--api-key', '-k') or arg.startswith('--api-key=') or
           (arg.startswith('-k') and len(arg) > 2) for arg in sys.argv[1:]):
        raise SystemExit('API key arguments forbidden; use the systemd credential.')
    credential_directory = os.environ.get('CREDENTIALS_DIRECTORY')
    if not credential_directory:
        raise SystemExit('systemd credential directory unavailable.')
    try:
        key = (Path(credential_directory) / 'mcpo-api-key').read_text().strip()
    except OSError:
        raise SystemExit('MCPO credential unavailable.') from None
    if not key or len(key) > 4096 or '\n' in key or '\r' in key:
        raise SystemExit('MCPO credential invalid.')
    from mcpo import app
    # Click/Typer consumes this default in memory. mcpo itself retains its normal
    # argument validation, log level, config parsing, and lifecycle management.
    app(default_map={'api_key': key})


if __name__ == '__main__':
    main()
