#!/usr/bin/env bash
# Creates a private Python environment, installs the packages, and creates .env.
set -euo pipefail
cd "$(dirname "$0")"

python=""
for candidate in python3 python3.14 python3.13 python3.12 python3.11; do
    if command -v "$candidate" >/dev/null && "$candidate" -c 'import sys; sys.exit(sys.version_info < (3, 11))'; then
        python="$candidate"
        break
    fi
done
if [ -z "$python" ]; then
    echo "Python 3.11 or newer is needed. With Homebrew: brew install python" >&2
    exit 1
fi

"$python" -m venv .venv
.venv/bin/python -m pip install --quiet --disable-pip-version-check -r requirements.txt
if [ ! -f .env ]; then
    (umask 077 && cp .env.example .env)
fi
chmod 600 .env

echo "Setup is done. Start the dashboard with: ./run.sh"
