#!/bin/bash
set -euo pipefail

if [[ -f .env ]]; then
    set -a
    source .env
    set +a
fi

exec gunicorn -k eventlet -w 1 -b "${BIND_HOST:-127.0.0.1}:${PORT:-5000}" server:app
