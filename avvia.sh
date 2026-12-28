#!/bin/bash
# Avvio di Firewebbo.   ./avvia.sh          interfaccia su http://127.0.0.1:8090
#                       ./avvia.sh utente   crea un utente o ne cambia la password
# FIREWEBBO_INDIRIZZO=127.0.0.1:8090   FIREWEBBO_DATI=./dati   FIREWEBBO_HTTPS=1 se davanti c'è un proxy https
# FIREWEBBO_PROXY=172.18.0.0/16   da dove arriva il proxy, se non è su questo PC
set -e
cd "$(dirname "$0")"
if [ ! -x .venv/bin/gunicorn ]; then python3 -m venv .venv; .venv/bin/pip install -q -r requirements.txt; fi
umask 077
if [ "$1" = utente ]; then exec .venv/bin/flask --app firewebbo:crea_app utente; fi
exec .venv/bin/gunicorn --workers 2 --threads 4 --timeout 90 --bind "${FIREWEBBO_INDIRIZZO:-127.0.0.1:8090}" 'firewebbo:crea_app()'
