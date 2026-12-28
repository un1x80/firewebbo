#!/bin/bash
# Firewebbo con un firewall di prova. Utente: demo, password: demo-firewebbo-prova. Ctrl+C chiude tutto.
cd "$(dirname "$0")/.."; rm -rf demo/lavoro
[ -x .venv/bin/gunicorn ] || { python3 -m venv .venv; .venv/bin/pip install -q -r requirements.txt; }
. demo/prepara.sh || exit 1
trap 'kill $(cat demo/lavoro/rete.pid) 2>/dev/null' EXIT
.venv/bin/python - <<'PY'
from werkzeug.security import generate_password_hash
from firewebbo import crea_app, db
with crea_app().app_context():
    db.scrivi("INSERT INTO utenti (nome, password, ruolo) VALUES ('demo', ?, 'amministratore')", generate_password_hash("demo-firewebbo-prova"))
    db.scrivi("INSERT INTO firewall (nome, host) VALUES ('Prova', 'demo.locale')")
PY
echo "http://${FIREWEBBO_INDIRIZZO:-127.0.0.1:8090}  utente demo, password demo-firewebbo-prova"
./avvia.sh
