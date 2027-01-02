"""Lingue dell'interfaccia. I testi nel codice sono in italiano e fanno da chiave: lingue/en.json dice come si scrivono in inglese.

Una lingua nuova è un file in più, lingue/<sigla>.json, con gli stessi testi: tests/test_lingue.py dice quali mancano.
Un testo senza traduzione resta in italiano. {nome} è un valore che va lasciato com'è; <b> e <code> restano dove servono.
"""
import json
import os
import time
from pathlib import Path

from flask import g, has_request_context, request, session
from markupsafe import Markup

CARTELLA = Path(__file__).parent / "lingue"
TESTI = {"it": {}, **{f.stem: json.loads(f.read_text(encoding="utf-8")) for f in sorted(CARTELLA.glob("*.json"))}}
NOMI = {s: t.get("lingua", s) for s, t in TESTI.items()} | {"it": "Italiano"}

# Quelli che usa pagina.js
NELLA_PAGINA = ("Un momento…", "Togli log", "Aggiungi log", "Scrivi il nome, per esempio Italia", "Togli", "Scegli un paese dall'elenco",
                "{p1} regole", "{n} di {tutte} regole", "Copiato", "Premi Ctrl+C", "adesso", "In corso…", "Finito", "Finito con un errore", "Fermato", "Fermato: il risultato era troppo lungo",
                "Fermato: tempo massimo raggiunto",                "Il firewall non risponde.", "Passaggio", "Indirizzo", "Persi", "Mandati", "Ultimo", "Medio", "Migliore", "Peggiore", "Risposte", "Velocità",
                "Media", "Interfaccia", "Stato", "Protocollo", "Da", "A", "Byte", "Niente da mostrare.", "nessuna risposta",
                "Aperta", "Chiusa: il computer c'è, ma rifiuta", "Nessuna risposta: filtrata o spento", "Non raggiungibile", "{g}g {h}h")


def scelta():
    """Quella scelta dall'utente, poi quella del browser. Un browser in una lingua che non c'è vede l'inglese."""
    if not has_request_context():                          # comandi da terminale: la lingua del sistema
        s = (os.environ.get("LC_ALL") or os.environ.get("LANG") or "C")[:2].lower()
        return s if s in TESTI else "it" if s in ("c", "c.", "po") else "en"
    if "lingua" not in g:
        utente = g.get("utente")
        for s in (utente["lingua"] if utente else "", session.get("lingua")):
            if s in TESTI:
                g.lingua = s
                break
        else:
            g.lingua = request.accept_languages.best_match(list(TESTI), "en") if request.accept_languages else "it"
    return g.lingua


def T(testo, **valori):
    """Il testo nella lingua di chi guarda. I valori si mettono dopo, così una traduzione può spostarli."""
    testo = TESTI[scelta()].get(testo, testo)
    return testo.format(**valori) if valori else testo


def N(testo):
    """Segna un testo da tradurre quando si mostra: qui resta in italiano (registro delle operazioni, errori, elenchi)."""
    return testo


def html(testo, **valori):
    """Come T, nei modelli: _('...'). L'apostrofo resta com'è, il resto si protegge."""
    testo = Markup(str(T(str(testo))).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&#34;"))
    return testo.format(**valori) if valori else testo


def html_ricco(testo, **valori):
    """Per i testi che contengono <b> o <code>: vengono solo dai nostri file, i valori si proteggono."""
    testo = Markup(T(testo))
    return testo.format(**valori) if valori else testo


def data(t):
    return time.strftime("%d/%m/%Y %H:%M" if scelta() == "it" else "%Y-%m-%d %H:%M", time.localtime(t))


def numero(n):
    return f"{n:,}".replace(",", "." if scelta() == "it" else ",")
