"""Database SQLite: utenti, firewall collegati e registro delle operazioni.

Le regole non stanno qui: si leggono sempre dal firewall, così menù e web vedono le stesse cose.
"""
import sqlite3
import time

from flask import current_app, g, has_request_context, request

SCHEMA = """
CREATE TABLE IF NOT EXISTS utenti (
    id INTEGER PRIMARY KEY, nome TEXT NOT NULL UNIQUE, password TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS firewall (
    id INTEGER PRIMARY KEY, nome TEXT NOT NULL UNIQUE, host TEXT NOT NULL, porta INTEGER NOT NULL DEFAULT 22,
    da_applicare INTEGER NOT NULL DEFAULT 0,  -- file cambiati da qui e non ancora confermati
    prova_fino INTEGER NOT NULL DEFAULT 0);   -- quando tornano da sole le regole di prima
CREATE TABLE IF NOT EXISTS registro (
    id INTEGER PRIMARY KEY, quando INTEGER NOT NULL, utente TEXT NOT NULL, firewall TEXT NOT NULL,
    azione TEXT NOT NULL, dettaglio TEXT NOT NULL, riuscita INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sessioni (          -- accessi aperti: gettone è l'impronta di quello nel cookie
    id INTEGER PRIMARY KEY AUTOINCREMENT, gettone TEXT NOT NULL UNIQUE, utente INTEGER NOT NULL, creata INTEGER NOT NULL, vista INTEGER NOT NULL,
    indirizzo TEXT NOT NULL, programma TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS recupero (utente INTEGER NOT NULL, codice TEXT NOT NULL);   -- impronte dei codici di recupero
CREATE TABLE IF NOT EXISTS permessi (          -- chi ha il ruolo "alcuni": su quali firewall, e con quale ruolo
    utente INTEGER NOT NULL, firewall INTEGER NOT NULL, ruolo TEXT NOT NULL, PRIMARY KEY (utente, firewall));
CREATE TABLE IF NOT EXISTS impostazioni (nome TEXT PRIMARY KEY, valore TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS accessi_falliti (quando INTEGER NOT NULL, indirizzo TEXT NOT NULL);
"""


def apri(percorso):
    con = sqlite3.connect(percorso, timeout=10)
    con.row_factory = sqlite3.Row
    return con


def crea(percorso):
    con = apri(percorso)
    con.execute("PRAGMA journal_mode=WAL")
    con.executescript(SCHEMA)
    # colonne arrivate dopo: indirizzo di BlueView, id del firewall in BlueView, chiave condivisa (accesso senza password)
    # e indirizzo di Firewebbo con cui BlueView ha dato il consenso (vuoto: chiave messa a mano)
    for col in ("blueview", "blueview_id", "blueview_chiave", "blueview_origine"):
        try:
            con.execute(f"ALTER TABLE firewall ADD COLUMN {col} TEXT NOT NULL DEFAULT ''")
        except sqlite3.OperationalError as e:
            if "duplicate column" not in str(e):
                raise
    try:
        con.execute("ALTER TABLE utenti ADD COLUMN lingua TEXT NOT NULL DEFAULT ''")      # vuota: quella del browser
    except sqlite3.OperationalError as e:
        if "duplicate column" not in str(e):
            raise
    try:
        con.execute("ALTER TABLE registro ADD COLUMN indirizzo TEXT NOT NULL DEFAULT ''")
    except sqlite3.OperationalError as e:
        if "duplicate column" not in str(e):
            raise
    # attivo: può entrare; cambia: deve scegliere la sua password; entrato: ultimo accesso
    for col in ("attivo INTEGER NOT NULL DEFAULT 1", "cambia INTEGER NOT NULL DEFAULT 0", "entrato INTEGER NOT NULL DEFAULT 0",
                # secondo fattore: il segreto, quello in attesa del primo codice, e l'ultimo passo usato
                "totp TEXT NOT NULL DEFAULT ''", "totp_nuovo TEXT NOT NULL DEFAULT ''", "totp_passo INTEGER NOT NULL DEFAULT 0"):
        try:
            con.execute(f"ALTER TABLE utenti ADD COLUMN {col}")
        except sqlite3.OperationalError as e:
            if "duplicate column" not in str(e):
                raise
    con.commit()
    # Prima dei ruoli tutti potevano tutto: chi c'era già resta amministratore. Le due cose insieme, o nessuna
    con.execute("BEGIN IMMEDIATE")
    if "ruolo" not in [c["name"] for c in con.execute("PRAGMA table_info(utenti)")]:
        con.execute("ALTER TABLE utenti ADD COLUMN ruolo TEXT NOT NULL DEFAULT 'lettura'")
        con.execute("UPDATE utenti SET ruolo='amministratore'")
    con.commit()
    con.close()


def db():
    if "db" not in g:
        g.db = apri(current_app.config["DATABASE"])
    return g.db


def chiudi(_errore=None):
    con = g.pop("db", None)
    if con is not None:
        con.close()


def righe(sql, *valori):
    return db().execute(sql, valori).fetchall()


def riga(sql, *valori):
    return db().execute(sql, valori).fetchone()


def scrivi(sql, *valori):
    with db() as con:
        return con.execute(sql, valori).lastrowid


def registra(utente, firewall, azione, dettaglio="", riuscita=True):
    scrivi("INSERT INTO registro (quando, utente, firewall, azione, dettaglio, riuscita, indirizzo) VALUES (?,?,?,?,?,?,?)",
           int(time.time()), utente, firewall, azione, dettaglio, int(riuscita), (request.remote_addr or "") if has_request_context() else "")
