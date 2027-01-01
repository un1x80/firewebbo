"""Firewebbo: interfaccia web per Firewallo, da tenere fuori dal firewall."""
import base64
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
from urllib.parse import parse_qs, quote, urlencode, urlsplit
from concurrent.futures import ThreadPoolExecutor
from functools import wraps
from pathlib import Path

from flask import Flask, Response, abort, g, jsonify, redirect, render_template, request, session, url_for
from flask.sessions import SecureCookieSessionInterface
from werkzeug.security import check_password_hash, generate_password_hash

from flask import flash as _flash

from . import db, firewall, lingua, qr, regole, strumenti, utenti
from .firewall import ErroreFirewall, Firewall, NonRaggiungibile
from .lingua import N, T

SECONDI_PROVA = 60
ATTESA_LUNGA = 240  # Suricata riprova tutte le firme: con l'IPS acceso ci mette anche più di un minuto
PERIODI_IPS = {k: v for k, v in regole.PERIODI.items() if k != "1m"}      # Suricata: avvisi e siti bloccati
MASSIMO = 64 * 1024  # file modificabili e backup: viaggiano come argomento di un comando
ATTESA_CODICE = 300  # secondi per scrivere il codice dopo la password
PASSWORD_FINTA = generate_password_hash(secrets.token_hex())


def flash(testo, tipo, **valori):
    """Un avviso, nella lingua di chi guarda: si scrive in italiano, con {nome} al posto dei valori."""
    _flash(str(T(testo, **valori)), tipo)


def prepara_cartella(cartella):
    """Database, chiave SSH e chiave delle sessioni stanno tutti qui, leggibili solo da chi avvia Firewebbo."""
    cartella.mkdir(mode=0o700, parents=True, exist_ok=True)
    cartella.chmod(0o700)
    segreto = cartella / "segreto"
    if not segreto.exists():
        # Con più processi gunicorn ne vince uno solo
        prova = cartella / f"segreto.{os.getpid()}"
        prova.touch(mode=0o600)
        prova.write_text(secrets.token_hex(32))
        try:
            os.link(prova, segreto)
        except FileExistsError:
            pass
        prova.unlink()
    db.crea(cartella / "firewebbo.db")
    firewall.crea_chiave(cartella)
    return segreto.read_text()


# http(s)://nome-o-ip[:porta][/pagina]: finisce nella Content-Security-Policy, quindi niente spazi, virgole o punti e virgola
BLUEVIEW = re.compile(r"(https?://(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(?::[0-9]{1,5})?)(?:/[A-Za-z0-9/_.%#?&=~-]*)?")
BLUEVIEW_ID = re.compile(r"[A-Za-z0-9_-]{1,32}")      # id del firewall in firewalls.json di BlueView
BLUEVIEW_CHIAVE = re.compile(r"[A-Za-z0-9_-]{32,128}")
CONSENSO = 600                                        # secondi per premere Consenti in BlueView


def biglietto_blueview(chiave, fw_id, utente, lingua="it", durata=60, origine="", blocca=True):
    """Biglietto per entrare in BlueView senza password (JWT HS256, protocollo /embed di BlueView): vale una volta,
    per 60 secondi, solo per questo firewall e in sola lettura. Con l'origine di Firewebbo, BlueView può proporre
    blocchi (messaggio blueview:block alla pagina): la regola la scrive Firewebbo, dopo la conferma di chi la guarda."""
    def b64(b):
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    adesso = int(time.time())
    testa = b64(json.dumps({"alg": "HS256", "typ": "JWT", "kid": fw_id}, separators=(",", ":")).encode())
    corpo = b64(json.dumps({"fw": fw_id, "iat": adesso, "exp": adesso + durata, "jti": secrets.token_hex(12),
                            "u": utente, "app": "Firewebbo", "lang": lingua,
                            **({"origin": origine, "actions": ["block"] if blocca else []} if origine else {})}, separators=(",", ":")).encode())
    firma = hmac.new(chiave.encode(), f"{testa}.{corpo}".encode(), "sha256").digest()
    return f"{testa}.{corpo}.{b64(firma)}"


class Sessioni(SecureCookieSessionInterface):
    """Le letture continue di traffico e strumenti non riscrivono il cookie: terrebbero aperto l'accesso per sempre, e una risposta
    arrivata tardi rimetterebbe la sessione di prima (messaggi e moduli appena salvati andrebbero persi)."""
    def should_set_cookie(self, app, session):
        return request.endpoint not in utenti.CONTINUE and super().should_set_cookie(app, session)


def crea_app(cartella=None):
    app = Flask(__name__)
    app.session_interface = Sessioni()
    cartella = Path(cartella or os.environ.get("FIREWEBBO_DATI", "dati")).resolve()
    app.config.update(
        SECRET_KEY=prepara_cartella(cartella), CARTELLA=cartella, DATABASE=cartella / "firewebbo.db",
        SESSION_COOKIE_NAME="firewebbo", SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_SECURE=os.environ.get("FIREWEBBO_HTTPS") == "1",
        PERMANENT_SESSION_LIFETIME=utenti.MASSIMO, MAX_CONTENT_LENGTH=256 * 1024)
    # Con https davanti c'è un proxy: di solito su questo PC, se no FIREWEBBO_PROXY dice da quali indirizzi arriva
    proxy = os.environ.get("FIREWEBBO_PROXY", "127.0.0.1 ::1" if os.environ.get("FIREWEBBO_HTTPS") == "1" else "").replace(",", " ").split()
    if proxy:
        app.wsgi_app = utenti.DietroProxy(app.wsgi_app, proxy)
    app.teardown_appcontext(db.chiudi)
    app.jinja_env.filters["quando"] = lingua.data
    app.jinja_env.filters["migliaia"] = lingua.numero
    app.jinja_env.filters["paesi"] = regole.paesi
    app.jinja_env.filters["eccezioni"] = regole.eccezioni
    app.jinja_env.globals.update(ZONE=regole.ZONE, NOMI=regole.NOMI, MESSAGGI_REGOLA=regole.MESSAGGI_REGOLA, AZIONI=regole.AZIONI, OVUNQUE=regole.OVUNQUE, separa=regole.separa,
                                 _=lingua.html, _h=lingua.html_ricco, LINGUA=lingua.scelta, LINGUE=lingua.NOMI,
                                 TESTI_JS=lambda: {t: T(t) for t in lingua.NELLA_PAGINA})

    def visibili():
        """I firewall di chi guarda: gli altri per lui non esistono."""
        if "visibili" not in g:
            g.visibili = utenti.firewall_di(g.utente) if g.get("utente") else []
        return g.visibili

    def il_firewall(numero):
        return next((f for f in visibili() if f["id"] == numero), None) or abort(404)

    def puo(pagina, posta=False, azione=None, fw=None):
        """Chi guarda può aprire questa pagina, o mandarle un modulo, sul firewall fw o su quello scelto? Nei modelli serve a non mostrare
        quello che non può fare."""
        if not g.get("utente"):
            return False
        fw = fw or attuale()
        if utenti.di_tutto(pagina, azione):
            ruolo = g.utente["ruolo"]
        elif fw:
            ruolo = fw["mio_ruolo"]
        else:                                      # nessun firewall da vedere: restano il proprio account e le pagine vuote
            ruolo = "lettura" if g.utente["ruolo"] == utenti.ALCUNI else g.utente["ruolo"]
        return utenti.basta(ruolo, utenti.serve(pagina, posta, azione))

    def apribile(indirizzo):
        """Come puo, da un indirizzo già scritto."""
        pagina, argomenti = app.url_map.bind("").match(urlsplit(indirizzo).path)
        return puo(pagina, azione=argomenti.get("azione"))

    app.jinja_env.globals.update(puo=puo, apribile=apribile, RUOLI=utenti.RUOLI, COSA_PUO=utenti.COSA_PUO, ALCUNI=utenti.ALCUNI)
    app.jinja_env.filters["programma"] = utenti.programma

    # ---------- accesso ----------
    @app.before_request
    def controlli():
        g.utente = None
        if request.endpoint == "static":
            return None
        if session.get("gettone"):
            g.utente = utenti.di_chi(session["gettone"], conta=request.endpoint not in utenti.CONTINUE)
        if request.method == "POST":
            atteso, dato = session.get("csrf", ""), request.form.get("csrf", "")
            if not atteso or not hmac.compare_digest(atteso.encode(), dato.encode()):
                abort(400)
        if request.endpoint is None or request.endpoint in utenti.SENZA_ACCESSO:
            return None if g.utente or request.endpoint else redirect(url_for("entra"))
        if g.utente is None:
            return redirect(url_for("entra"))
        # Una password data da un amministratore serve solo a sceglierne una propria
        # Se invece è sua ma debole, può anche attivare il secondo fattore
        if g.utente["cambia"] and request.endpoint not in ("account", "esci", *(("secondo", "secondo_azione") if g.utente["cambia"] == utenti.CORTA else ())):
            return redirect(url_for("account"))
        if not g.utente["cambia"] and not g.utente["totp"] and request.endpoint not in ("secondo", "secondo_azione", "esci") and utenti.obbligatorio():
            return redirect(url_for("secondo"))
        di = request.view_args or {}
        fw = il_firewall(di["numero"]) if request.endpoint in utenti.NELL_INDIRIZZO else None
        if not puo(request.endpoint, request.method == "POST", di.get("azione"), fw):
            abort(403)
        return None

    @app.context_processor
    def comuni():
        session.setdefault("csrf", secrets.token_hex(16))
        fw = attuale()
        return {"csrf": session["csrf"], "utente": g.get("utente"), "firewall_tutti": visibili(), "fw": fw,
                "ruolo": fw["mio_ruolo"] if fw else g.utente["ruolo"] if g.get("utente") else "", "adesso": int(time.time())}

    @app.after_request
    def intestazioni(r):
        r.headers["Content-Security-Policy"] = ("default-src 'self'; img-src 'self' data:; object-src 'none'; "
                                                "frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
        if g.get("cornice"):
            r.headers["Content-Security-Policy"] += f"; frame-src {g.cornice}"
        r.headers["X-Content-Type-Options"] = "nosniff"
        r.headers["Referrer-Policy"] = "no-referrer"
        if request.endpoint != "static":
            r.headers["Cache-Control"] = "no-store"
        return r

    @app.route("/entra", methods=["GET", "POST"])
    def entra():
        if g.utente:
            return redirect(url_for("panoramica"))
        if request.method == "POST":
            segnato, nome = utenti.tentativo(utenti.rete(request.remote_addr)), request.form.get("nome", "")
            if segnato is None:
                rifiutato(None, N("troppi tentativi"))
                flash("Troppi tentativi: riprova tra qualche minuto.", "male")
                return render_template("entra.html"), 429
            trovato = db.riga("SELECT * FROM utenti WHERE nome=?", nome)
            # Il controllo si fa anche se il nome non esiste: il tempo di risposta non lo rivela
            giusta = check_password_hash(trovato["password"] if trovato else PASSWORD_FINTA,
                                         request.form.get("password", ""))
            if trovato and giusta and trovato["attivo"]:
                utenti.giusto(segnato)
                if not trovato["totp"]:
                    # Qui la password si conosce: se è debole per stare da sola, la prima cosa da fare è cambiarla
                    if not trovato["cambia"] and utenti.debole(request.form["password"], nome, utenti.minima(trovato)):
                        db.scrivi("UPDATE utenti SET cambia=? WHERE id=?", utenti.CORTA, trovato["id"])
                    return accesso(trovato)
                # Non è ancora un accesso: dice solo che la password è giusta, e quale. Se intanto cambia non vale più
                session["meta"] = {"id": trovato["id"], "password": utenti.impronta(trovato["password"]), "scade": int(time.time()) + ATTESA_CODICE}
                return redirect(url_for("entra_codice"))
            rifiutato(trovato, N("password sbagliata") if trovato and trovato["attivo"] else N("utente disattivato") if trovato else N("nome sconosciuto"))
            flash("Nome o password sbagliati.", "male")
        return render_template("entra.html", vuoto=not db.righe("SELECT 1 FROM utenti LIMIT 1"),
                               crea_utente="./docker.sh user" if os.environ.get("FIREWEBBO_CONTAINER") else "./avvia.sh utente")

    def rifiutato(u, perche):
        """Il nome solo se esiste: chi sbaglia casella ci scrive la password, e finirebbe nel registro."""
        # Con troppi tentativi una riga basta: se no chi insiste riempie il registro
        if perche != "troppi tentativi" or not db.riga("SELECT 1 FROM registro WHERE azione='Accesso rifiutato' AND dettaglio=? AND indirizzo=? AND quando>?",
                                                       perche, request.remote_addr or "", int(time.time()) - utenti.FINESTRA):
            db.registra(u["nome"] if u else "—", "", "Accesso rifiutato", perche, False)

    def accesso(u, come=N("con la password")):
        db.registra(u["nome"], "", "Entrato", come)
        chiesta = session.get("lingua")            # scelta poco fa in questa pagina: diventa la sua
        session.clear()
        if chiesta:
            db.scrivi("UPDATE utenti SET lingua=? WHERE id=?", chiesta, u["id"])
        session["gettone"] = utenti.apri(u["id"], request.remote_addr, request.user_agent.string)
        session.permanent = True
        return redirect(url_for("panoramica"))

    @app.route("/entra/codice", methods=["GET", "POST"])
    def entra_codice():
        meta = session.get("meta") or {}
        u = db.riga("SELECT * FROM utenti WHERE id=? AND attivo=1 AND totp<>''", meta.get("id", 0))
        if g.utente or not u or meta["scade"] < time.time() or meta["password"] != utenti.impronta(u["password"]):
            session.pop("meta", None)
            return redirect(url_for("entra"))
        if request.method == "POST":
            # Anche per utente: chi ha la password non può provare i codici da tanti indirizzi
            segnato = utenti.tentativo(utenti.rete(request.remote_addr), f"codice:{u['id']}")
            if segnato is None:
                rifiutato(u, N("troppi tentativi"))
                flash("Troppi tentativi: riprova tra qualche minuto.", "male")
                return render_template("codice.html"), 429
            if utenti.verifica(u, request.form.get("codice", "")):
                utenti.giusto(segnato)
                return accesso(u, N("con il secondo fattore") if re.fullmatch(r"[\d\s-]+", request.form["codice"]) else N("con un codice di recupero"))
            rifiutato(u, N("password giusta, codice sbagliato"))
            flash("Codice sbagliato o già usato. Aspetta il prossimo, e controlla che l'ora del telefono sia giusta.", "male")
        return render_template("codice.html")

    @app.post("/lingua")
    def cambia_lingua():
        nuova = request.form.get("lingua")
        if nuova not in lingua.TESTI:
            abort(400)
        session["lingua"] = nuova
        if g.utente:
            db.scrivi("UPDATE utenti SET lingua=? WHERE id=?", nuova, g.utente["id"])
        # Si torna alla pagina di prima; il browser non dice quale era (Referrer-Policy)
        return redirect(url_for("panoramica" if g.utente else "entra"))

    @app.post("/esci")
    def esci():
        db.scrivi("DELETE FROM sessioni WHERE id=?", g.utente["sessione"])
        db.registra(g.utente["nome"], "", "Uscito")
        session.clear()
        return redirect(url_for("entra"))

    # ---------- firewall scelto ----------
    def attuale():
        if not g.get("utente"):
            return None
        if "fw" not in g:
            g.fw = next((f for f in visibili() if f["id"] == session.get("firewall")), None) or next(iter(visibili()), None)
        return g.fw

    def collega(fw):
        return Firewall(fw["host"], fw["porta"], cartella)

    def serve_firewall(vista):
        @wraps(vista)
        def dentro(*a, **k):
            if attuale() is None:
                return redirect(url_for("firewall_collegati"))
            return vista(*a, **k)
        return dentro

    def leggi(forse=None, **comandi):
        """Stato e altre letture insieme, in parallelo. Se il firewall non risponde la pagina si apre lo stesso, senza dati.
        forse: comandi che un Firewallo vecchio può non avere; se mancano restano None, senza messaggi."""
        comandi.update(forse or {})
        fw = collega(attuale())
        with ThreadPoolExecutor(4) as insieme:
            stato = insieme.submit(fw.esegui, "status")
            altri = {nome: insieme.submit(fw.esegui, *c) for nome, c in comandi.items()}
            dati = {"stato": None, "errore": None, **dict.fromkeys(comandi)}
            try:
                dati["stato"] = stato.result()
                for nome, risposta in altri.items():
                    try:
                        dati[nome] = risposta.result()
                    except NonRaggiungibile:
                        raise
                    except ErroreFirewall:
                        if nome not in (forse or {}):
                            raise
            except NonRaggiungibile as e:
                dati.update({"stato": None, "errore": str(e), **dict.fromkeys(comandi)})
            except ErroreFirewall as e:
                flash(str(e), "male")
        dati["zone"] = {z["zone"]: regole.zona(z) for z in dati["list"]["zones"]} if dati.get("list") else {}
        return dati

    def agisci(azione, dettaglio, *comando, attesa=45):
        """Esegue un comando che cambia qualcosa e lo scrive nel registro, riuscito o no."""
        fw = attuale()
        try:
            risposta = collega(fw).esegui(*comando, attesa=attesa)
        except ErroreFirewall as e:
            db.registra(g.utente["nome"], fw["nome"], azione, f"{dettaglio} — {e}".strip(" —"), False)
            flash(str(e), "male")
            return None
        db.registra(g.utente["nome"], fw["nome"], azione, dettaglio)
        return risposta

    def indietro():
        """Torna alla pagina di partenza, solo se è una delle nostre."""
        dove = request.form.get("torna", "")
        if dove.startswith("regole/") and dove[7:] in ZONE_VALIDE:
            return redirect(url_for("regole_zona", zona=dove[7:]))
        if dove == "regole":
            return redirect(url_for("regole_inizio"))
        return redirect(url_for(dove if dove in ("nat", "dpi", "dos", "icmp", "ips", "rete", "rotte", "sdwan") else "panoramica"))

    def cambia(azione, dettaglio, *comando, fatto=None, attesa=45):
        """Come agisci, per i comandi che scrivono nei file: la modifica va poi applicata."""
        risposta = agisci(azione, dettaglio, *comando, attesa=attesa)
        if risposta:
            db.scrivi("UPDATE firewall SET da_applicare=1 WHERE id=?", attuale()["id"])
            if fatto is not False:                     # False: lo dice il comando dopo
                flash(fatto or "Modifica scritta. Non è ancora attiva: premi Applica.", "bene")
        return risposta

    def campi(*nomi):
        return {n: request.form.get(n, "").strip() for n in nomi}

    def con_parole(comando, f, *coppie):
        """Aggiunge al comando le parti facoltative compilate: ("from", "da") -> from <valore>."""
        for parola, campo in coppie:
            if f[campo]:
                comando += [parola, f[campo]]
        return comando

    GEO = {"geo": ["geo"], "paesi": ["geo", "countries"]}
    # Per scegliere IPS e linea dentro la regola: se questi JSON non hanno "rules" quel Firewallo non lo sa ancora fare
    SCELTE_REGOLA = {**GEO, "ips": ["ips"], "sdwan": ["sdwan"], "profili": ["sdwan", "profile"],
                     "icmp": ["icmp", "wan2fw"]}

    def con_paesi(f, *lati):
        """Se per un lato si sono scelti dei paesi vanno al posto dell'indirizzo: geo:IT,FR oppure geo:!IT."""
        for lato in lati:
            modo = request.form.get(f"{lato}_modo")
            if modo not in ("solo", "tranne"):
                continue
            codici = list(dict.fromkeys(re.split(r"[\s,]+", request.form.get(f"{lato}_paesi", "")[:200].upper().strip(" ,"))))
            f[lato] = f"geo:{'!' if modo == 'tranne' else ''}{','.join(codici)}"
            if not regole.PAESI.fullmatch(f[lato]):
                flash("Scegli da 1 a 20 paesi, con la sigla di due lettere: per esempio IT, FR.", "male")
                return False
        return True

    ZONE_VALIDE = {f"{a}2{b}" for a in regole.ZONE for b in regole.ZONE}

    # ---------- pagine ----------
    @app.get("/")
    @serve_firewall
    def panoramica():
        ultime = db.righe("SELECT * FROM registro WHERE firewall=? ORDER BY id DESC LIMIT 5", attuale()["nome"])
        d = leggi(list=["list"], conf=["conf"], log=["logs", "1h", "DROP"])
        return render_template("panoramica.html", pagina="panoramica", d=d, ultime=ultime,
                               schede=regole.schede(d["conf"]) if d["conf"] else [], conteggi=regole.conteggi(d["zone"]),
                               scartati=regole.scartati(d["log"]["text"]) if d["log"] else [])

    @app.get("/traffico/<int:numero>")
    def traffico_live(numero):
        """Contatori delle interfacce per il Centro di controllo. Il firewall è nell'indirizzo: in un'altra scheda se ne può scegliere un altro."""
        fw = il_firewall(numero)
        try:
            interfacce, quando = firewall.contatori(fw["host"])
        except NonRaggiungibile:
            return jsonify(ok=False)
        return jsonify(ok=True, t=quando, interfacce=interfacce)

    @app.get("/traffico/regola")
    @serve_firewall
    def traffico_regola():
        """Regola già compilata che apre node_exporter solo a questo computer."""
        session["modulo"] = {"proto": "tcp", "porta": str(firewall.PORTA_CONTATORI), "da": firewall.mio_indirizzo(attuale()["host"]),
                             "nome": "traffico interfacce", "azione": "accept", "n": ""}
        return redirect(url_for("regola_nuova", da="lan", a="fw"))

    @app.get("/regole")
    @serve_firewall
    def regole_inizio():
        d = leggi(list=["list"], attive=["ruleset"])
        if d["attive"]:
            regole.conta(d["zone"], d["attive"]["text"])
        return render_template("regole.html", pagina="regole", d=d, righe=regole.tabella(d["zone"]))

    @app.get("/regole/<zona>")
    @serve_firewall
    def regole_zona(zona):
        if zona not in ZONE_VALIDE:
            abort(404)
        da, a = regole.separa(zona)
        return redirect(url_for("regole_inizio", da=da, a=a))

    def scritto_prima(n=""):
        """Quello che si era scritto in un modulo appena rifiutato dal firewall."""
        scritto = session.pop("modulo", {})
        return scritto if scritto.get("n", "") == n else {}

    @app.get("/regole/nuova")
    @serve_firewall
    def regola_nuova():
        da, a = request.args.get("da", "lan"), request.args.get("a", "wan")
        if f"{da}2{a}" not in ZONE_VALIDE:
            abort(404)
        # Anche già compilata da un link: un avviso può proporre la regola che serve
        proposta = {k: request.args[k] for k in ("nome", "proto", "messaggio", "famiglia", "azione", "cima") if k in request.args}
        return render_template("regola.html", pagina="regole", d=leggi(SCELTE_REGOLA), da=da, a=a, cambio=None, semplice=True,
                               libera=request.args.get("come") == "testo", modulo=scritto_prima() or proposta)

    @app.get("/regole/<zona>/<int:n>")
    @serve_firewall
    def regola_modifica(zona, n):
        if zona not in ZONE_VALIDE:
            abort(404)
        d, scritto = leggi(SCELTE_REGOLA, list=["list", zona]), scritto_prima(str(n))
        r = next((r for r in d["zone"].get(zona, {"regole": []})["regole"] if r["n"] == n and r["tipo"] == "rule"), None)
        if r is None:
            if d["stato"]:
                flash("Questa regola non c'è più.", "male")
            return redirect(url_for("regole_inizio"))
        campi_regola = regole.modulo(r)
        if campi_regola and campi_regola["messaggio"] not in ("", "ping") and d["stato"] and not d["icmp"]:
            campi_regola = None                        # quel Firewallo non saprebbe riscriverla
        libera = campi_regola is None or ("testo" in scritto if scritto else request.args.get("come") == "testo")
        da, a = regole.separa(zona)
        return render_template("regola.html", pagina="regole", d=d, da=da, a=a, cambio=r, semplice=campi_regola is not None,
                               libera=libera, modulo=scritto or ({"testo": r["testo"]} if libera else campi_regola))

    def righe_di_log(periodo, cerca, buona):
        """Le righe di log con quel testo, dalla più recente; None se non si possono cercare. E se forse ce ne sono altre."""
        cerca = cerca.lstrip("-")                      # per firewallo-ctl sarebbe un'opzione
        if not cerca or "$" in cerca:
            return None, False
        try:
            righe = collega(attuale()).esegui("logs", periodo, cerca)["text"].splitlines()
        except ErroreFirewall as e:
            flash(str(e), "male")
            return None, False
        return [v for v in map(regole.voce_log, reversed(righe)) if buona(v)], len(righe) >= 500

    @app.get("/regole/<zona>/<int:n>/traffico")
    @app.get("/regole/<zona>/porte/traffico", defaults={"n": 0})
    @serve_firewall
    def regola_traffico(zona, n):
        """Cosa ha accettato o scartato una regola: il contatore di nft e, se scrive nei log, le singole connessioni. n=0: porte aperte."""
        periodo = request.args.get("periodo", "1d")
        if zona not in ZONE_VALIDE or periodo not in regole.PERIODI:
            abort(404)
        d = leggi(list=["list", zona], attive=["ruleset"])
        if not d["zone"] or not d["attive"]:
            return render_template("traffico.html", pagina="regole", d=d, r=None, zona=zona)
        z = regole.conta(d["zone"], d["attive"]["text"])[zona]
        r = next((r for r in z["regole"] if r["n"] == n and r["tipo"] == "rule"), None)
        if n and r is None:
            flash("Questa regola non c'è più.", "male")
            return redirect(url_for("regole_inizio"))
        # Nel log il testo della regola è attaccato a "IN=": così "tv" non prende anche "tv 2"
        cerca = (r["prefisso"] and r["prefisso"] + "IN=") if n else f" {zona} : IN="
        voci, troppe = righe_di_log(periodo, cerca, lambda v: regole.corrisponde(r, v) if n else v["motivo"].startswith("ACCEPTED "))
        return render_template("traffico.html", pagina="regole", d=d, r=r, z=z, zona=zona, n=n, voci=voci, troppe=troppe, periodo=periodo,
                               PERIODI=regole.PERIODI, scarta=bool(r) and r["azione"] in ("drop", "reject"),
                               origini=regole.primi(voci or [], "SRC"), destinazioni=regole.primi(voci or [], "DST"))

    def zona_scelta(zona):
        """Dall'indirizzo della pagina, o per una regola nuova dalle due zone scelte nel modulo."""
        zona = zona or f"{request.form.get('zona_da')}2{request.form.get('zona_a')}"
        return zona if zona in ZONE_VALIDE else abort(404)

    @app.post("/regole/aggiungi")
    @app.post("/regole/<zona>/aggiungi")
    @serve_firewall
    def aggiungi(zona=None):
        zona = zona_scelta(zona)
        f = campi("proto", "porta", "da", "a", "sorgente", "nome", "azione", "log", "n", "cima", "ips", "linea", "solo", "famiglia", "messaggio")
        f["messaggio"] = (f["messaggio"] or "ping") if f["proto"] == "icmp" else ""
        if f["proto"] not in regole.PROTOCOLLI or f["messaggio"] and f["messaggio"] not in regole.MESSAGGI_REGOLA:
            abort(400)
        if not con_paesi(f, "da", "a"):
            return riapri_regola(zona, f)
        try:
            righe = regole.da_scrivere(f, zona, f["proto"] == "icmp" and ha_icmp())
        except ErroreFirewall as e:
            flash(str(e), "male")
            return riapri_regola(zona, f)
        except regole.ErroreModulo as e:
            flash(e.args[0], "male", **e.valori)
            return riapri_regola(zona, f)
        prima, *dopo = righe
        if not dopo:
            return scrivi_regola(zona, f, prima[1])
        # Una regola IPv4 e una IPv6: la seconda va subito sotto la prima
        fatta = scrivi_regola(zona, f, prima[1], fatto=N("Regola IPv4 scritta."), numero=True)
        if not isinstance(fatta, int):
            return fatta
        for campi_regola, parole in dopo:
            campi_regola = {**campi_regola, "n": ""}
            nuova = scrivi_regola(zona, campi_regola, parole, fatto=N("Regola IPv6 scritta. Non sono ancora attive: premi Applica."), numero=True)
            if not isinstance(nuova, int):
                flash("La regola IPv4 è scritta, quella IPv6 no: qui c'è solo quella che manca.", "male")
                return nuova
            if f["n"] and nuova > fatta + 1:
                agisci("Regola spostata", f"{zona}: {nuova} → {fatta + 1}", "move", zona, nuova, fatta + 1)
        return redirect(url_for("regole_inizio", _anchor=f"r-{zona}-{fatta}"))

    def ha_icmp():
        """Questo Firewallo sa scrivere le regole per tipo di messaggio ICMP?"""
        try:
            return bool(collega(attuale()).esegui("icmp", "wan2fw"))
        except ErroreFirewall as e:
            if "unknown command" in str(e):
                return False
            raise

    def riapri_regola(zona, f):
        session["modulo"] = f  # non si riscrive tutto da capo
        if f["n"]:
            return redirect(url_for("regola_modifica", zona=zona, n=int(f["n"])))
        da, a = regole.separa(zona)
        return redirect(url_for("regola_nuova", da=da, a=a, come="testo" if "testo" in f else None))

    def scrivi_regola(zona, f, parole, fatto=None, numero=False):
        """Aggiunge la regola, o con f["n"] la mette al posto di quella. Dice dove andare, o con numero=True che numero ha se è riuscita."""
        detto = fatto and T(fatto)
        if f["n"]:
            if not (n := ancora(lambda r: r["zones"][0]["rules"], ["list", zona])):
                return redirect(url_for("regole_inizio"))
            fatto = cambia("Regola modificata", f"{zona} {n}: {' '.join(parole)}", "edit", zona, n, *parole, fatto=detto)
        else:
            fatto = cambia("Regola aggiunta", f"{zona}: {' '.join(parole)}", "add", zona, *parole, fatto=detto)
        if fatto and fatto.get("note") and not g.get("nota_icmp"):
            g.nota_icmp = True                         # una volta, anche se le regole sono due
            tipo = "ping" if f["messaggio"] == "any" else f["messaggio"]
            valori = {"cosa": T(regole.MESSAGGI_REGOLA[tipo]), **dict(zip(("da", "a"), (regole.NOMI[z] for z in regole.separa(zona))))}
            if tipo in ("redirect", "other"):          # di serie sembrano già decisi dalle regole, ma vengono scartati prima
                flash("Per ora questa regola non conta: da {da} a {a} «{cosa}» viene scartato prima delle regole. Per cambiarlo, sul firewall: {comando}",
                      "medio", comando=f"firewallo-ctl icmp set {zona} {tipo} rules", **valori)
            else:
                flash("Per ora questa regola non conta: da {da} a {a} «{cosa}» non è deciso dalle regole. Per cambiarlo, in Ping e ICMP scegli «Decidono le regole».", "medio", **valori)
        if fatto and not f["n"] and request.form.get("cima") and str(fatto.get("n", "1")).isdigit() and int(fatto["n"]) > 1:
            # in cima alla catena: nft usa la prima regola che corrisponde (blocchi proposti da BlueView)
            if agisci("Regola spostata in cima", f"{zona}: {fatto['n']} → 1", "move", zona, int(fatto["n"]), 1):
                fatto["n"] = 1
        if fatto and numero and str(f["n"] or fatto.get("n", "")).isdigit():
            return int(f["n"] or fatto["n"])
        if fatto:
            return redirect(url_for("regole_inizio", _anchor=f"r-{zona}-{f['n'] or fatto.get('n', '')}"))
        return riapri_regola(zona, f)

    @app.post("/regole/<zona>/togli")
    @serve_firewall
    def togli(zona):
        if zona not in ZONE_VALIDE:
            abort(404)
        togli_numero(zona, lambda r: r["zones"][0]["rules"], ["list", zona], ["del", zona])
        return alla_tabella()

    def alla_tabella(ancora_a=None):
        """Torna alla tabella con i filtri che c'erano."""
        filtri = parse_qs(request.form.get("filtri", "")[:300].lstrip("?"))
        return redirect(url_for("regole_inizio", _anchor=ancora_a, **{k: filtri[k][0] for k in ("da", "a", "azione", "ip", "cerca") if k in filtri}))

    def sposta_numero(dove, prendi, elenco, comando):
        """Sposta la regola al posto di un'altra: il numero nuovo se ci è riuscito."""
        posto = request.form.get("posto", type=int)
        n = ancora(prendi, elenco) if posto else None
        if n and cambia("Regola spostata", f"{dove}: {n} → {posto}: {request.form['prima']}", *comando, n, posto,
                        fatto="Ordine cambiato. Non è ancora attivo: premi Applica."):
            return posto
        return n

    @app.post("/regole/<zona>/sposta")
    @serve_firewall
    def sposta(zona):
        if zona not in ZONE_VALIDE:
            abort(404)
        n = sposta_numero(zona, lambda r: r["zones"][0]["rules"], ["list", zona], ["move", zona])
        return alla_tabella(f"r-{zona}-{n}" if n else None)

    def ancora(prendi, elenco, cambiate=N("Intanto le regole sono cambiate: non ho toccato niente. Controlla e riprova.")):
        """Il numero della regola mandata dal modulo, se è ancora quella: i numeri cambiano se intanto qualcuno ha toccato il file."""
        n, prima = request.form.get("n", type=int), request.form.get("prima", "")
        try:
            ora = {r["n"]: r["text"] for r in prendi(collega(attuale()).esegui(*elenco))}
        except ErroreFirewall as e:
            flash(str(e), "male")
            return None
        if n is None or ora.get(n) != prima:
            flash(cambiate, "male")
            return None
        return n

    def togli_numero(dove, prendi, elenco, comando):
        if n := ancora(prendi, elenco):
            cambia("Regola tolta", f"{dove}: {request.form['prima']}", *comando, n,
                   fatto="Regola tolta dal file. Resta attiva finché non premi Applica.")

    @app.post("/regole/libera")
    @app.post("/regole/<zona>/libera")
    @serve_firewall
    def regola_libera(zona=None):
        zona = zona_scelta(zona)
        f = {"testo": " ".join(request.form.get("testo", "").split())[:1000], "n": request.form.get("n", ""), "cima": request.form.get("cima", "")}
        return scrivi_regola(zona, f, ["rule", f["testo"]])

    @app.route("/regole/<zona>/porte", methods=["GET", "POST"])
    @serve_firewall
    def porte(zona):
        """TCPPORT e UDPPORT di una zona: si scrive l'elenco com'è, al firewall vanno solo le differenze."""
        if zona not in ZONE_VALIDE:
            abort(404)
        scritto = {}
        d = leggi(list=["list", zona])
        ora = {p: [x for q, x in d["zone"][zona]["porte"] if q == p.upper()] for p in ("tcp", "udp")} if zona in d["zone"] else {}
        com_era = " ".join([*ora.get("tcp", []), "/", *ora.get("udp", [])])
        if request.method == "POST" and ora:
            scritto = campi("tcp", "udp")
            if request.form.get("prima") != com_era:
                flash("Intanto le porte sono cambiate: non ho toccato niente. Controlla e riprova.", "male")
                return redirect(url_for("porte", zona=zona))
            passi = []
            for p in ("tcp", "udp"):
                volute = list(dict.fromkeys(scritto[p].replace(",", " ").replace("-", ":").split()))
                note = [x.replace("-", ":") for x in ora[p]]
                passi += [("add", p, x) for x in volute if x not in note]
                passi += [("del", p, ora[p][i]) for i, x in enumerate(note) if x not in volute]
            fatti = 0
            for verbo, p, x in passi:
                if not agisci("Porta aperta" if verbo == "add" else "Porta chiusa", f"{zona}: {p} {x}", "port", verbo, zona, p, x):
                    break
                fatti += 1
            if fatti:
                db.scrivi("UPDATE firewall SET da_applicare=1 WHERE id=?", attuale()["id"])
                flash("Porte cambiate. Non sono ancora attive: premi Applica.", "bene")
            if fatti == len(passi):
                return redirect(url_for("regole_inizio", _anchor=f"r-{zona}-porte"))
            if fatti:  # il resto è stato rifiutato: si riparte da com'è adesso
                return redirect(url_for("porte", zona=zona))
        return render_template("porte.html", pagina="regole", d=d, scelta=zona, prima=com_era, modulo=scritto)

    # ---------- nat ----------
    @app.get("/nat")
    @serve_firewall
    def nat():
        d, automatiche = leggi(nat=["nat"], conf=["conf"], attive=["ruleset"]), {}
        elenco = [regole.leggi_nat(r) for r in d["nat"]["rules"]] if d["nat"] else []
        for x in regole.vicine(elenco):
            x["semplice"] = regole.modulo_nat(x) is not None
            x["zona_da"], x["zona_a"] = regole.zone_nat(x, d["conf"]["conf"]) if d["conf"] else ("", "")
        if d["attive"]:
            automatiche = regole.conta_nat(elenco, d["attive"]["text"])
        return render_template("nat.html", pagina="nat", d=d, elenco=elenco, automatiche=automatiche)

    @app.get("/nat/<int:n>/traffico")
    @app.get("/nat/automatico/traffico", defaults={"n": 0})
    @serve_firewall
    def nat_traffico(n):
        """Come regola_traffico. n=0: il NAT automatico di una rete della LAN (rete=...)."""
        periodo, rete = request.args.get("periodo", "1d"), request.args.get("rete", "")
        if periodo not in regole.PERIODI:
            abort(404)
        d = leggi(nat=["nat"], conf=["conf"], attive=["ruleset"])
        if not d["nat"] or not d["conf"] or not d["attive"]:
            return render_template("traffico.html", pagina="nat", d=d, r=None)
        elenco = [regole.leggi_nat(r) for r in d["nat"]["rules"]]
        automatiche = regole.conta_nat(elenco, d["attive"]["text"])
        if n:
            r = next((r for r in elenco if r["n"] == n and r["tipo"] == "rule"), None)
            if r is None:
                flash("Questa regola non c'è più.", "male")
                return redirect(url_for("nat"))
            semplice, cerca = regole.modulo_nat(r) is not None, r["prefisso"] and r["prefisso"] + "IN="
        else:
            if rete not in d["conf"]["conf"].get("LANRANGE", "").split():
                abort(404)
            r = {"nome": T("Automatico per la LAN {rete}", rete=rete), "attiva": rete in automatiche, "pacchetti": automatiche.get(rete),
                 "log": True, "testo": "", "azione": "", "verso": "uscita"}
            semplice, cerca = False, f"{regole.AUTOMATICA}{rete} ifout "
        voci, troppe = righe_di_log(periodo, cerca, lambda v: not n or regole.corrisponde(r, v))
        return render_template("traffico.html", pagina="nat", d=d, r=r, n=n, nat=True, semplice=semplice, voci=voci, troppe=troppe,
                               periodo=periodo, rete=rete, PERIODI=regole.PERIODI,
                               origini=regole.primi(voci or [], "SRC"), destinazioni=regole.primi(voci or [], "DST"))

    @app.get("/nat/nuova/<tipo>")
    @serve_firewall
    def nat_nuova(tipo):
        if tipo not in ("porta", "uscita"):
            abort(404)
        return render_template("nat_regola.html", pagina="nat", d=leggi(GEO, conf=["conf"]), tipo=tipo, cambio=None, modulo=scritto_prima())

    @app.get("/nat/<int:n>")
    @serve_firewall
    def nat_modifica(n):
        d, scritto = leggi(GEO, nat=["nat"], conf=["conf"]), scritto_prima(str(n))
        r = next((regole.leggi_nat(r) for r in d["nat"]["rules"] if r["n"] == n), None) if d["nat"] else None
        modulo = regole.modulo_nat(r) if r else None
        if modulo is None:
            if d["stato"]:
                flash("Questa regola non c'è più, o si modifica solo nel file.", "male")
            return redirect(url_for("nat"))
        return render_template("nat_regola.html", pagina="nat", d=d, tipo=r["verso"], cambio=r, modulo=scritto or modulo)

    def scrivi_nat(azione, f, parole):
        """Come scrivi_regola. Dice se il firewall ha accettato e dove andare."""
        if f["n"]:
            if not (n := ancora(lambda r: r["rules"], ["nat"])):
                return False, redirect(url_for("nat"))
            fatto = cambia("NAT modificato", f"{n}: {' '.join(parole)}", "nat", "edit", n, *parole)
        else:
            fatto = cambia(azione, " ".join(parole), "nat", *parole)
        return (True, redirect(url_for("nat"))) if fatto else (False, riapri_nat(f))

    def riapri_nat(f):
        session["modulo"] = f
        return redirect(url_for("nat_modifica", n=int(f["n"])) if f["n"] else url_for("nat_nuova", tipo="uscita" if f.get("uscita") else "porta"))

    @app.post("/nat/pubblica")
    @serve_firewall
    def nat_pubblica():
        f = campi("interfaccia", "proto", "porta", "verso", "verso6", "porta_interna", "da", "nome", "log", "apri", "n")
        if not con_paesi(f, "da"):
            return riapri_nat(f)
        # Il NAT è solo per IPv4. In IPv6 la macchina ha già il suo indirizzo pubblico: basta la regola del filtro
        scritto, paesi, regola6 = f, f["da"].startswith("geo:"), None
        try:
            chi = regole.per_famiglia(f["da"])
            if f["verso6"]:
                if "/" in f["verso6"] or set(regole.per_famiglia(f["verso6"])) != {"6"}:
                    raise regole.ErroreModulo(N("Controlla l'indirizzo «{x}»."), x=f["verso6"])
                if f["apri"] not in ("wan2lan", "wan2dmz"):
                    raise regole.ErroreModulo(N("In IPv6 la macchina si apre con una regola: scegli se è nella DMZ o nella LAN."))
                if chi and "6" not in chi:
                    raise regole.ErroreModulo(N("Chi può entrare è scritto solo in IPv4: aggiungi anche il suo indirizzo IPv6, o togli quello della macchina."))
                regola6 = regole.da_scrivere({**dict.fromkeys(("sorgente", "log", "ips", "linea", "solo", "famiglia"), ""), "proto": f["proto"] if f["proto"] == "udp" else "tcp",
                                              "porta": f["porta_interna"] or f["porta"], "da": chi.get("6", f["da"]), "a": f["verso6"], "nome": f["nome"], "azione": "accept"}, f["apri"])[0][1]
            elif not f["verso"]:
                raise regole.ErroreModulo(N("Scrivi l'indirizzo della macchina interna."))
            if f["verso"] and chi and "4" not in chi:
                raise regole.ErroreModulo(N("Chi può entrare è scritto solo in IPv6, ma il NAT è IPv4: aggiungi anche il suo indirizzo IPv4, o togli quello della macchina."))
        except regole.ErroreModulo as e:
            flash(e.args[0], "male", **e.valori)
            return riapri_nat(f)

        def apri6():
            return cambia("Regola aggiunta", f"{f['apri']}: {' '.join(regola6)}", "add", f["apri"], *regola6, fatto=T("Aperta in IPv6 in {zona}.", zona=f["apri"]))
        if not f["verso"]:
            return redirect(url_for("regole_inizio", da="wan", a=f["apri"][4:])) if apri6() else riapri_nat(f)
        f = {**f, "da": f["da"] if paesi else chi.get("4", "")}
        comando = con_parole(["dnat", f["interfaccia"], f["proto"], f["porta"], f["verso"]], f,
                             ("toport", "porta_interna"), ("from", "da"), ("comment", "nome"))
        if f["log"]:
            comando.append("log")
        if f["da"].startswith("geo:") and not f["n"]:
            comando.append("first")                    # vale la prima che corrisponde: dopo una per tutti non servirebbe
        fatto, dopo = scrivi_nat("Porta pubblicata", scritto, comando)
        if fatto and f["apri"] in ("wan2lan", "wan2dmz"):
            # Il filtro vede il pacchetto già tradotto: indirizzo e porta interni
            regola = con_parole(["add", f["apri"], f["proto"], f["porta_interna"] or f["porta"], "to", f["verso"]], f,
                                ("from", "da"), ("comment", "nome"))
            cambia("Regola aggiunta", f"{f['apri']}: {' '.join(regola[2:])}", *regola, fatto=T("Aperta anche in {zona}.", zona=f["apri"]))
            if regola6:
                apri6()
        return dopo

    @app.post("/nat/uscita")
    @serve_firewall
    def nat_uscita():
        f = campi("interfaccia", "da", "nuovo", "proto", "porta", "nome", "log", "n")
        comando = ["snat", f["nuovo"]] if f["nuovo"] else ["masquerade"]
        comando += [f["interfaccia"], f["da"]]
        if f["porta"]:
            comando += [f["proto"], f["porta"]]
        con_parole(comando, f, ("comment", "nome"))
        if f["log"]:
            comando.append("log")
        return scrivi_nat("NAT in uscita aggiunto", {**f, "uscita": True}, comando)[1]

    @app.post("/nat/sposta")
    @serve_firewall
    def nat_sposta():
        n = sposta_numero("nat", lambda r: r["rules"], ["nat"], ["nat", "move"])
        return redirect(url_for("nat", _anchor=f"n-{n}" if n else None))

    @app.post("/nat/togli")
    @serve_firewall
    def nat_togli():
        togli_numero("nat", lambda r: r["rules"], ["nat"], ["nat", "del"])
        return redirect(url_for("nat"))

    # ---------- paesi (GeoIP) ----------
    @app.get("/geo")
    @serve_firewall
    def geo():
        return render_template("geo.html", pagina="geo", d=leggi({"geo": ["geo"]}))

    @app.post("/geo/<azione>")
    @serve_firewall
    def geo_azione(azione):
        if azione == "aggiorna":
            if agisci("Elenchi dei paesi aggiornati", "", "geo", "update", attesa=ATTESA_LUNGA):
                flash("Elenchi aggiornati: valgono da subito.", "bene")
        elif azione in ("accendi", "spegni"):
            acceso = azione == "accendi"
            if agisci("GeoIP acceso" if acceso else "GeoIP spento", "", "geo", "on" if acceso else "off", attesa=ATTESA_LUNGA):
                try:
                    regole_scritte = collega(attuale()).esegui("geo")["rules"]
                except ErroreFirewall:
                    regole_scritte = True
                if regole_scritte:                     # senza regole per paese non cambia niente nel firewall
                    db.scrivi("UPDATE firewall SET da_applicare=1 WHERE id=?", attuale()["id"])
                dopo = N("Le regole per paese cambiano quando premi Applica.") if regole_scritte else N("Ora puoi scegliere i paesi nelle regole e nel NAT.") if acceso else ""
                _flash(f"{T('GeoIP acceso.' if acceso else 'GeoIP spento.')} {T(dopo)}".strip(), "bene")
        else:
            abort(404)
        return redirect(url_for("geo"))

    # ---------- siti e app ----------
    @app.get("/dpi")
    @serve_firewall
    def dpi():
        periodo = request.args.get("periodo")
        periodo = periodo if periodo in PERIODI_IPS else "1d"
        d = leggi({"siti": ["sites"], "colpi": ["sites", "hits", periodo]})
        if d["siti"]:
            return render_template("siti.html", pagina="dpi", d=d, periodo=periodo, PERIODI=PERIODI_IPS)
        if not d["stato"]:
            return render_template("dpi.html", pagina="dpi", d={**d, "dpi": None}, reti=[], modulo={})
        # Firewallo senza le regole sui siti: reti controllate e un elenco di blocchi per tutte
        d = leggi(dpi=["dpi"], conf=["conf"])
        # Le reti a cui valgono i blocchi: l'origine delle regole con un nome, senza quelle che rifiutano solo QUIC
        regole_dpi = [regole.leggi(r) for r in d["dpi"]["traffic"]["rules"]] if d["dpi"] else []
        reti = list(dict.fromkeys(r["da"] or T("tutte le reti IPv4") for r in regole_dpi if r["nome"] in d["dpi"]["names"]))
        return render_template("dpi.html", pagina="dpi", d=d, reti=reti, modulo=session.pop("modulo", {}))

    def modulo_siti(cambio=None):
        """Il modulo di una regola: quello appena mandato e rifiutato, quello scritto nel firewall, o vuoto."""
        d = leggi({"siti": ["sites"]}, conf=["conf"])
        if not d["siti"]:
            return redirect(url_for("dpi"))
        r = next((r for r in d["siti"]["rules"] if r["n"] == cambio and not r.get("error")), None)
        if cambio and not r:
            flash("Questa regola non c'è più, o non si può aprire nel modulo.", "male")
            return redirect(url_for("dpi"))
        modulo = session.pop("modulo", None) or regole.modulo_siti(r, d["siti"]["services"], ", ".join(d["conf"]["conf"].get("LANRANGE", "").split()))
        testo = modulo.get("prima") or (r and r["text"])           # com'era quando si è aperto il modulo la prima volta
        return render_template("siti_regola.html", pagina="dpi", d=d, modulo=modulo, cambio={"n": cambio, "testo": testo} if cambio else None)

    @app.get("/siti/nuova")
    @serve_firewall
    def siti_nuova():
        return modulo_siti()

    @app.get("/siti/<int:n>")
    @serve_firewall
    def siti_modifica(n):
        return modulo_siti(n)

    @app.post("/siti")
    @serve_firewall
    def siti_salva():
        f = campi("nome", "azione", "da", "da_no", "a", "a_no", "proto", "porta", "quic", "accesa", "siti", "n", "prima")
        f["servizi"] = request.form.getlist("servizio")
        comando = regole.comando_siti(f)
        n = None
        if f["n"] and not (n := ancora(lambda r: r["rules"], ["sites"])):
            return redirect(url_for("dpi"))
        comando = ["sites", "edit", n, *comando] if n else ["sites", "add", *comando]
        if cambia("Regola siti e app modificata" if n else "Regola siti e app aggiunta", " ".join(map(str, comando[2:])), *comando):
            return redirect(url_for("dpi"))
        session["modulo"] = f
        return redirect(url_for("siti_modifica", n=int(n)) if n else url_for("siti_nuova"))

    @app.post("/siti/<azione>")
    @serve_firewall
    def siti_azione(azione):
        if azione == "trasforma":
            if cambia("Blocchi di prima trasformati o tolti", "", "sites", "convert", fatto="Fatto. Premi Applica."):
                try:
                    if not collega(attuale()).esegui("sites")["rules"]:
                        flash("Non c'era nessun sito bloccato: le reti controllate sono state tolte e non è nata nessuna regola.", "bene")
                except ErroreFirewall:
                    pass
        elif azione in ("accendi", "spegni", "togli"):
            nome, comando = {"accendi": (N("Regola siti e app accesa"), "on"), "spegni": (N("Regola siti e app spenta"), "off"),
                              "togli": (N("Regola siti e app eliminata"), "del")}[azione]
            if n := ancora(lambda r: r["rules"], ["sites"]):
                cambia(nome, request.form["prima"], "sites", comando, n)
        else:
            abort(404)
        return redirect(url_for("dpi"))

    @app.post("/dpi/<azione>")
    @serve_firewall
    def dpi_azione(azione):
        nome = request.form.get("nome", "").strip()
        if azione == "aggiungi":
            f = campi("nome", "da", "a", "proto", "porta", "quic")
            comando = ["dpi", "add", nome, f["da"], f["a"] or "0.0.0.0/0"]
            if f["proto"] in ("tcp", "udp"):
                comando.append(f["proto"])
            con_parole(comando, f, ("port", "porta"))
            if not f["quic"]:
                comando.append("noquic")
            if not cambia("Traffico mandato a Suricata", " ".join(comando[2:]), *comando):
                session["modulo"] = f
        elif azione == "togli":
            cambia("Traffico non più mandato a Suricata", nome, "dpi", "del", nome)
        elif azione in ("blocca", "sblocca"):
            if agisci("Servizio bloccato" if azione == "blocca" else "Servizio sbloccato", nome,
                      "dpi", "block" if azione == "blocca" else "unblock", nome, attesa=ATTESA_LUNGA):
                flash("{nome} bloccato: vale da subito." if azione == "blocca" else "{nome} sbloccato: vale da subito.", "bene", nome=T(nome))
        else:
            abort(404)
        return redirect(url_for("dpi"))

    # ---------- protezione DoS ----------
    @app.get("/dos")
    @serve_firewall
    def dos():
        periodo = request.args.get("periodo", "1d")
        periodo = periodo if periodo in PERIODI_IPS else "1d"
        fw = collega(attuale())

        def chi():
            # A parte da leggi: se cercare nei log va storto o dura troppo, i limiti si vedono lo stesso
            try:
                return regole.colpi_dos(fw.esegui("dos", "hits", periodo))
            except ErroreFirewall as e:
                return None if "usage:" in str(e) else False          # None: questo Firewallo non ha ancora il comando
        with ThreadPoolExecutor(1) as insieme:
            colpi = insieme.submit(chi)
            d = leggi(dos=["dos"])
            colpi = colpi.result()
        return render_template("dos.html", pagina="dos", d=d, colpi=colpi, periodo=periodo, PERIODI=PERIODI_IPS, righe=regole.limiti_dos(d["dos"]) if d["dos"] else [], scritto=session.pop("modulo", {}))

    @app.post("/dos")
    @serve_firewall
    def dos_salva():
        try:
            ora = regole.limiti_dos(collega(attuale()).esegui("dos"))
        except ErroreFirewall as e:
            flash(str(e), "male")
            return redirect(url_for("dos"))
        nuovi, f = [], {}
        for x in (x for r in ora for x in r["limiti"]):
            k = x["chiave"]
            f[k] = {"acceso": bool(request.form.get(f"acceso-{k}")), **{c: request.form.get(f"{c}-{k}", "").strip()[:12] for c in ("limite", "scorta")}}
            if f[k]["acceso"] and (f[k]["limite"], f[k]["scorta"]) != ((str(x["rate"]), str(x["burst"])) if x["acceso"] else None):
                nuovi.append(f"{k}={f[k]['limite']}" + (f"/{f[k]['scorta']}" if f[k]["scorta"] else ""))
            elif x["acceso"] and not f[k]["acceso"]:
                nuovi.append(f"{k}=off")
        if not nuovi:
            flash("Niente da cambiare.", "bene")
        elif not cambia("Protezione DoS cambiata", " ".join(nuovi), "dos", "set", *nuovi):
            session["modulo"] = f
        return redirect(url_for("dos"))

    # ---------- ping e ICMP ----------
    @app.get("/icmp")
    @serve_firewall
    def icmp():
        tipo = request.args.get("tipo", "ping")
        if tipo not in regole.MESSAGGI_ICMP:
            abort(404)
        d = leggi({"icmp": ["icmp"]})
        return render_template("icmp.html", pagina="icmp", d=d, tipo=tipo, MESSAGGI=regole.MESSAGGI_ICMP, SCELTE=regole.SCELTE_ICMP,
                               zone=regole.tabella_icmp(d["icmp"], tipo) if d["icmp"] else {})

    @app.post("/icmp")
    @serve_firewall
    def icmp_salva():
        tipo = request.form.get("tipo")
        if tipo not in regole.MESSAGGI_ICMP:
            abort(400)
        dove = redirect(url_for("icmp", tipo=tipo))
        try:
            ora = regole.tabella_icmp(collega(attuale()).esegui("icmp"), tipo)
        except ErroreFirewall as e:
            flash(str(e), "male")
            return dove
        nuovi = {}                                     # valore -> zone: un comando per valore
        for (da, a), x in ora.items():
            v = request.form.get(f"{da}2{a}", x["value"])
            if v not in regole.SCELTE_ICMP:
                abort(400)
            # Solo quello che è stato cambiato in questa pagina: il resto può averlo cambiato qualcun altro intanto
            if not x["fixed"] and v not in (x["value"], request.form.get(f"prima-{da}2{a}")):
                nuovi.setdefault("default" if v == x["default"] else v, []).append(f"{da}2{a}")
        if not nuovi:
            flash("Niente da cambiare.", "bene")
        for valore, zone in nuovi.items():
            if not cambia("Ping e ICMP cambiati", f"{tipo} {valore}: {', '.join(zone)}", "icmp", "set", ",".join(zone), tipo, valore,
                          fatto=None if valore == list(nuovi)[-1] else False):
                break
        return dove

    # ---------- IPS ----------
    @app.get("/ips")
    @serve_firewall
    def ips():
        periodo = request.args.get("periodo", "1d")
        if periodo not in ("1h", "1d", "1w"):
            abort(404)
        d = leggi(ips=["ips"], avvisi=["ips", "alerts", periodo])
        return render_template("ips.html", pagina="ips", d=d, periodo=periodo, PERIODI=PERIODI_IPS,
                               MODI=regole.MODI_IPS, da_caricare=bool(d["ips"]) and regole.ips_da_caricare(d["ips"]))

    def ips_fatto(testo):
        """Dopo un cambio: serve Applica solo se le zone scelte non sono quelle che il firewall acceso controlla."""
        try:
            serve = regole.ips_da_caricare(collega(attuale()).esegui("ips"))
        except ErroreFirewall:
            serve = True
        if serve:
            db.scrivi("UPDATE firewall SET da_applicare=1 WHERE id=?", attuale()["id"])
        _flash(testo + (" " + T("Le zone controllate cambiano quando premi Applica.") if serve else ""), "bene")

    @app.post("/ips/<azione>")
    @serve_firewall
    def ips_azione(azione):
        if azione == "modo":
            modo = request.form.get("modo")
            if modo not in regole.MODI_IPS:
                abort(400)
            if agisci("Modo dell'IPS cambiato", regole.MODI_IPS[modo][0], "ips", modo, attesa=ATTESA_LUNGA):
                ips_fatto(f"IPS: {T(regole.MODI_IPS[modo][0]).lower()}.")
        elif azione == "firme":
            if agisci("Firme dell'IPS aggiornate", "", "ips", "update", attesa=ATTESA_LUNGA):
                flash("Firme aggiornate.", "bene")
        elif azione == "zone":
            try:
                prima = set(collega(attuale()).esegui("ips")["zones"])
            except ErroreFirewall as e:
                flash(str(e), "male")
                return redirect(url_for("ips"))
            scelte = set(request.form.getlist("zona"))
            if not scelte <= ZONE_VALIDE - {"fw2fw"}:
                abort(400)
            fatte = [agisci("Zone dell'IPS cambiate", f"{' '.join(zone)}: {come}", "ips", "zone", *zone, come)
                     for zone, come in ((sorted(scelte - prima), "on"), (sorted(prima - scelte), "off")) if zone]
            if not fatte:
                flash("Niente da cambiare.", "bene")
            elif any(fatte):
                ips_fatto(T("Zone salvate."))
        elif azione in ("ignora", "riattiva"):
            sid = request.form.get("sid", "")
            if not re.fullmatch(r"[1-9][0-9]{0,9}", sid):
                abort(400)
            if agisci("Firma ignorata" if azione == "ignora" else "Firma riattivata", sid,
                      "ips", "ignore" if azione == "ignora" else "unignore", sid, attesa=ATTESA_LUNGA):
                flash("Firma {sid} ignorata: vale da subito." if azione == "ignora" else "Firma {sid} di nuovo in uso: vale da subito.", "bene", sid=sid)
        else:
            abort(404)
        return redirect(url_for("ips"))

    # ---------- interfacce e reti ----------
    @app.get("/rete")
    @serve_firewall
    def rete():
        d = leggi(conf=["conf"])
        return render_template("rete.html", pagina="rete", d=d, schede=regole.schede(d["conf"]) if d["conf"] else [])

    @app.post("/rete")
    @serve_firewall
    def rete_salva():
        try:
            conf = collega(attuale()).esegui("conf")["conf"]
        except ErroreFirewall as e:
            flash(str(e), "male")
            return redirect(url_for("rete"))
        nuovi = {k: " ".join(request.form[k].split()) for k in regole.CAMPI_CONF if k in request.form}
        nuovi.update(regole.zone_scelte(conf, request.form))
        scritti = []
        for k, v in nuovi.items():
            if v != " ".join(conf.get(k, "").split()):
                if not agisci("Configurazione cambiata", f'{k}="{v}"', "conf", "set", k, v):
                    break
                scritti.append(k)
        if scritti:
            db.scrivi("UPDATE firewall SET da_applicare=1 WHERE id=?", attuale()["id"])
            flash("Cambiato: {cosa}. Premi Applica per attivare.", "bene", cosa=", ".join(scritti))
        elif "_flashes" not in session:
            flash("Niente da cambiare.", "bene")
        return redirect(url_for("rete"))

    # ---------- rotte statiche ----------
    @app.get("/rotte")
    @serve_firewall
    def rotte():
        d = leggi({"rotte": ["route"]}, conf=["conf"])
        elenco = [{**r, "scritta": regole.testo_rotta(r)} for r in d["rotte"]["routes"]] if d["rotte"] else []
        return render_template("rotte.html", pagina="rotte", d=d, elenco=elenco, modulo=session.pop("modulo", {}))

    @app.post("/rotte/aggiungi")
    @serve_firewall
    def rotta_aggiungi():
        f = campi("rete", "gateway", "interfaccia", "metrica", "nome")
        comando = con_parole(["route", "add", f["rete"]], f, ("via", "gateway"), ("dev", "interfaccia"), ("metric", "metrica"), ("comment", "nome"))
        if not cambia("Rotta aggiunta", " ".join(comando[2:]), *comando):
            session["modulo"] = f
        return redirect(url_for("rotte"))

    @app.post("/rotte/togli")
    @serve_firewall
    def rotta_togli():
        if n := ancora(lambda r: [{"n": x["n"], "text": regole.testo_rotta(x)} for x in r["routes"]], ["route"], cambiate=N("Intanto le rotte sono cambiate: non ho toccato niente. Controlla e riprova.")):
            cambia("Rotta tolta", request.form["prima"], "route", "del", n, fatto="Rotta tolta dal file. Resta attiva finché non premi Applica.")
        return redirect(url_for("rotte"))

    # ---------- SD-WAN ----------
    # Per ogni tipo: il comando, dove sta l'elenco nella risposta, e i nomi delle operazioni
    SDWAN = {"linea": (["sdwan"], "lines", N("Linea internet aggiunta"), N("Linea internet modificata"), N("Linea internet eliminata"), N("Linea internet spostata")),
             "profilo": (["sdwan", "profile"], "profiles", N("Profilo SD-WAN aggiunto"), N("Profilo SD-WAN modificato"), N("Profilo SD-WAN eliminato"), None),
             "regola": (["sdwan", "rule"], "rules", N("Regola SD-WAN aggiunta"), N("Regola SD-WAN modificata"), N("Regola SD-WAN eliminata"), N("Regola SD-WAN spostata"))}
    LEGGI_SDWAN = {"sdwan": ["sdwan"], "profili": ["sdwan", "profile"], "traffico": ["sdwan", "rule"]}

    @app.get("/sdwan")
    @serve_firewall
    def sdwan():
        d = leggi(LEGGI_SDWAN, conf=["conf"])
        elenchi = {nome: regole.elenco_sdwan(d[chi][dove]) if d[chi] else []
                   for nome, chi, dove in (("linee", "sdwan", "lines"), ("profili", "profili", "profiles"), ("regole", "traffico", "rules"))}
        return render_template("sdwan.html", pagina="sdwan", d=d, SCELTE=regole.SCELTE_SDWAN, **elenchi)

    @app.post("/sdwan")
    @serve_firewall
    def sdwan_interruttore():
        come = request.form.get("come")
        if come not in ("failover", "off"):
            abort(400)
        cambia("SD-WAN acceso" if come == "failover" else "SD-WAN spento", "", "sdwan", come)
        return redirect(url_for("sdwan"))

    def modulo_sdwan(tipo, n=None):
        if tipo not in SDWAN:
            abort(404)
        d, scritto = leggi({**LEGGI_SDWAN, **GEO}, conf=["conf"]), scritto_prima(str(n) if n else "")
        chi = {"linea": "sdwan", "profilo": "profili", "regola": "traffico"}[tipo]
        if not d[chi] or not d["sdwan"] or not d["conf"]:
            return redirect(url_for("sdwan"))
        r = None
        if n:
            r = next((x for x in regole.elenco_sdwan(d[chi][SDWAN[tipo][1]]) if x["n"] == n and "error" not in x), None)
            if not r:
                flash("Questa riga non c'è più, o si modifica solo nel file.", "male")
                return redirect(url_for("sdwan"))
        fuori = {"lo", *d["conf"]["conf"].get("WANIF", "").split()}
        modulo = scritto or (regole.modulo_sdwan(r) if r else {})
        interne = [i["name"] for i in d["conf"]["interfaces"] if i["name"] not in fuori]
        if modulo.get("entra") and modulo["entra"] not in (*interne, "lan", "dmz", "vpns"):
            interne.append(modulo["entra"])                 # un'interfaccia che ora non c'è, come wg0
        return render_template("sdwan_modulo.html", pagina="sdwan", d=d, tipo=tipo, modulo=modulo, interne=interne, SCELTE=regole.SCELTE_SDWAN,
                               cambio={"n": n, "testo": scritto.get("prima") or r["testo"]} if r else None,
                               linee=[x["name"] for x in d["sdwan"]["lines"] if "error" not in x],
                               profili=[x["name"] for x in d["profili"]["profiles"] if "error" not in x] if d["profili"] else [])

    @app.get("/sdwan/<tipo>/nuova")
    @serve_firewall
    def sdwan_nuova(tipo):
        return modulo_sdwan(tipo)

    @app.get("/sdwan/<tipo>/<int:n>")
    @serve_firewall
    def sdwan_modifica(tipo, n):
        return modulo_sdwan(tipo, n)

    def ancora_sdwan(tipo):
        """La riga del modulo, se è ancora quella: il nome per linee e profili, il numero per le regole."""
        comando, dove = SDWAN[tipo][:2]
        n = ancora(lambda r: [{"n": x["n"], "text": regole.testo_sdwan(x)} for x in r[dove]], comando,
                   cambiate=N("Intanto l'elenco è cambiato: non ho toccato niente. Controlla e riprova."))
        return n and (n if tipo == "regola" else request.form["prima"].split()[0])

    @app.post("/sdwan/<tipo>")
    @serve_firewall
    def sdwan_salva(tipo):
        if tipo not in SDWAN:
            abort(404)
        f = campi("nome", "nota", "interfaccia", "gateway", "prova", "come", "latenza", "jitter", "persi", "usa", "solo", "entra", "da", "a",
                  "proto", "porte", "dscp", "n", "prima")
        f["linee"] = list(zip(request.form.getlist("linea"), [p.strip() for p in request.form.getlist("peso")]))
        comando, _dove, aggiunta, modificata = SDWAN[tipo][:4]
        chi = None
        if f["n"] and not (chi := ancora_sdwan(tipo)):
            return redirect(url_for("sdwan"))
        if tipo != "regola" or con_paesi(f, "a"):
            if chi and tipo != "regola":
                f["nome"] = chi                             # il nome non si cambia: lo usano profili e regole
            parole = regole.comando_sdwan(tipo, f)
            if cambia(modificata if chi else aggiunta, " ".join(parole), *comando, *(["edit", *([chi] if tipo == "regola" else [])] if chi else ["add"]), *parole):
                return redirect(url_for("sdwan"))
        session["modulo"] = f
        return redirect(url_for("sdwan_modifica", tipo=tipo, n=int(f["n"])) if chi else url_for("sdwan_nuova", tipo=tipo))

    @app.post("/sdwan/<tipo>/<azione>")
    @serve_firewall
    def sdwan_azione(tipo, azione):
        if tipo not in SDWAN or azione not in ("togli", "sposta") or (azione == "sposta" and tipo == "profilo"):
            abort(404)
        comando, tolta, spostata = SDWAN[tipo][0], *SDWAN[tipo][4:]
        posto = request.form.get("posto", type=int)
        if (azione == "togli" or posto) and (chi := ancora_sdwan(tipo)):
            if azione == "togli":
                cambia(tolta, request.form["prima"], *comando, "del", chi)
            else:
                cambia(spostata, f"{request.form['n']} → {posto}: {request.form['prima']}", *comando, "move", chi, posto,
                       fatto="Ordine cambiato. Non è ancora attivo: premi Applica.")
        return redirect(url_for("sdwan"))

    # ---------- file ----------
    @app.get("/file")
    @serve_firewall
    def file_inizio():
        return redirect(url_for("file", nome=request.args.get("nome") or "conf"))

    @app.route("/file/<nome>", methods=["GET", "POST"])
    @serve_firewall
    def file(nome):
        if nome not in regole.FILE and nome not in ZONE_VALIDE:
            abort(404)
        scritto = None
        if request.method == "POST":
            # Il browser manda sempre a capo alla Windows
            scritto = request.form.get("contenuto", "").replace("\r\n", "\n")
            if scritto and not scritto.endswith("\n"):
                scritto += "\n"
            if len(scritto.encode()) > MASSIMO:
                flash("Il file è troppo grande per Firewebbo: al massimo 64 KB.", "male")
            elif agisci("File modificato", nome, "write", nome, request.form.get("md5", ""),
                        base64.b64encode(scritto.encode()).decode()):
                if nome in ("interfaces", "sysctl"):
                    flash("File scritto. Vale dal prossimo riavvio del firewall.", "bene")
                else:
                    db.scrivi("UPDATE firewall SET da_applicare=1 WHERE id=?", attuale()["id"])
                    flash("File scritto. Non è ancora attivo: premi Applica.", "bene")
                return redirect(url_for("file", nome=nome))
        d = leggi(file=["read", nome])
        letto = d["file"] and base64.b64decode(d["file"]["content"]).decode(errors="surrogateescape")
        strano = bool(letto) and any("\udc80" <= c <= "\udcff" for c in letto)
        return render_template("file.html", pagina="file", d=d, nome=nome, FILE=regole.FILE, strano=strano,
                               md5=request.form.get("md5") or (d["file"] or {}).get("md5", ""),
                               contenuto=scritto if scritto is not None else ("" if strano else letto or ""))

    # ---------- log, regole attive ----------
    @app.get("/log")
    @serve_firewall
    def log():
        periodo = request.args.get("periodo", "1h")
        filtro = request.args.get("filtro", "").strip()[:60]
        if periodo not in regole.PERIODI:
            abort(404)
        d = leggi(log=["logs", periodo, *([filtro] if filtro else [])])
        voci = [regole.voce_log(r) for r in reversed(d["log"]["text"].splitlines())] if d["log"] else []
        return render_template("log.html", pagina="log", d=d, voci=voci, periodo=periodo, filtro=filtro,
                               PERIODI=regole.PERIODI, dal_vivo=request.args.get("vivo") == "1")

    @app.get("/attive")
    @serve_firewall
    def attive():
        return render_template("attive.html", pagina="attive", d=leggi(ruleset=["ruleset"], avvio=["last-start"]))

    # ---------- backup ----------
    @app.get("/backup")
    @serve_firewall
    def backup():
        return render_template("backup.html", pagina="backup", d=leggi())

    @app.post("/backup/scarica")
    @serve_firewall
    def backup_scarica():
        r = agisci("Backup scaricato", "", "export")
        if r is None:
            return redirect(url_for("backup"))
        nome = time.strftime("firewallo-conf-%Y%m%d-%H%M%S.tar.gz")
        return Response(base64.b64decode(r["data"]), mimetype="application/gzip",
                        headers={"Content-Disposition": f"attachment; filename={nome}"})

    @app.post("/backup/ripristina")
    @serve_firewall
    def backup_ripristina():
        arrivato = request.files.get("backup")
        dati = arrivato.read() if arrivato else b""
        if not dati:
            flash("Scegli un file di backup.", "male")
        elif len(dati) > MASSIMO:
            flash("Il backup è troppo grande per Firewebbo: ripristinalo dal menù di Firewallo.", "male")
        else:
            cambia("Backup ripristinato", (arrivato.filename or "")[:80], "import", "base64:" + base64.b64encode(dati).decode(), attesa=ATTESA_LUNGA,
                   fatto="Configurazione ripristinata nei file. Non è ancora attiva: premi Applica.")
        return redirect(url_for("backup"))

    # ---------- versioni della configurazione ----------
    # Le fa Firewallo: una a ogni conferma o avvio con file cambiati, le ultime 100. Qui si leggono e si rimettono
    @app.get("/versioni")
    @serve_firewall
    def versioni():
        return render_template("versioni.html", pagina="versioni", d=leggi(versioni=["version"]))

    @app.get("/versioni/<int:n>")
    @serve_firewall
    def versione(n):
        """Cosa è cambiato in una versione, cosa cambierebbe tornandoci (con=oggi) o un suo file com'era."""
        d = leggi(versioni=["version"], file=["version", "show", n])
        questa = prima = differenze = testo = None
        con, nome = request.args.get("con", ""), request.args.get("file", "")
        if d["versioni"] and d["file"]:
            numeri = [v["n"] for v in d["versioni"]["versions"]]
            questa = next((v for v in d["versioni"]["versions"] if v["n"] == n), None)
            prima = max((m for m in numeri if m < n), default=None)
            if nome and nome not in d["file"]["files"]:
                abort(404)
            comando = (["show", n, nome] if nome else ["diff", n] if con == "oggi" else ["diff", prima, n] if prima else None)
            try:
                testo = comando and collega(attuale()).esegui("version", *comando)["text"]
            except ErroreFirewall as e:
                flash(str(e), "male")
            else:
                differenze = regole.differenze(testo or "") if not nome else None
        return render_template("versione.html", pagina="versioni", d=d, n=n, questa=questa, prima=prima, con=con, nome=nome,
                               testo=testo, differenze=differenze)

    @app.post("/versioni/salva")
    @serve_firewall
    def versione_salva():
        # Un trattino all'inizio per firewallo-ctl sarebbe un'opzione
        testo = " ".join(request.form.get("testo", "").split()).lstrip("- ")[:200]
        r = agisci("Versione salvata", testo, "version", "save", *([testo] if testo else []))
        if r:
            flash("Versione {n} salvata.", "bene", n=re.sub(r"\D", "", r["message"]))
        return redirect(url_for("versioni"))

    @app.post("/versioni/<int:n>/ripristina")
    @serve_firewall
    def versione_ripristina(n):
        cambia("Versione ripristinata", n, "version", "restore", n, attesa=ATTESA_LUNGA,
               fatto=T("Rimessi i file della versione {n}; quelli di prima restano tra le versioni. "
                       "Le regole non sono ancora attive: premi Applica.", n=n))
        return redirect(url_for("versioni"))

    @app.post("/ferma/<come>")
    @serve_firewall
    def ferma(come):
        if come not in ("stop", "reset"):
            abort(404)
        if agisci("Firewall fermato", come, come):
            db.scrivi("UPDATE firewall SET prova_fino=0 WHERE id=?", attuale()["id"])
            flash("Il firewall è fermo: tutto il traffico passa.", "male")
        return redirect(url_for("panoramica"))

    # ---------- applica, conferma, annulla, salva ----------
    @app.post("/applica")
    @serve_firewall
    def applica():
        fw = attuale()
        # Prima del comando: se le regole chiudono fuori anche noi, la pagina sa quando il firewall torna
        db.scrivi("UPDATE firewall SET prova_fino=? WHERE id=?", int(time.time()) + SECONDI_PROVA + 5, fw["id"])
        r = agisci("Regole applicate", f"{SECONDI_PROVA} s", "apply", SECONDI_PROVA)
        if r is None:
            db.scrivi("UPDATE firewall SET prova_fino=0 WHERE id=?", fw["id"])
        elif r["skipped"]:
            flash("Regole sbagliate, saltate: {quali}", "male", quali=" · ".join(r["skipped"]))
        return indietro()

    @app.post("/conferma")
    @serve_firewall
    def conferma():
        if agisci("Regole confermate", "", "confirm"):
            db.scrivi("UPDATE firewall SET da_applicare=0, prova_fino=0 WHERE id=?", attuale()["id"])
            if agisci("Regole salvate per il riavvio", "", "save"):
                flash("Regole confermate e salvate: restano anche al riavvio.", "bene")
        return indietro()

    @app.post("/annulla")
    @serve_firewall
    def annulla():
        if agisci("Tornate le regole di prima", "", "rollback"):
            db.scrivi("UPDATE firewall SET da_applicare=1, prova_fino=0 WHERE id=?", attuale()["id"])
            flash("Sono tornate le regole di prima. La modifica è ancora nei file: correggila e applica di nuovo.", "bene")
        return indietro()

    @app.post("/salva")
    @serve_firewall
    def salva():
        if agisci("Regole salvate per il riavvio", "", "save"):
            flash("Le regole attive sono salvate per il riavvio.", "bene")
        return indietro()

    # ---------- strumenti ----------
    # Una prova parte in sottofondo sul firewall e la pagina ne legge il testo a pezzi: la connessione SSH resta libera.
    # Il firewall è nell'indirizzo: se intanto in un'altra scheda se ne sceglie un altro, questa continua con il suo.
    def strumento_di(numero, quale):
        fw = il_firewall(numero)
        if quale not in strumenti.STRUMENTI:
            abort(404)
        return fw

    @app.get("/strumenti")
    @app.get("/strumenti/<quale>")
    @serve_firewall
    def strumenti_pagina(quale="ping"):
        strumento_di(attuale()["id"], quale)
        d = leggi(forse={"tool": ["tool", "list"]}, conf=["conf"])
        ci_sono = {t["name"]: t for t in d["tool"]["tools"]} if d["tool"] else {}
        return render_template("strumenti.html", pagina="strumenti", d=d, quale=quale, s=strumenti.STRUMENTI[quale], strumenti=strumenti.STRUMENTI,
                               ci_sono=ci_sono, scritto=request.args, schede=regole.schede(d["conf"]) if d["conf"] else [])

    @app.post("/strumenti/<int:numero>/<quale>/avvia")
    def strumento_avvia(numero, quale):
        fw = strumento_di(numero, quale)
        try:
            parole = strumenti.comando(quale, request.form)
        except ValueError as e:
            return jsonify(ok=False, errore=T("Controlla il campo «{campo}».", campo=T(str(e))))
        famiglia, trovato = strumenti.famiglia(quale, request.form), ""
        try:
            if famiglia and (scritta := strumenti.versione(parole[1])):
                if scritta != famiglia:
                    return jsonify(ok=False, errore=T("{indirizzo} è un indirizzo IPv{versione}: cambia la versione IP o scegli Automatica.", indirizzo=parole[1], versione=scritta))
            elif famiglia:
                # Gli strumenti del firewall non hanno un'opzione per la versione: si cerca l'indirizzo giusto e si prova quello
                trovato, perche = cerca_indirizzo(fw, parole[1], famiglia)
                if not trovato:
                    return jsonify(ok=False, errore=T(perche, nome=parole[1], versione=famiglia))
                parole[1] = trovato
            prova = collega(fw).esegui("tool", "start", *parole)["id"]
        except ErroreFirewall as e:
            db.registra(g.utente["nome"], fw["nome"], "Strumento avviato", f"{' '.join(parole)} — {e}", False)
            return jsonify(ok=False, errore=T(str(e)))
        db.registra(g.utente["nome"], fw["nome"], "Strumento avviato", " ".join(parole) + (f" ({request.form['host'].strip()})" if trovato else ""))
        return jsonify(ok=True, id=prova, **({"indirizzo": trovato} if trovato else {}))

    def cerca_indirizzo(fw, nome, famiglia):
        """L'indirizzo IPv4 o IPv6 di un nome, chiesto al DNS dal firewall: (indirizzo, "") oppure ("", perché no)."""
        collegato, r = collega(fw), None
        prova = collegato.esegui("tool", "start", "dns", nome, "AAAA" if famiglia == "6" else "A")["id"]
        fine = time.monotonic() + 15
        while time.monotonic() < fine:
            r = collegato.esegui("tool", "read", prova, 0)
            if not r["running"]:
                break
            time.sleep(0.3)
        else:
            collegato.esegui("tool", "stop", prova)
        if r is None or r["running"] or r["exit"]:
            return "", N("Il DNS non ha risposto per {nome}.")
        return strumenti.indirizzo_dns(r["text"], famiglia), N("{nome} non ha un indirizzo IPv{versione}.")

    @app.get("/strumenti/<int:numero>/prova/<prova>")
    def strumento_leggi(numero, prova):
        fw = il_firewall(numero)
        if not strumenti.PROVA.fullmatch(prova):
            abort(404)
        try:
            r = collega(fw).esegui("tool", "read", prova, max(0, request.args.get("da", 0, type=int)))
        except ErroreFirewall as e:
            return jsonify(ok=False, errore=T(str(e)))
        return jsonify(ok=True, **{k: r[k] for k in ("running", "exit", "size", "text", "truncated")})

    @app.post("/strumenti/<int:numero>/prova/<prova>/ferma")
    def strumento_ferma(numero, prova):
        fw = il_firewall(numero)
        if not strumenti.PROVA.fullmatch(prova):
            abort(404)
        try:
            collega(fw).esegui("tool", "stop", prova)
        except ErroreFirewall as e:
            return jsonify(ok=False, errore=T(str(e)))
        return jsonify(ok=True)

    # ---------- registro ----------
    @app.get("/registro")
    def registro():
        """Le operazioni sul firewall scelto, su tutti, oppure accessi e utenti, che non sono di nessun firewall: quelli solo agli amministratori."""
        fw, quali = attuale(), request.args.get("quali", "")
        if quali == "accessi" and puo("utenti"):
            voci = db.righe("SELECT * FROM registro WHERE firewall='' ORDER BY id DESC LIMIT 200")
        elif quali == "tutti" or not fw:
            # Chi vede tutto trova anche i firewall scollegati, gli altri solo i loro
            quali, voci = "tutti", db.righe("SELECT * FROM registro WHERE firewall<>'' AND (? OR firewall IN (SELECT value FROM json_each(?))) ORDER BY id DESC LIMIT 200",
                                            g.utente["ruolo"] != utenti.ALCUNI, json.dumps([f["nome"] for f in visibili()]))
        else:
            quali, voci = "", db.righe("SELECT * FROM registro WHERE firewall=? ORDER BY id DESC LIMIT 200", fw["nome"])
        return render_template("registro.html", pagina="registro", quali=quali, voci=voci)

    # ---------- firewall collegati ----------
    @app.get("/firewall")
    def firewall_collegati():
        return render_template("firewall.html", pagina="firewall", riga_chiave=firewall.riga_autorizzazione(cartella))

    @app.post("/firewall/aggiungi")
    def firewall_aggiungi():
        nome, host = request.form.get("nome", "").strip()[:40], request.form.get("host", "").strip()
        porta = request.form.get("porta", type=int) or 22
        if not nome or not firewall.HOST.fullmatch(host) or not 1 <= porta <= 65535:
            flash("Servono un nome, un indirizzo valido e una porta tra 1 e 65535.", "male")
        elif db.riga("SELECT 1 FROM firewall WHERE nome=?", nome):
            flash("C'è già un firewall con questo nome.", "male")
        else:
            firewall.dimentica_impronta(cartella, host, porta)
            session["firewall"] = db.scrivi("INSERT INTO firewall (nome, host, porta) VALUES (?,?,?)", nome, host, porta)
            db.registra(g.utente["nome"], nome, "Firewall collegato", f"{host}:{porta}")
            flash("{nome} aggiunto. Metti la riga della chiave sul firewall, poi apri il Centro di controllo.", "bene", nome=nome)
        return redirect(url_for("firewall_collegati"))

    @app.post("/firewall/<int:numero>/<azione>")
    def firewall_azione(numero, azione):
        fw = il_firewall(numero)
        if azione == "scegli":
            session["firewall"] = numero
            return redirect(url_for("panoramica"))
        if azione == "togli":
            with db.db() as con:                   # insieme: il prossimo firewall può prendere lo stesso numero
                con.execute("DELETE FROM permessi WHERE firewall=?", (numero,))
                con.execute("DELETE FROM firewall WHERE id=?", (numero,))
            db.registra(g.utente["nome"], fw["nome"], "Firewall scollegato", N("le sue regole non cambiano"))
            return redirect(url_for("firewall_collegati"))
        abort(404)

    # ---------- BlueView ----------
    def mia_origine():
        """L'origine di questa pagina come la vede il browser (dietro un proxy https: FIREWEBBO_HTTPS=1)."""
        return ("https" if os.environ.get("FIREWEBBO_HTTPS") == "1" else request.scheme) + "://" + request.host

    @app.get("/blueview/blocca")
    @serve_firewall
    def blueview_blocca():
        """Proposta di blocco arrivata da BlueView (dalla cornice): si sceglie cosa bloccare e in quale catena, poi si apre
        l'editor della regola di quella catena già compilato, da correggere e salvare. Qui non si scrive niente."""
        p = regole.proposta_blocco(request.args)
        if not p:
            flash("Proposta di blocco non valida.", "male")
            return redirect(url_for("blueview"))
        d = leggi(list=["list"])
        scelte = regole.scelte_blocco(p, set(d["zone"]) or set(ZONE_VALIDE))
        scelta = next((x for x in scelte if x["id"] == request.args.get("scelta")), None)
        if scelta:
            session["modulo"] = {**scelta["modulo"], "n": "", "cima": "1"}
            da, a = regole.separa(scelta["zona"])
            return redirect(url_for("regola_nuova", da=da, a=a, come="testo" if "testo" in scelta["modulo"] else None))
        return render_template("blocca.html", pagina="blueview", d=d, p=p, scelte=scelte)

    @app.route("/blueview", methods=["GET", "POST"])
    def blueview():
        """BlueView in una cornice: resta un programma a parte, con il suo accesso."""
        fw = attuale()
        if not fw:
            return redirect(url_for("firewall_collegati"))
        if request.method == "POST":
            dove = request.form.get("indirizzo", "").strip()[:200]
            bid = request.form.get("blueview_id", "").strip()[:32]
            if dove and not BLUEVIEW.fullmatch(dove):
                flash("Indirizzo non valido: copialo dal browser, per esempio https://blueview.example.it/", "male")
            elif bid and not BLUEVIEW_ID.fullmatch(bid):
                flash("Id non valido: è l'id del firewall in firewalls.json di BlueView (lettere, numeri, - e _)", "male")
            elif bid and not dove.startswith("https://"):
                flash("L'accesso senza password vuole BlueView in https", "male")
            elif bid and (altro := next((f for f in visibili() if f["id"] != fw["id"] and f["blueview_id"] != bid
                                         and variabile(f["blueview_id"]) == variabile(bid)), None)):
                flash(T("«{p1}» e «{p2}» ({p3}) userebbero la stessa chiave: controlla di aver scritto l'id, non il nome.",
                        p1=bid, p2=altro["blueview_id"], p3=altro["nome"]), "male")
            else:
                chiave = fw["blueview_chiave"] if bid and fw["blueview_chiave"] else (secrets.token_urlsafe(32) if bid else "")
                if request.form.get("nuova_chiave") and bid:
                    chiave = secrets.token_urlsafe(32)
                db.scrivi("UPDATE firewall SET blueview=?, blueview_id=?, blueview_chiave=?, blueview_origine='' WHERE id=?",
                          dove, bid if dove else "", chiave if dove else "", fw["id"])
                db.registra(g.utente["nome"], fw["nome"], "Indirizzo di BlueView",
                            (dove + (f" (id {bid})" if bid else "")) if dove else N("tolto"))
            return redirect(url_for("blueview"))
        altrove, sorgente, origine = False, fw["blueview"], ""
        if fw["blueview"]:
            g.cornice = BLUEVIEW.fullmatch(fw["blueview"])[1]
            if fw["blueview_id"] and fw["blueview_chiave"]:
                # accesso senza password: biglietto firmato, nuovo a ogni apertura della pagina
                origine = mia_origine()
                sorgente = g.cornice + "/embed?t=" + biglietto_blueview(fw["blueview_chiave"], fw["blueview_id"], g.utente["nome"],
                                                                        lingua=lingua.scelta(), origine=origine, blocca=puo("blueview_blocca"))
            else:
                # Il browser dà a BlueView il suo cookie solo se ha lo stesso nome e lo stesso protocollo di Firewebbo
                qui, sua = urlsplit(request.host_url), urlsplit(g.cornice)
                altrove = (qui.scheme, qui.hostname) != (sua.scheme, sua.hostname)
        # Di solito BlueView è uno solo: per un firewall nuovo si propone l'indirizzo degli altri
        proposto = fw["blueview"] or next((f["blueview"] for f in visibili() if f["blueview_id"]), "")
        return render_template("blueview.html", pagina="blueview", altrove=altrove, sorgente=sorgente, origine=origine, proposto=proposto,
                               variabile=variabile(fw["blueview_id"]), spostato=bool(fw["blueview_origine"]) and fw["blueview_origine"] != mia_origine())

    def variabile(bid):
        """Il nome della chiave nel file .env di BlueView, quando si collega a mano."""
        return bid.upper().replace("-", "_") + "_EMBED" if bid else ""

    # Collegare BlueView con il suo consenso: collega -> /pair di BlueView -> ritorno -> conferma. La chiave la crea BlueView
    # e torna dopo il # dell'indirizzo, che il browser non manda a nessun server.
    @app.post("/blueview/collega")
    @serve_firewall
    def blueview_collega():
        fw, dove = attuale(), request.form.get("indirizzo", "").strip()[:200]
        if dove and "://" not in dove:
            dove = "https://" + dove
        buono = BLUEVIEW.fullmatch(dove)
        if not buono or not dove.startswith("https://"):
            flash("Indirizzo non valido: serve quello https di BlueView, per esempio https://blueview.example.it/", "male")
            return redirect(url_for("blueview"))
        origine, stato = mia_origine(), secrets.token_urlsafe(24)
        session["abbina"] = {"stato": stato, "firewall": fw["id"], "dove": buono[1], "origine": origine, "scade": int(time.time()) + CONSENSO}
        # Una pagina che va da sola, non un redirect: la Content-Security-Policy (form-action) lo fermerebbe
        return render_template("blueview_vai.html", pagina="blueview", dove=buono[1], vai=buono[1] + "/pair?" + urlencode(
            {"v": 1, "app": "Firewebbo", "origin": origine, "host": fw["host"], "name": fw["nome"],
             "back": origine + url_for("blueview_ritorno"), "state": stato}))

    @app.get("/blueview/ritorno")
    def blueview_ritorno():
        """Si arriva da un altro sito, quindi senza il cookie (SameSite=Strict): niente sessione e niente modelli, che ne
        creerebbero una nuova al posto di quella buona. Lo script toglie i dati dall'indirizzo e va a conferma."""
        return (f'<!doctype html><meta charset="utf-8"><title>Firewebbo</title><body data-poi="{url_for("blueview_conferma")}">'
                f'<script src="{url_for("static", filename="ritorno.js")}"></script>')

    @app.route("/blueview/conferma", methods=["GET", "POST"])
    @serve_firewall
    def blueview_conferma():
        if request.method == "GET":
            return render_template("blueview_conferma.html", pagina="blueview")
        atteso, dati = session.pop("abbina", None), {k: request.form.get(k, "")[:200] for k in ("state", "id", "key", "error")}
        # Il firewall è quello della richiesta: intanto se ne può essere scelto un altro, o avere perso il ruolo
        fw = atteso and next((f for f in visibili() if f["id"] == atteso["firewall"] and puo("blueview_conferma", fw=f)), None)
        if not fw or atteso["scade"] < time.time() or not hmac.compare_digest(atteso["stato"].encode(), dati["state"].encode()):
            flash("Richiesta scaduta o non riconosciuta: premi di nuovo Collega.", "male")
        elif dati["error"]:
            flash("BlueView non ha dato il consenso: non è cambiato niente.", "male")
        elif not BLUEVIEW_ID.fullmatch(dati["id"]) or not BLUEVIEW_CHIAVE.fullmatch(dati["key"]):
            flash("BlueView ha dato una risposta che non capisco.", "male")
        else:
            db.scrivi("UPDATE firewall SET blueview=?, blueview_id=?, blueview_chiave=?, blueview_origine=? WHERE id=?",
                      atteso["dove"] + "/", dati["id"], dati["key"], atteso["origine"], fw["id"])
            db.registra(g.utente["nome"], fw["nome"], "BlueView collegato", f"{atteso['dove']}/ (id {dati['id']})")
            session["firewall"] = fw["id"]
            flash("BlueView collegato.", "bene")
        return redirect(url_for("blueview"))

    # ---------- account ----------
    @app.route("/account", methods=["GET", "POST"])
    def account():
        if request.method == "POST":
            nuova = request.form.get("nuova", "")
            if not sono_io(request.form.get("vecchia", "")):
                pass
            elif perche := utenti.debole(nuova, g.utente["nome"], utenti.minima(g.utente)):
                flash(perche[0], "male", **perche[1])
            elif nuova == request.form.get("vecchia"):
                flash("La password nuova è uguale a quella attuale.", "male")
            elif nuova != request.form.get("ripeti"):
                flash("Le due password nuove sono diverse.", "male")
            else:
                db.scrivi("UPDATE utenti SET password=?, cambia=0 WHERE id=?", generate_password_hash(nuova), g.utente["id"])
                utenti.chiudi_tutte(g.utente["id"], tranne=g.utente["sessione"])
                db.registra(g.utente["nome"], "", "Password cambiata", N("la sua"))
                flash("Password cambiata. Gli altri accessi aperti sono stati chiusi.", "bene")
            return redirect(url_for("account"))
        return render_template("account.html", pagina="account", sessioni=utenti.aperte(g.utente["id"]),
                               recuperi=utenti.recuperi(g.utente["id"]), minima=utenti.minima(g.utente))

    def sono_io(password, codice=None):
        """Chi è già dentro lo dimostra di nuovo, prima di toccare password e secondo fattore. Se no scrive perché."""
        segnato = utenti.tentativo(f"conferma:{g.utente['id']}")
        if segnato is None:
            flash("Troppi tentativi: riprova tra qualche minuto.", "male")
        elif not check_password_hash(g.utente["password"], password):
            flash("La password attuale è sbagliata.", "male")
        elif codice is not None and g.utente["totp"] and not utenti.verifica(g.utente, codice):
            flash("Codice sbagliato o già usato. Aspetta il prossimo, e controlla che l'ora del telefono sia giusta.", "male")
        else:
            utenti.giusto(segnato)
            return True
        return False

    def pagina_secondo(**altro):
        u, disegno = db.riga("SELECT * FROM utenti WHERE id=?", g.utente["id"]), None
        if u["totp_nuovo"] and not altro:
            chi = quote(f"Firewebbo:{u['nome']}@{request.host.rsplit(':', 1)[0]}"[:90])
            disegno = qr.tracciato(f"otpauth://totp/{chi}?secret={u['totp_nuovo']}&issuer=Firewebbo")
        return render_template("secondo.html", pagina="account", u=u, qr=disegno, obbligo=utenti.obbligatorio(),
                               recuperi=utenti.recuperi(u["id"]), quanti=utenti.QUANTI, **altro)

    @app.get("/account/secondo")
    def secondo():
        return pagina_secondo()

    @app.post("/account/secondo/<azione>")
    def secondo_azione(azione):
        io, scritto = g.utente["id"], request.form.get("codice", "")
        if azione == "attiva":
            nuovo, segnato = g.utente["totp_nuovo"], utenti.tentativo(f"conferma:{io}")
            passo = utenti.passo_giusto(nuovo, re.sub(r"\s", "", scritto)) if nuovo and segnato else None
            if segnato is None:
                flash("Troppi tentativi: riprova tra qualche minuto.", "male")
            elif passo is None:
                flash("Codice sbagliato o già usato. Aspetta il prossimo, e controlla che l'ora del telefono sia giusta.", "male")
            else:
                utenti.giusto(segnato)
                db.scrivi("UPDATE utenti SET totp=?, totp_nuovo='', totp_passo=?, cambia=CASE cambia WHEN ? THEN 0 ELSE cambia END WHERE id=?", nuovo, passo, utenti.CORTA, io)
                utenti.chiudi_tutte(io, tranne=g.utente["sessione"])
                db.registra(g.utente["nome"], "", "Secondo fattore attivato", N("il suo"))
                return pagina_secondo(codici=utenti.nuovi_recuperi(io))
        elif azione == "annulla":
            db.scrivi("UPDATE utenti SET totp_nuovo='' WHERE id=?", io)
        elif azione not in ("inizia", "codici", "togli") or (azione == "codici" and not g.utente["totp"]):
            abort(404)
        elif azione == "togli" and utenti.obbligatorio():
            flash("Il secondo fattore è obbligatorio: puoi cambiare telefono, non toglierlo.", "male")
        elif azione == "togli" and len(request.form.get("password", "")) < utenti.MINIMA_SOLA:
            flash("Senza secondo fattore la password deve avere almeno {n} caratteri: prima cambiala.", "male", n=utenti.MINIMA_SOLA)
        elif sono_io(request.form.get("password", ""), scritto):
            if azione == "inizia":
                db.scrivi("UPDATE utenti SET totp_nuovo=? WHERE id=?", utenti.nuovo_segreto(), io)
            elif azione == "codici":
                db.registra(g.utente["nome"], "", "Codici di recupero rifatti", N("i suoi"))
                return pagina_secondo(codici=utenti.nuovi_recuperi(io))
            else:
                utenti.senza_fattore(io)
                db.registra(g.utente["nome"], "", "Secondo fattore tolto", N("il suo"))
                flash("Secondo fattore tolto: adesso per entrare basta la password.", "medio")
                return redirect(url_for("account"))
        return redirect(url_for("secondo"))

    @app.post("/account/sessioni")
    def sessione_chiudi():
        """Chiude un accesso, o tutti gli altri propri. Quelli degli altri utenti solo un amministratore."""
        numero = request.form.get("numero", type=int)
        if numero is None:
            utenti.chiudi_tutte(g.utente["id"], tranne=g.utente["sessione"])
            flash("Gli altri accessi sono chiusi.", "bene")
        else:
            s = db.riga("SELECT * FROM sessioni WHERE id=?", numero)
            if s and s["utente"] != g.utente["id"] and not puo("utenti"):
                abort(403)
            db.scrivi("DELETE FROM sessioni WHERE id=?", numero)
            flash("Accesso chiuso.", "bene")
        return redirect(url_for("utenti" if request.form.get("torna") == "utenti" and puo("utenti") else "account"))

    # ---------- utenti ----------
    def pagina_utenti(**altro):
        return render_template("utenti.html", pagina="utenti", elenco=db.righe("SELECT * FROM utenti ORDER BY nome"),
                               sessioni=utenti.aperte(), obbligo=utenti.obbligatorio(), permessi=utenti.permessi(), **altro)

    def ruolo_scelto():
        """Il ruolo scritto nel modulo, i firewall se sono solo alcuni, e come si scrive nel registro. None se manca qualcosa."""
        ruolo = request.form.get("ruolo", "")
        if ruolo != utenti.ALCUNI:
            return (ruolo, {}, ruolo) if ruolo in utenti.RUOLI else None
        scelti = {f["id"]: r for f in visibili() if (r := request.form.get(f"firewall_{f['id']}")) in utenti.RUOLI}
        return (ruolo, scelti, ", ".join(f"{f['nome']}: {scelti[f['id']]}" for f in visibili() if f["id"] in scelti)) if scelti else None

    @app.get("/utenti", endpoint="utenti")
    def utenti_elenco():
        return pagina_utenti()

    @app.post("/utenti/secondo-fattore")
    def fattore_obbligo():
        tutti = request.form.get("valore") == "tutti"
        if tutti and not g.utente["totp"]:
            flash("Prima attiva il tuo secondo fattore, così sai che funziona.", "male")
            return redirect(url_for("secondo"))
        db.scrivi("INSERT INTO impostazioni VALUES ('secondo_fattore', ?) ON CONFLICT(nome) DO UPDATE SET valore=excluded.valore", "tutti" if tutti else "")
        db.registra(g.utente["nome"], "", "Secondo fattore per tutti", N("obbligatorio") if tutti else N("facoltativo"))
        flash("Il secondo fattore è obbligatorio per tutti." if tutti else "Il secondo fattore è facoltativo.", "bene")
        return redirect(url_for("utenti"))

    @app.post("/utenti/crea")
    def utente_crea():
        nome, scelto = request.form.get("nome", "").strip(), ruolo_scelto()
        if not scelto and request.form.get("ruolo") == utenti.ALCUNI:
            flash("Scegli almeno un firewall e il ruolo su quello.", "male")
            return redirect(url_for("utenti"))
        if not utenti.NOME.fullmatch(nome) or not scelto:
            flash("Servono un ruolo e un nome: lettere, numeri e . _ - @, al massimo 40 caratteri.", "male")
            return redirect(url_for("utenti"))
        provvisoria = secrets.token_urlsafe(12)
        try:
            with db.db() as con:
                numero = con.execute("INSERT INTO utenti (nome, password, ruolo, cambia) VALUES (?,?,?,1)", (nome, generate_password_hash(provvisoria), scelto[0])).lastrowid
                utenti.assegna(con, numero, scelto[1])
        except sqlite3.IntegrityError:
            flash("C'è già un utente con questo nome.", "male")
            return redirect(url_for("utenti"))
        db.registra(g.utente["nome"], "", "Utente creato", f"{nome} ({scelto[2]})")
        # Si mostra qui e basta: in un avviso finirebbe nel cookie, che è firmato ma non cifrato
        return pagina_utenti(nuovo=nome, provvisoria=provvisoria)

    @app.post("/utenti/<int:numero>/<azione>")
    def utente_azione(numero, azione):
        u = db.riga("SELECT * FROM utenti WHERE id=?", numero) or abort(404)
        scelto, provvisoria = ruolo_scelto() if azione == "ruolo" else None, None
        if azione not in ("ruolo", "attiva", "disattiva", "password", "fattore", "scollega", "elimina") or (
                azione == "ruolo" and not scelto and request.form.get("ruolo") != utenti.ALCUNI):
            abort(404)
        if numero == g.utente["id"]:
            flash("Il tuo utente lo può cambiare solo un altro amministratore.", "male")
            return redirect(url_for("utenti"))
        if azione == "ruolo" and not scelto:
            flash("Scegli almeno un firewall e il ruolo su quello.", "male")
            return redirect(url_for("utenti"))
        # Un amministratore attivo deve restare sempre, anche se due si tolgono a vicenda nello stesso momento: lo decide il database
        resta = " AND EXISTS (SELECT 1 FROM utenti WHERE id<>? AND ruolo='amministratore' AND attivo=1)"
        with db.db() as con:
            if azione == "ruolo":
                fatto = con.execute("UPDATE utenti SET ruolo=? WHERE id=?" + resta, (scelto[0], numero, numero)).rowcount
                if fatto:
                    utenti.assegna(con, numero, scelto[1])
            elif azione == "disattiva":
                fatto = con.execute("UPDATE utenti SET attivo=0 WHERE id=?" + resta, (numero, numero)).rowcount
            elif azione == "elimina":
                fatto = con.execute("DELETE FROM utenti WHERE id=?" + resta, (numero, numero)).rowcount
            elif azione == "attiva":
                fatto = con.execute("UPDATE utenti SET attivo=1 WHERE id=?", (numero,)).rowcount
            elif azione == "password":
                provvisoria = secrets.token_urlsafe(12)
                fatto = con.execute("UPDATE utenti SET password=?, cambia=1 WHERE id=?", (generate_password_hash(provvisoria), numero)).rowcount
            else:
                fatto = 1
            if fatto and azione in ("fattore", "elimina"):
                con.execute("UPDATE utenti SET totp='', totp_nuovo='' WHERE id=?", (numero,))
                con.execute("DELETE FROM recupero WHERE utente=?", (numero,))
            if fatto and azione == "elimina":
                utenti.assegna(con, numero, {})
            if fatto and azione in ("disattiva", "elimina", "password", "fattore", "scollega"):
                con.execute("DELETE FROM sessioni WHERE utente=?", (numero,))
        if not fatto:
            flash("Deve restare almeno un amministratore attivo.", "male")
            return redirect(url_for("utenti"))
        fatto = {"ruolo": N("Ruolo cambiato"), "attiva": N("Utente riattivato"), "disattiva": N("Utente disattivato"),
                 "password": N("Password reimpostata"), "scollega": N("Accessi chiusi"), "fattore": N("Secondo fattore tolto"), "elimina": N("Utente eliminato")}[azione]
        db.registra(g.utente["nome"], "", fatto, u["nome"] + (f" ({scelto[2]})" if azione == "ruolo" else ""))
        if provvisoria:
            return pagina_utenti(nuovo=u["nome"], provvisoria=provvisoria)
        flash("{cosa}: {nome}.", "bene", cosa=T(fatto), nome=u["nome"])
        return redirect(url_for("utenti"))

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(413)
    def errore(e):
        testo = {400: N("La pagina era aperta da troppo tempo. Torna indietro, ricaricala e riprova."),
                 403: N("Il tuo ruolo non permette questa operazione: chiedi a un amministratore."),
                 404: N("Questa pagina non esiste."),
                 413: N("Quello che hai mandato è troppo grande.")}[e.code]
        return render_template("errore.html", testo=T(testo), pagina=""), e.code

    # ---------- comandi da terminale ----------
    @app.cli.command("utente")
    def utente():
        """Crea un amministratore, oppure dà una password nuova a un utente, lo riattiva e toglie il secondo fattore: è la via per rientrare."""
        import click
        nome = click.prompt(T("Nome")).strip()
        password = click.prompt(T("Password (almeno {n} caratteri)", n=utenti.MINIMA_SOLA), hide_input=True, confirmation_prompt=True)
        if not utenti.NOME.fullmatch(nome):
            raise click.ClickException(T("Serve un nome: lettere, numeri e . _ - @, al massimo 40 caratteri."))
        if perche := utenti.debole(password, nome, utenti.MINIMA_SOLA):
            raise click.ClickException(T(perche[0], **perche[1]))
        db.scrivi("INSERT INTO utenti (nome, password, ruolo) VALUES (?,?,'amministratore') "
                  "ON CONFLICT(nome) DO UPDATE SET password=excluded.password, attivo=1, cambia=0", nome, generate_password_hash(password))
        numero = db.riga("SELECT id FROM utenti WHERE nome=?", nome)["id"]
        utenti.chiudi_tutte(numero)
        utenti.senza_fattore(numero)
        click.echo(T("Utente {nome} pronto.", nome=nome))

    return app
