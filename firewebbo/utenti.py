"""Chi può fare cosa, e gli accessi aperti.

Tre ruoli, ognuno può quello che può il precedente. Valgono su tutti i firewall, oppure chi ha "alcuni" ne ha uno per ogni firewall
assegnato (tabella permessi) e gli altri non li vede. Una pagina che non è in questi elenchi è degli amministratori di tutto:
se ci si dimentica di aggiungerla, resta chiusa.
"""
import base64
import functools
import hashlib
import hmac
import ipaddress
import re
import secrets
import struct
import time
from pathlib import Path

from . import db
from .lingua import N

RUOLI = {"lettura": N("Sola lettura"), "operatore": N("Operatore"), "amministratore": N("Amministratore")}
COSA_PUO = {"lettura": N("Vede tutto, tranne file e backup. Non cambia niente."),
            "operatore": N("Cambia regole, NAT, protezioni e SD-WAN, e le applica."),
            "amministratore": N("Tutto: anche rete, file, backup, firewall collegati, utenti e fermare il firewall.")}
ALCUNI = "alcuni"                     # nella colonna ruolo di utenti: da solo non dà nessun permesso
LIVELLO = {r: i for i, r in enumerate(RUOLI)}

CONTINUE = {"traffico_live", "misure_live", "strumento_leggi"}      # le pagine le ripetono da sole: non sono attività di chi guarda
SENZA_ACCESSO = {"static", "entra", "entra_codice", "cambia_lingua", "blueview_ritorno"}
LETTURA = {"panoramica", "account", "esci", "sessione_chiudi", "attive", "blueview", "dos", "dpi", "firewall_collegati", "geo", "ips", "log", "secondo", "secondo_azione",
           "nat", "nat_traffico", "registro", "regole_inizio", "regole_zona", "regola_traffico", "rete", "rotte", "sdwan", "traffico_live", "misure_live",
           "versioni", "versione"}
OPERATORE = {"applica", "conferma", "annulla", "salva", "aggiungi", "regola_libera", "regola_nuova", "regola_modifica", "porte", "sposta", "togli",
             "nat_modifica", "nat_nuova", "nat_pubblica", "nat_sposta", "nat_togli", "nat_uscita", "dos_salva", "dpi_azione", "geo_azione",
             "ips_azione", "rotta_aggiungi", "rotta_togli", "sdwan_interruttore", "sdwan_salva", "sdwan_azione", "sdwan_modifica", "sdwan_nuova",
             "strumenti_pagina", "strumento_avvia", "strumento_leggi", "strumento_ferma",
             "siti_salva", "siti_azione", "siti_modifica", "siti_nuova", "versione_salva", "blueview_blocca", "traffico_regola"}
# I file di Firewallo li esegue root: chi li scrive comanda la macchina, non solo le regole
AMMINISTRATORE = {"backup", "backup_scarica", "backup_ripristina", "versione_ripristina", "file_inizio", "file", "ferma", "rete_salva",
                  "blueview_collega", "blueview_conferma"}
# Non sono di un firewall solo: servono amministratori di tutto
DI_TUTTO = {"firewall_aggiungi", "firewall_azione", "utenti", "utente_crea", "utente_azione", "fattore_obbligo"}
# Il firewall è il numero nell'indirizzo, non quello scelto
NELL_INDIRIZZO = {"traffico_live", "misure_live", "strumento_avvia", "strumento_leggi", "strumento_ferma", "firewall_azione"}

FERMO, MASSIMO = 3600, 12 * 3600      # secondi: un accesso si chiude dopo un'ora senza fare niente, e comunque dopo dodici
NOME = re.compile(r"[\w.@-]{1,40}")
MINIMA, MINIMA_SOLA = 10, 15          # caratteri di una password: con il secondo fattore, e quando è l'unica difesa
CORTA = 2                             # utenti.cambia: la password è sua ma troppo debole. 1: gliel'ha data un amministratore


def serve(pagina, posta=False, azione=None):
    """Il ruolo minimo per una pagina, o per mandarle un modulo."""
    if pagina == "firewall_azione" and azione == "scegli":
        return "lettura"
    if pagina == "blueview" and posta:
        return "amministratore"
    return "lettura" if pagina in LETTURA else "operatore" if pagina in OPERATORE else "amministratore"


def di_tutto(pagina, azione=None):
    """Una pagina che riguarda tutti i firewall, o Firewebbo: il ruolo su un firewall non conta."""
    return pagina not in LETTURA | OPERATORE | AMMINISTRATORE and not (pagina == "firewall_azione" and azione == "scegli")


def basta(ruolo, minimo):
    return LIVELLO.get(ruolo, -1) >= LIVELLO[minimo]


def firewall_di(utente):
    """I firewall che un utente può vedere, ognuno con il suo ruolo in "mio_ruolo"."""
    if utente["ruolo"] == ALCUNI:
        return db.righe("SELECT firewall.*, permessi.ruolo AS mio_ruolo FROM firewall JOIN permessi ON permessi.firewall=firewall.id "
                        "WHERE permessi.utente=? ORDER BY nome", utente["id"])
    return db.righe("SELECT *, ? AS mio_ruolo FROM firewall ORDER BY nome", utente["ruolo"])


def permessi():
    """Per ogni utente con "alcuni": {firewall: (nome, ruolo)}."""
    tutti = {}
    for r in db.righe("SELECT permessi.*, nome FROM permessi JOIN firewall ON firewall.id=permessi.firewall ORDER BY nome"):
        tutti.setdefault(r["utente"], {})[r["firewall"]] = (r["nome"], r["ruolo"])
    return tutti


def assegna(con, utente, scelti):
    """Sostituisce i firewall di un utente. Se intanto un firewall è stato scollegato, non resta niente per chi prenderà il suo numero."""
    con.execute("DELETE FROM permessi WHERE utente=?", (utente,))
    con.executemany("INSERT INTO permessi (utente, firewall, ruolo) SELECT ?, id, ? FROM firewall WHERE id=?", [(utente, r, f) for f, r in scelti.items()])


# ---------- password ----------
@functools.cache
def comuni():
    """Le password più usate, in un file: il controllo resta qui, nessuna password esce da questo PC."""
    testo = (Path(__file__).parent / "comuni.txt").read_text(encoding="utf-8")
    return frozenset(r for r in testo.splitlines() if not r.startswith("#"))


def minima(utente):
    return MINIMA if utente and utente["totp"] or obbligatorio() else MINIMA_SOLA


def debole(password, nome, lunga):
    """Perché una password non va bene, None se va bene: (testo, valori)."""
    if len(password) < lunga:
        return N("La password deve avere almeno {n} caratteri."), {"n": lunga}
    p = password.lower()
    lettere = p.strip("0123456789!?.,;:-_+*#@$%&/()= ")          # password123456! resta password
    salti = [(ord(b) - ord(a)) for a, b in zip(p, p[1:])]
    in_fila = sum(x in (0, 1, -1, 9, -9) for x in salti) > len(salti) * 0.7           # 12345678901234, aaaaaaa, abcdefgh
    pezzo = (p + p).find(p, 1)                                  # pippopippopippo: si ripete ogni 5
    nomi = {nome.lower(), "firewebbo", "firewallo"}
    if p in comuni() or lettere in comuni() or lettere in nomi or lettere == "" and len(set(p)) < 8 or len(set(p)) < 5 or in_fila or pezzo <= 8 and pezzo < len(p):
        return N("Questa password è troppo facile da indovinare: scegline una meno comune, per esempio quattro parole a caso."), {}
    return None


# ---------- accessi aperti ----------
# Nel cookie c'è un gettone a caso, nel database solo la sua impronta: chi copia il database non può entrare.
def impronta(gettone):
    return hashlib.sha256(gettone.encode()).hexdigest()


def apri(utente, indirizzo, programma):
    ora, gettone = int(time.time()), secrets.token_urlsafe(32)
    db.scrivi("DELETE FROM sessioni WHERE vista<=? OR creata<=?", ora - FERMO, ora - MASSIMO)
    db.scrivi("INSERT INTO sessioni (gettone, utente, creata, vista, indirizzo, programma) VALUES (?,?,?,?,?,?)",
              impronta(gettone), utente, ora, ora, indirizzo or "", (programma or "")[:300])
    db.scrivi("UPDATE utenti SET entrato=? WHERE id=?", ora, utente)
    return gettone


def di_chi(gettone, conta=True):
    """L'utente di un accesso ancora valido, con il numero dell'accesso in "sessione". conta: vale come attività."""
    ora = int(time.time())
    u = db.riga("SELECT utenti.*, sessioni.id AS sessione, sessioni.vista FROM sessioni JOIN utenti ON utenti.id=sessioni.utente "
                "WHERE gettone=? AND attivo=1 AND vista>? AND creata>?", impronta(gettone), ora - FERMO, ora - MASSIMO)
    if u and conta and u["vista"] < ora - 60:
        db.scrivi("UPDATE sessioni SET vista=? WHERE id=?", ora, u["sessione"])
    return u


def aperte(utente=None):
    ora = int(time.time())
    return db.righe("SELECT sessioni.*, utenti.nome FROM sessioni JOIN utenti ON utenti.id=sessioni.utente WHERE vista>? AND creata>? "
                    "AND (? IS NULL OR utente=?) ORDER BY vista DESC", ora - FERMO, ora - MASSIMO, utente, utente)


def chiudi_tutte(utente, tranne=0):
    db.scrivi("DELETE FROM sessioni WHERE utente=? AND id<>?", utente, tranne)


def programma(testo):
    """Firefox, Linux: quanto basta per riconoscere un proprio accesso."""
    trova = lambda elenco: next((nome for segno, nome in elenco if segno in testo), "")
    browser = trova((("Edg", "Edge"), ("OPR", "Opera"), ("Firefox", "Firefox"), ("Chrome", "Chrome"), ("Safari", "Safari")))
    sistema = trova((("Windows", "Windows"), ("Android", "Android"), ("iPhone", "iPhone"), ("iPad", "iPad"), ("Mac OS", "macOS"), ("Linux", "Linux")))
    return ", ".join(x for x in (browser, sistema) if x) or testo[:40] or "—"


# ---------- secondo fattore ----------
# Codici di 6 cifre che cambiano ogni 30 secondi (TOTP, RFC 6238), come li fanno tutte le app. Il segreto è in chiaro nel database:
# serve per controllare il codice, e lì accanto c'è già la chiave SSH del firewall.
PASSO = 30
QUANTI = 10                           # codici di recupero
TENTATIVI, FINESTRA = 5, 300          # sbagli permessi in tanti secondi


def codice(segreto, passo):
    h = hmac.new(base64.b32decode(segreto), struct.pack(">Q", passo), "sha1").digest()
    i = h[-1] & 15
    return f"{(int.from_bytes(h[i:i + 4], 'big') & 0x7FFFFFFF) % 1000000:06d}"


def passo_giusto(segreto, scritto):
    """Il passo a cui appartiene il codice, None se è sbagliato. Vale anche quello prima e quello dopo: gli orologi non sono precisi."""
    ora, trovato = int(time.time()) // PASSO, None
    for p in (ora - 1, ora, ora + 1):
        if hmac.compare_digest(codice(segreto, p).encode(), scritto.encode()):
            trovato = p
    return trovato


def verifica(utente, scritto):
    """Un codice dell'app o uno di recupero. Ognuno vale una volta: lo decide il database, anche con due richieste insieme."""
    scritto = re.sub(r"[\s-]", "", scritto).upper()
    with db.db() as con:
        if re.fullmatch(r"[0-9]{6}", scritto):
            p = passo_giusto(utente["totp"], scritto) if utente["totp"] else None
            return p is not None and con.execute("UPDATE utenti SET totp_passo=? WHERE id=? AND totp=? AND totp_passo<?",
                                                 (p, utente["id"], utente["totp"], p)).rowcount == 1
        return con.execute("DELETE FROM recupero WHERE utente=? AND codice=?", (utente["id"], impronta(scritto))).rowcount == 1


def nuovo_segreto():
    return base64.b32encode(secrets.token_bytes(20)).decode()


def nuovi_recuperi(utente):
    """Crea i codici di recupero al posto di quelli di prima. Si vedono solo adesso: nel database va l'impronta."""
    alfabeto = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"      # senza I, O, 0 e 1, che si confondono
    codici = ["-".join("".join(secrets.choice(alfabeto) for _ in range(4)) for _ in range(3)) for _ in range(QUANTI)]
    with db.db() as con:
        con.execute("DELETE FROM recupero WHERE utente=?", (utente,))
        con.executemany("INSERT INTO recupero (utente, codice) VALUES (?,?)", [(utente, impronta(c.replace("-", ""))) for c in codici])
    return codici


def recuperi(utente):
    return db.riga("SELECT count(*) AS n FROM recupero WHERE utente=?", utente)["n"]


def senza_fattore(utente):
    with db.db() as con:
        con.execute("UPDATE utenti SET totp='', totp_nuovo='' WHERE id=?", (utente,))
        con.execute("DELETE FROM recupero WHERE utente=?", (utente,))


def obbligatorio():
    return bool(db.riga("SELECT 1 FROM impostazioni WHERE nome='secondo_fattore' AND valore='tutti'"))


def rete(indirizzo):
    """Per contare i tentativi: in IPv6 chi attacca ha un'intera /64, e cambierebbe indirizzo ogni volta."""
    try:
        ip = ipaddress.ip_address(indirizzo)
    except ValueError:
        return indirizzo or ""
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return str(ip) if ip.version == 4 else str(ipaddress.ip_network((ip, 64), strict=False))


class DietroProxy:
    """Dietro un proxy tutti avrebbero il suo indirizzo: quello vero sta in X-Forwarded-For. Chiunque può scriverlo, quindi vale solo
    se la richiesta arriva da un proxy dichiarato, e si prende l'ultimo indirizzo che non è un proxy: quelli prima può averli inventati chi chiama."""
    def __init__(self, dentro, proxy):
        self.dentro, self.proxy = dentro, [ipaddress.ip_network(p, strict=False) for p in proxy]

    def fidato(self, ip):
        ip = getattr(ip, "ipv4_mapped", None) or ip
        return any(ip.version == p.version and ip in p for p in self.proxy)

    def __call__(self, ambiente, inizia):
        try:
            ip = ipaddress.ip_address(ambiente.get("REMOTE_ADDR", ""))
            for altro in reversed(ambiente.get("HTTP_X_FORWARDED_FOR", "").split(",")):
                if not self.fidato(ip):
                    break
                ip = ipaddress.ip_address(altro.strip())
            ambiente["REMOTE_ADDR"] = str(ip)
        except ValueError:                # manca, o non è un indirizzo: resta l'ultimo buono
            if "ip" in locals():
                ambiente["REMOTE_ADDR"] = str(ip)
        return self.dentro(ambiente, inizia)


def tentativo(*chi):
    """Segna un tentativo prima di controllarlo, così molti insieme non passano. None se sono troppi; se era giusto va tolto con giusto()."""
    ora = int(time.time())
    db.scrivi("DELETE FROM accessi_falliti WHERE quando<?", ora - FINESTRA)
    righe = [db.scrivi("INSERT INTO accessi_falliti VALUES (?,?)", ora, c) for c in chi]
    if any(db.riga("SELECT count(*) AS n FROM accessi_falliti WHERE indirizzo=?", c)["n"] > TENTATIVI for c in chi):
        giusto(righe)                 # chi è già fermo non allunga l'attesa
        return None
    return righe


def giusto(righe):
    for r in righe:
        db.scrivi("DELETE FROM accessi_falliti WHERE rowid=?", r)
