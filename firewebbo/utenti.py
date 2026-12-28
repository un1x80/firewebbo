"""Chi può fare cosa, e gli accessi aperti.

Tre ruoli, ognuno può quello che può il precedente. Una pagina che non è in questi elenchi è degli amministratori:
se ci si dimentica di aggiungerla, resta chiusa.
"""
import hashlib
import re
import secrets
import time

from . import db
from .lingua import N

RUOLI = {"lettura": N("Sola lettura"), "operatore": N("Operatore"), "amministratore": N("Amministratore")}
COSA_PUO = {"lettura": N("Vede tutto, tranne file e backup. Non cambia niente."),
            "operatore": N("Cambia regole, NAT, protezioni e SD-WAN, e le applica."),
            "amministratore": N("Tutto: anche rete, file, backup, firewall collegati, utenti e fermare il firewall.")}
LIVELLO = {r: i for i, r in enumerate(RUOLI)}

SENZA_ACCESSO = {"static", "entra", "cambia_lingua", "blueview_ritorno"}
LETTURA = {"panoramica", "account", "esci", "sessione_chiudi", "attive", "blueview", "dos", "dpi", "firewall_collegati", "geo", "ips", "log",
           "nat", "nat_traffico", "registro", "regole_inizio", "regole_zona", "regola_traffico", "rete", "rotte", "sdwan", "traffico_live",
           "versioni", "versione"}
OPERATORE = {"applica", "conferma", "annulla", "salva", "aggiungi", "regola_libera", "regola_nuova", "regola_modifica", "porte", "sposta", "togli",
             "nat_modifica", "nat_nuova", "nat_pubblica", "nat_sposta", "nat_togli", "nat_uscita", "dos_salva", "dpi_azione", "geo_azione",
             "ips_azione", "rotta_aggiungi", "rotta_togli", "sdwan_interruttore", "sdwan_salva", "sdwan_azione", "sdwan_modifica", "sdwan_nuova",
             "siti_salva", "siti_azione", "siti_modifica", "siti_nuova", "versione_salva", "blueview_blocca", "traffico_regola"}
# I file di Firewallo li esegue root: chi li scrive comanda la macchina, non solo le regole
AMMINISTRATORE = {"backup", "backup_scarica", "backup_ripristina", "versione_ripristina", "file_inizio", "file", "ferma", "rete_salva",
                  "firewall_aggiungi", "firewall_azione", "blueview_collega", "blueview_conferma", "utenti", "utente_crea", "utente_azione"}

FERMO, MASSIMO = 3600, 12 * 3600      # secondi: un accesso si chiude dopo un'ora senza fare niente, e comunque dopo dodici
NOME = re.compile(r"[\w.@-]{1,40}")
MINIMA = 10                           # caratteri di una password


def serve(pagina, posta=False, azione=None):
    """Il ruolo minimo per una pagina, o per mandarle un modulo."""
    if pagina == "firewall_azione" and azione == "scegli":
        return "lettura"
    if pagina == "blueview" and posta:
        return "amministratore"
    return "lettura" if pagina in LETTURA else "operatore" if pagina in OPERATORE else "amministratore"


def basta(utente, ruolo):
    return bool(utente) and LIVELLO.get(utente["ruolo"], -1) >= LIVELLO[ruolo]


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
