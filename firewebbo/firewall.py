"""Collegamento al firewall: esegue firewallo-ctl via SSH e ne legge la risposta JSON.

Sul firewall la chiave può lanciare solo firewallo-ctl (vedi riga_autorizzazione): da qui partono solo gli argomenti.
Ogni comando apre una connessione nuova, apposta: se "confirm" passasse da una connessione già aperta,
confermerebbe anche regole che non lasciano più entrare nessuno.
"""
import http.client
import json
import re
import shlex
import socket
import subprocess
import time
from pathlib import Path

from .lingua import N

HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9.:-]{0,252}")


class ErroreFirewall(Exception):
    """Firewallo ha risposto di no."""


class NonRaggiungibile(ErroreFirewall):
    """SSH non arriva a firewallo-ctl."""


class Firewall:
    def __init__(self, host, porta, cartella):
        self.host, self.porta, self.cartella = host, porta, Path(cartella)

    def esegui(self, *argomenti, attesa=45):
        argomenti = [str(a) for a in argomenti]
        if any(ord(c) < 32 for a in argomenti for c in a):
            raise ErroreFirewall(N("Caratteri non validi."))
        comando = [
            "ssh", "-T", "-i", str(self.cartella / "id_ed25519"), "-p", str(self.porta),
            "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=5",
            "-o", "ControlMaster=no", "-o", "ControlPath=none",
            # La prima volta impara l'impronta del firewall, poi rifiuta se cambia
            "-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={self.cartella / 'known_hosts'}",
            "--", f"root@{self.host}", shlex.join(argomenti)]
        try:
            esito = subprocess.run(comando, capture_output=True, text=True, timeout=attesa, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            raise NonRaggiungibile(N("Il firewall non ha risposto in tempo.")) from None
        try:
            risposta = json.loads(esito.stdout)
        except ValueError:
            raise NonRaggiungibile(spiega(esito.stderr)) from None
        if not risposta.get("ok"):
            raise ErroreFirewall(risposta.get("error", N("Errore sconosciuto.")))
        return risposta


PORTA_CONTATORI = 9100                   # node_exporter, lo stesso che legge BlueView


def contatori(host):
    """Byte entrati e usciti da ogni interfaccia dall'accensione, letti da node_exporter: {nome: [entrati, usciti]}, e quando.
    Non passa da SSH: si legge ogni due secondi, e un accesso ogni volta riempirebbe i log del firewall."""
    c = http.client.HTTPConnection(host, PORTA_CONTATORI, timeout=3)
    try:
        c.request("GET", "/metrics?collect%5B%5D=netdev")
        r = c.getresponse()
        testo, quando = r.read(2_000_000).decode("utf-8", "replace"), time.time()
    except (OSError, http.client.HTTPException) as e:
        raise NonRaggiungibile(str(e)) from None
    finally:
        c.close()
    trovati = {}
    for verso, nome, n in re.findall(r'^node_network_(receive|transmit)_bytes_total\{device="([^"]+)"\} (\S+)$', testo, re.M):
        trovati.setdefault(nome, [0, 0])[verso == "transmit"] = float(n)
    if r.status != 200 or not trovati:
        raise NonRaggiungibile("node_exporter")
    return trovati, quando


def mio_indirizzo(host):
    """L'indirizzo di questo computer visto dal firewall: per la regola che apre la porta solo a lui. Non manda niente."""
    try:
        famiglia, tipo, proto, _, dove = socket.getaddrinfo(host, PORTA_CONTATORI, type=socket.SOCK_DGRAM)[0]
        with socket.socket(famiglia, tipo, proto) as s:
            s.connect(dove)
            return s.getsockname()[0]
    except OSError:
        return ""


def spiega(errore):
    """Errori di ssh in parole semplici."""
    casi = (("REMOTE HOST IDENTIFICATION HAS CHANGED", N("L'impronta SSH del firewall è cambiata: se è una macchina "
             "nuova allo stesso indirizzo, toglila e aggiungila di nuovo in Firewall collegati.")),
            ("Permission denied", N("Il firewall rifiuta la chiave: aggiungi la riga mostrata in Firewall collegati.")),
            ("timed out", N("Il firewall non risponde: spento, irraggiungibile o SSH chiuso.")),
            ("refused", N("SSH rifiutato: il servizio è fermo o la porta è sbagliata.")),
            ("No route", N("Nessuna strada per raggiungere il firewall.")),
            ("resolve", N("Il nome del firewall non esiste nel DNS.")),
            ("No such file", N("Sul firewall manca firewallo-ctl: serve Firewallo 27.1.")))
    for pezzo, testo in casi:
        if pezzo in errore:
            return testo
    ultime = [r for r in errore.strip().splitlines() if r.strip()]
    return ultime[-1] if ultime else N("Il firewall ha dato una risposta che non capisco.")


def crea_chiave(cartella):
    chiave = Path(cartella) / "id_ed25519"
    if not chiave.exists():
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "firewebbo", "-f", str(chiave)], check=True)


def riga_autorizzazione(cartella):
    """Riga per /root/.ssh/authorized_keys. xargs divide gli argomenti senza passare da una shell: con questa chiave
    si può eseguire solo firewallo-ctl. Che però scrive file eseguiti da root (write, import): vale come un accesso root.
    Con FIREWALLO_CTL_EDIT=no davanti a xargs quei due comandi si rifiutano."""
    pubblica = (Path(cartella) / "id_ed25519.pub").read_text().strip()
    # L'a capo serve: senza, xargs perde un ultimo argomento vuoto (conf set DNS4 '')
    return ("""restrict,command="printf '%s\\n' \\"$SSH_ORIGINAL_COMMAND\\" | xargs /usr/sbin/firewallo-ctl --json" """ + pubblica)


def dimentica_impronta(cartella, host, porta):
    nome = host if porta == 22 else f"[{host}]:{porta}"
    subprocess.run(["ssh-keygen", "-q", "-f", str(Path(cartella) / "known_hosts"), "-R", nome], capture_output=True)
