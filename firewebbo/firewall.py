"""Collegamento al firewall: esegue firewallo-ctl via SSH e ne legge la risposta JSON.

Sul firewall la chiave può lanciare solo firewallo-ctl (vedi riga_autorizzazione): da qui partono solo gli argomenti.
I comandi passano tutti da una connessione sola per firewall, che si chiude dopo due minuti senza comandi.
Tranne "confirm": da una connessione già aperta confermerebbe anche regole che non lasciano più entrare nessuno.
"""
import fcntl
import hashlib
import http.client
import json
import re
import shlex
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from .lingua import N

UTENTE = "root"
APERTA = 120                             # secondi: quanto resta aperta la connessione senza comandi
HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9.:-]{0,252}")


class ErroreFirewall(Exception):
    """Firewallo ha risposto di no."""


class NonRaggiungibile(ErroreFirewall):
    """SSH non arriva a firewallo-ctl."""


class Firewall:
    def __init__(self, host, porta, cartella):
        self.host, self.porta, self.cartella = host, porta, Path(cartella)
        # Punto d'incontro dei processi di Firewebbo: chi lo trova usa la connessione già aperta
        self.presa = self.cartella / ("ssh-" + hashlib.sha256(f"{UTENTE}@{host}:{porta}".encode()).hexdigest()[:12])

    def ssh(self, *opzioni, presa=None):
        return ["ssh", "-T", "-i", str(self.cartella / "id_ed25519"), "-p", str(self.porta),
                "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=5",
                "-o", f"ControlPath={presa or 'none'}",
                # La prima volta impara l'impronta del firewall, poi rifiuta se cambia
                "-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={self.cartella / 'known_hosts'}",
                *opzioni, "--", f"{UTENTE}@{self.host}"]

    def aperta(self):
        return subprocess.run(self.ssh("-O", "check", presa=self.presa), capture_output=True, timeout=5).returncode == 0

    def apri(self):
        """Apre la connessione condivisa, se non c'è già. Restituisce la presa da usare, None se qui non si può condividere."""
        if len(str(self.presa)) > 85:                  # un socket ha un percorso di al massimo 108 caratteri, e ssh ne aggiunge
            return None
        if self.aperta():
            return self.presa
        arrivo, guasto = time.time(), self.presa.with_suffix(".errore")
        with open(self.presa.with_suffix(".lock"), "a") as chi_apre:
            fcntl.flock(chi_apre, fcntl.LOCK_EX)       # uno la apre, gli altri aspettano e usano la sua
            if self.aperta():
                return self.presa
            # Chi aspettava mentre un altro ha già provato e non ci è riuscito non riprova: sarebbero 5 secondi a testa
            if guasto.exists() and guasto.stat().st_mtime >= arrivo:
                raise NonRaggiungibile(guasto.read_text())
            # Rimasta da una connessione morta: con la presa occupata ssh ne aprirebbe una isolata, che non si chiude più
            self.presa.unlink(missing_ok=True)
            # Gli errori in un file: la connessione resta in sottofondo, e un tubo non si chiuderebbe mai
            with tempfile.TemporaryFile("w+") as errori:
                try:
                    esito = subprocess.run(self.ssh("-f", "-N", "-o", "ControlMaster=yes", "-o", f"ControlPersist={APERTA}",
                                                    "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=3", presa=self.presa),
                                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=errori, timeout=15).returncode
                except subprocess.TimeoutExpired:
                    esito, motivo = 255, N("Il firewall non ha risposto in tempo.")
                else:
                    errori.seek(0)
                    motivo = errori.read()
                    if esito and re.search("unix_listener|muxserver|ControlPath|ControlSocket", motivo):
                        return None                    # disco che non accetta i socket: ogni comando si collega da solo
                    motivo = spiega(motivo)
            if esito:
                guasto.write_text(motivo)
                raise NonRaggiungibile(motivo)
            return self.presa

    def chiudi(self):
        """I prossimi comandi aprono una connessione nuova; la vecchia si chiude quando finiscono quelli in corso."""
        subprocess.run(self.ssh("-O", "stop", presa=self.presa), capture_output=True, timeout=5)

    def esegui(self, *argomenti, attesa=45):
        argomenti = [str(a) for a in argomenti]
        if any(ord(c) < 32 for a in argomenti for c in a):
            raise ErroreFirewall(N("Caratteri non validi."))
        presa = None if argomenti[0] == "confirm" else self.apri()
        comando = [*self.ssh("-o", "ControlMaster=no", presa=presa), shlex.join(argomenti)]
        try:
            esito = subprocess.run(comando, capture_output=True, text=True, timeout=attesa, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            raise NonRaggiungibile(N("Il firewall non ha risposto in tempo.")) from None
        finally:
            if argomenti[0] == "apply":                # con regole nuove si vede subito se si entra ancora
                self.chiudi()
        try:
            risposta = json.loads(esito.stdout)
        except ValueError:
            raise NonRaggiungibile(spiega(esito.stderr)) from None
        if not risposta.get("ok"):
            raise ErroreFirewall(risposta.get("error", N("Errore sconosciuto.")))
        return risposta


PORTA_CONTATORI = 9100                   # node_exporter, lo stesso che legge BlueView


def _metriche(host, *gruppi):
    """Il testo di node_exporter, solo per i gruppi chiesti, e quando è stato letto.
    Non passa da SSH: si legge ogni pochi secondi, e un accesso ogni volta riempirebbe i log del firewall."""
    c = http.client.HTTPConnection(host, PORTA_CONTATORI, timeout=3)
    try:
        c.request("GET", "/metrics?" + "&".join(f"collect%5B%5D={x}" for x in gruppi))
        r = c.getresponse()
        testo = r.read(2_000_000)
        if r.status == 400:                    # un gruppo è stato spento: si prende tutto quello che c'è
            c.close()
            c.request("GET", "/metrics")
            r = c.getresponse()
            testo = r.read(2_000_000)
    except (OSError, http.client.HTTPException) as e:
        raise NonRaggiungibile(str(e)) from None
    finally:
        c.close()
    if r.status != 200:
        raise NonRaggiungibile("node_exporter")
    return testo.decode("utf-8", "replace"), time.time()


def _interfacce(testo):
    trovati = {}
    for verso, nome, n in re.findall(r'^node_network_(receive|transmit)_bytes_total\{device="([^"]+)"\} (\S+)$', testo, re.M):
        trovati.setdefault(nome, [0, 0])[verso == "transmit"] = float(n)
    return trovati


def contatori(host):
    """Byte entrati e usciti da ogni interfaccia dall'accensione: {nome: [entrati, usciti]}, e quando."""
    testo, quando = _metriche(host, "netdev")
    trovati = _interfacce(testo)
    if not trovati:
        raise NonRaggiungibile("node_exporter")
    return trovati, quando


def misure(host):
    """Come sta la macchina: percentuali di RAM e disco, secondi dall'accensione, connessioni aperte; CPU e interfacce sono contatori,
    chi legge fa la differenza tra due volte. Quello che node_exporter non dice è None."""
    testo, quando = _metriche(host, "cpu", "meminfo", "filesystem", "stat", "conntrack", "netdev", "time")

    def valori(nome, etichette=""):
        return [float(v) for v in re.findall(rf"^node_{nome}(?:\{{[^}}\n]*{etichette}[^}}\n]*\}})? ([0-9.eE+-]+)$", testo, re.M)]

    def usato(libero, tutto):
        return round(100 * (1 - max(libero) / max(tutto)), 1) if libero and tutto and max(tutto) else None
    interfacce, cpu, acceso = _interfacce(testo), valori("cpu_seconds_total"), valori("boot_time_seconds")
    if not interfacce and not cpu:
        raise NonRaggiungibile("node_exporter")
    aperte = valori("nf_conntrack_entries")
    return {"t": quando, "cpu": [sum(valori("cpu_seconds_total", 'mode="idle"')), sum(cpu)] if cpu else None,
            "ram": usato(valori("memory_MemAvailable_bytes"), valori("memory_MemTotal_bytes")),
            "disco": usato(valori("filesystem_avail_bytes", 'mountpoint="/"'), valori("filesystem_size_bytes", 'mountpoint="/"')),
            "acceso": max(0, int((valori("time_seconds") or [quando])[0] - acceso[0])) if acceso else None,
            "connessioni": int(aperte[0]) if aperte else None, "interfacce": interfacce}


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
            ("mux_client", N("Il firewall non risponde: spento, irraggiungibile o SSH chiuso.")),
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
