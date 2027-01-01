"""Strumenti di rete lanciati dal firewall (firewallo-ctl tool): cosa si può chiedere, e come diventa un comando.

Il firewall ricontrolla ogni argomento: qui si controlla per dire subito cosa non va.
"""
import ipaddress
import re
from collections import namedtuple

from .firewall import HOST
from .lingua import N

# parola: quella che precede il valore nel comando; vuota: il valore da solo. tipo: host, ip, numero, scelta, interfaccia, spunta, nome
Campo = namedtuple("Campo", "nome etichetta tipo parola valore minimo massimo scelte obbligo esempio", defaults=("", "", 0, 0, (), False, ""))
Strumento = namedtuple("Strumento", "titolo cosa campi vista", defaults=("testo",))

DA = Campo("from", N("Esce da"), "interfaccia", "from")
# Non va al firewall: dice quale indirizzo usare quando si scrive un nome
VERSIONE = Campo("famiglia", N("Versione IP"), "scelta", scelte=(("", N("Automatica")), ("4", "IPv4"), ("6", "IPv6")))
VERSO = Campo("host", N("Indirizzo o nome"), "host", obbligo=True, esempio="1.1.1.1")
STRUMENTI = {
    "ping": Strumento("Ping", N("Risponde? In quanto tempo?"), (
        VERSO, VERSIONE, Campo("count", N("Quanti"), "numero", "count", 20, 1, 100), Campo("size", N("Byte"), "numero", "size", 56, 0, 65000), DA), "ping"),
    "trace": Strumento("Traceroute", N("La strada fino a un indirizzo"), (VERSO, VERSIONE, DA)),
    "mtr": Strumento("MTR", N("Perdite e tempi a ogni passaggio"), (VERSO, VERSIONE, Campo("count", N("Giri"), "numero", "count", 30, 1, 100), DA), "mtr"),
    "iperf": Strumento(N("Prova di velocità"), N("Con un server iperf3 dall'altra parte"), (
        VERSO._replace(etichetta=N("Server iperf3"), esempio="10.0.0.10"), VERSIONE,
        Campo("port", N("Porta"), "numero", "port", 5201, 1, 65535), Campo("time", N("Secondi"), "numero", "time", 10, 1, 60),
        Campo("streams", N("Connessioni insieme"), "numero", "streams", 1, 1, 16),
        Campo("reverse", N("Verso"), "scelta", scelte=(("", N("Il firewall manda")), ("reverse", N("Il firewall riceve")))),
        Campo("udp", N("UDP, Mbit/s (vuoto: TCP)"), "numero", "udp", "", 1, 1000)), "iperf"),
    "dns": Strumento("DNS", N("Cosa risponde un server DNS"), (
        Campo("name", N("Nome"), "nome", obbligo=True, esempio="debian.org"),
        Campo("type", N("Tipo"), "scelta", scelte=tuple((x, x) for x in ("A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA", "PTR"))),
        Campo("server", N("Server DNS (vuoto: quello del firewall)"), "host", esempio="9.9.9.9"))),
    "port": Strumento(N("Porta"), N("Una porta TCP risponde?"), (VERSO, VERSIONE, Campo("port", N("Porta TCP"), "numero", "", 443, 1, 65535, obbligo=True)), "porta"),
    "route": Strumento(N("Da dove esce"), N("Quale strada prende un indirizzo"), (
        VERSO._replace(etichetta=N("Verso l'indirizzo"), tipo="ip"), Campo("from", N("Da un dispositivo (facoltativo)"), "ip", "from", esempio="10.0.0.5"))),
    "neigh": Strumento(N("Vicini"), N("Dispositivi visti sulla rete, con il MAC"), (), "vicini"),
    "connections": Strumento(N("Connessioni"), N("Quelle aperte adesso attraverso il firewall"), (
        VERSO._replace(etichetta=N("Indirizzo (facoltativo)"), tipo="ip", parola="host", obbligo=False, esempio="10.0.0.5"),
        Campo("port", N("Porta (facoltativa)"), "numero", "port", "", 1, 65535)), "connessioni"),
}
PROVA = re.compile(r"[0-9a-z]{1,32}")                         # id di una prova in corso
NOME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,252}")       # nel DNS anche _dmarc
INTERFACCIA = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,14}")


def versione(indirizzo):
    """"4" o "6", oppure "" se è un nome."""
    try:
        return str(ipaddress.ip_address(indirizzo).version) if "%" not in indirizzo else ""
    except ValueError:
        return ""


def famiglia(quale, scritto):
    return scritto.get("famiglia", "") if VERSIONE in STRUMENTI[quale].campi else ""


def indirizzo_dns(testo, famiglia):
    """Il primo indirizzo di quella versione nella risposta di dig, anche in fondo a dei CNAME."""
    for m in re.finditer(r"(?m)^[^;\s]\S*\s+\d+\s+IN\s+(?:A|AAAA)\s+(\S+)\s*$", testo):
        if versione(m[1]) == famiglia:
            return m[1]
    return ""


def comando(quale, scritto):
    """Gli argomenti di "tool start". ValueError: il campo che non va."""
    parole = [quale]
    for c in STRUMENTI[quale].campi:
        v = scritto.get(c.nome, "").strip()
        if not v:
            if c.obbligo:
                raise ValueError(c.etichetta)
            continue
        if c.tipo == "numero":
            if not re.fullmatch(r"[0-9]{1,6}", v) or not c.minimo <= int(v) <= c.massimo:
                raise ValueError(c.etichetta)
            v = str(int(v))
        elif c.tipo == "scelta":
            if v not in [x for x, _ in c.scelte]:
                raise ValueError(c.etichetta)
        elif c.tipo == "ip":
            try:
                v = str(ipaddress.ip_address(v))
            except ValueError:
                raise ValueError(c.etichetta) from None
        elif c.tipo == "host" and versione(v):
            pass                                                 # anche ::1, che non comincia come un nome
        elif not {"host": HOST, "nome": NOME, "interfaccia": INTERFACCIA}[c.tipo].fullmatch(v):
            raise ValueError(c.etichetta)
        if c is VERSIONE:
            continue
        parole += [c.parola, v] if c.parola else [v]
    return parole
