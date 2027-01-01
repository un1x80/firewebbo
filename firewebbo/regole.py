"""Traduce le regole nft in campi da mostrare. Quello che non riconosce resta visibile come testo."""
import ipaddress
import re
import socket
from collections import Counter
from datetime import datetime

from .lingua import N, T

ZONE = ("lan", "wan", "dmz", "vpns", "fw")
NOMI = {"lan": "LAN", "wan": "WAN", "dmz": "DMZ", "vpns": "VPN", "fw": "Firewall"}
AZIONI = {"accept": N("Accetta"), "drop": N("Scarta"), "reject": N("Rifiuta")}
OVUNQUE = {"0.0.0.0/0": "4", "::/0": "6"}
# Protocolli del modulo -> come li chiama leggi(). ICMP e tutti non hanno porte
PROTOCOLLI = {"tcp": "TCP", "udp": "UDP", "tcpudp": "TCP+UDP", "icmp": "ICMP", "tutti": ""}
# Quello che resta di una regola tolti indirizzi, porte TCP o UDP, log e azione, se è tra le forme del modulo
_SERVIZIO = re.compile(r"(?:meta nfproto ipv([46]))? ?(?:meta l4proto (?:(tcp|udp)|\{ ?(?:tcp, ?udp|udp, ?tcp) ?\})((?: th [sd]port (?:\{[^}]*\}|\S+)){0,2}))?")
# ICMP: nft mostra i nomi al posto dei numeri, e nelle coppie protocollo . tipo i numeri in esadecimale e in ordine qualsiasi
TIPI_ICMP = {"icmp": {"echo-reply": 0, "destination-unreachable": 3, "source-quench": 4, "redirect": 5, "echo-request": 8, "router-advertisement": 9,
                      "router-solicitation": 10, "time-exceeded": 11, "parameter-problem": 12, "timestamp-request": 13, "timestamp-reply": 14,
                      "info-request": 15, "info-reply": 16, "address-mask-request": 17, "address-mask-reply": 18},
             "icmpv6": {"destination-unreachable": 1, "packet-too-big": 2, "time-exceeded": 3, "parameter-problem": 4, "echo-request": 128, "echo-reply": 129,
                        "mld-listener-query": 130, "mld-listener-report": 131, "mld-listener-done": 132, "mld-listener-reduction": 132,
                        "nd-router-solicit": 133, "nd-router-advert": 134, "nd-neighbor-solicit": 135, "nd-neighbor-advert": 136, "nd-redirect": 137,
                        "router-renumbering": 138, "ind-neighbor-solicit": 141, "ind-neighbor-advert": 142, "mld2-listener-report": 143}}
PROTOCOLLI_ICMP = {"1": "icmp", "58": "ipv6-icmp"}
# Le forme che scrive "firewallo-ctl add <zona> icmp <tipo>" -> (tipo, versione IP), come le rende uguaglia_icmp
FORME_ICMP = {"meta l4proto { icmp, ipv6-icmp }": ("any", ""), "meta l4proto icmp": ("any", "4"), "meta l4proto ipv6-icmp": ("any", "6"), "icmp type { 13, 14 }": ("timestamp", "4"),
              "icmp type != { 0, 11-14, 3, 5, 8 }": ("other", "4"), "icmpv6 type != { 1-4, 128-137, 143 }": ("other", "6")}
for _tipo, _v4, _v6 in (("ping", 8, 128), ("unreachable", 3, 1), ("time-exceeded", 11, 3), ("parameter-problem", 12, 4), ("redirect", 5, 137)):
    FORME_ICMP.update({f"icmp type {_v4}": (_tipo, "4"), f"icmpv6 type {_v6}": (_tipo, "6"), f"meta l4proto . @th,0,8 {{ icmp . {_v4}, ipv6-icmp . {_v6} }}": (_tipo, "")})
# Paesi: "geo saddr != IT,FR" nei file; caricata diventa "ip saddr != @geo4_FR_IT" e la stessa cosa per ip6
GEO_FILE = re.compile(r"\bgeo (saddr|daddr) (!= ?)?([A-Za-z]{2}(?:,[A-Za-z]{2})*)(?=\s|$)")
GEO_CARICATA = re.compile(r"\bip6? (saddr|daddr) (!= )?@geo[46]_([A-Z]{2}(?:_[A-Z]{2})*)(?=\s|$)")


def uguaglia_paesi(testo):
    """Le due forme diventano la stessa, con i paesi in ordine."""
    def scrivi(m):
        return f"geo {m[1]} {'!= ' if m[2] else ''}{','.join(sorted(set(re.split('[,_]', m[3].upper()))))}"
    return GEO_CARICATA.sub(scrivi, GEO_FILE.sub(scrivi, testo))


def uguaglia_icmp(testo):
    """La regola del file e quella mostrata da nft diventano la stessa: protocolli per nome, tipi per numero, coppie in ordine."""
    def coppie(m):
        voci = [x.split(" . ") for x in _voci(m[1])]
        if any(len(x) != 2 or not re.fullmatch(r"\d+|0x[0-9a-f]+", x[1]) for x in voci):
            return m[0]
        voci = sorted((PROTOCOLLI_ICMP.get(p, p), int(t, 16 if t.startswith("0x") else 10)) for p, t in voci)
        return f"meta l4proto . @th,0,8 {{ {', '.join(f'{p} . {t}' for p, t in voci)} }}"
    testo = re.sub(r"\bmeta l4proto \. @th,0,8 \{([^}]*)\}", coppie, testo)
    testo = re.sub(r"\bmeta l4proto (?:!= )?(?:\{[^}]*\}|\d+)", lambda m: re.sub(r"\b(?:1|58)\b", lambda p: PROTOCOLLI_ICMP[p[0]], m[0]), testo)
    testo = re.sub(r"\b(icmp|icmpv6) type ((?:!= )?(?:\{[^}]*\}|\S+))",
                   lambda m: f"{m[1]} type " + re.sub(r"[a-z][a-z0-9-]+", lambda x: str(TIPI_ICMP[m[1]].get(x[0], x[0])), m[2]), testo)
    return re.sub(r"(l4proto|icmp type|icmpv6 type) (!= )?\{([^}]*)\}", lambda m: f"{m[1]} {m[2] or ''}{{ {', '.join(sorted(_voci(m[3])))} }}", testo)


def separa(zona):
    da, a = zona.split("2")
    return da, a


def leggi(regola):
    testo = uguaglia_paesi(regola["text"])
    r = {"n": regola["n"], "testo": regola["text"], "tipo": regola["type"], "catena": regola.get("chain", ""), "da": "", "a": "", "proto": "", "porta": "",
         "sorgente": "", "azione": "", "nome": "", "log": False, "altro": "", "scritto_da": "", "scritto_a": "", "prefisso": "",
         "ips": "", "linea": "", "solo": False, "messaggio": "", "famiglia": ""}   # messaggio: il tipo ICMP; famiglia: "4", "6", o "" se vale per tutti e due
    if regola["type"] != "rule":
        r["altro"] = testo
        return r

    def prendi(modello):
        nonlocal testo
        m = re.search(modello, testo)
        if not m:
            return None
        testo = testo[:m.start()] + " " + testo[m.end():]
        return m

    if m := prendi(r'\bcomment "([^"]*)"'):
        r["nome"] = m[1].strip()
    if m := prendi(r'\blog prefix "([^"]*)"'):
        r["log"] = True
        r["prefisso"] = m[1]
        # Il vecchio Add Rule metteva il nome solo nel log: "lan2wan: nome"
        r["nome"] = r["nome"] or re.sub(r"^\w+ ?: ?", "", m[1]).strip()
    # Scelte della regola: nei file "ips on" e "sdwan riserva only". Tra le regole caricate resta solo il segno dell'IPS
    if m := prendi(r"(?:^|(?<=\s))ips (on|off)(?=\s)"):
        r["ips"] = m[1]
    elif m := prendi(r"\bct mark set ct mark (?:\||or) 0x([12])0000000\b"):
        r["ips"] = "on" if m[1] == "2" else "off"
    if m := prendi(r"(?:^|(?<=\s))sdwan ([a-zA-Z][a-zA-Z0-9_-]{0,14})( only)?(?=\s)"):
        r["linea"], r["solo"] = m[1], bool(m[2])
    for campo, chiave in (("saddr", "da"), ("daddr", "a")):
        if m := prendi(rf"\bip(6?) {campo} ((?:!= ?)?(?:\{{[^}}]*\}}|\S+))"):
            r[chiave] = "" if m[2] in OVUNQUE else m[2]
            r["scritto_" + chiave], r["famiglia"] = m[2], m[1] or "4"
        elif m := prendi(rf"\bgeo {campo} (!= )?(\S+)"):
            r[chiave] = r["scritto_" + chiave] = f"geo:{'!' if m[1] else ''}{m[2]}"
    for campo, chiave in (("sport", "sorgente"), ("dport", "porta")):
        if m := prendi(rf"\b(tcp|udp) {campo} (\{{[^}}]*\}}|\S+)"):
            r["proto"] = m[1].upper()
            r[chiave] = "" if m[2] == "1-65535" else m[2]
    if m := prendi(r"\b(accept|drop|reject)\s*$"):
        r["azione"] = m[1]
    r["altro"] = " ".join(re.sub(r"\bcounter\b", " ", testo).split())
    icmp = uguaglia_icmp(r["altro"])
    nf, resto = re.fullmatch(r"(?:meta nfproto ipv([46]) ?)?(.*)", icmp).groups()
    if r["azione"] and not r["proto"] and resto in FORME_ICMP:
        r["altro"], r["proto"] = "", "ICMP"
        r["messaggio"], versione = FORME_ICMP[resto]
        r["famiglia"] = r["famiglia"] or nf or versione
    elif r["azione"] and (m := _SERVIZIO.fullmatch(icmp)) and not (r["proto"] and "l4proto" in icmp):
        porte = re.findall(r"th ([sd])port (\{[^}]*\}|\S+)", m[3] or "")
        if len({lato for lato, _ in porte}) == len(porte):
            r["altro"] = ""
            r["famiglia"] = r["famiglia"] or m[1] or ""
            r["proto"] = r["proto"] or ((m[2] or "tcp+udp").upper() if m[3] is not None else "")
            for lato, x in porte:
                r["sorgente" if lato == "s" else "porta"] = "" if x == "1-65535" else x
    else:
        una = re.sub(r"\bmeta l4proto (?:\. @th,0,8 )?(?:!= )?\{[^}]*\}", "", icmp) + " "       # un insieme può averle tutte e due
        if re.search(r"(^|\s)(ip6|icmpv6|ipv6-icmp)\s", una):
            r["famiglia"] = "6"
        elif re.search(r"(^|\s)(ip|icmp)\s", una):
            r["famiglia"] = "4"
    return r


def paesi(valore):
    """geo:!IT,FR -> (True, ["IT", "FR"]): tutti tranne quelli"""
    elenco = valore.removeprefix("geo:")
    return elenco.startswith("!"), [c for c in elenco.lstrip("!").split(",") if c]


def sceglie_linea(zona):
    """La linea internet si sceglie solo per quello che va da una rete interna a internet."""
    return zona in ("lan2wan", "dmz2wan", "vpns2wan")


PAESI = re.compile(r"geo:!?[A-Z]{2}(,[A-Z]{2}){0,19}")
INDIRIZZO = re.compile(r"[0-9a-fA-F.:]+(/\d+)?|" + PAESI.pattern)
PORTA = re.compile(r"\d+(-\d+)?")
NOME = re.compile(r"[a-zA-Z0-9 _.,:/-]{0,60}")


def _campi_buoni(indirizzi, porte, nome):
    return all(not x or INDIRIZZO.fullmatch(x) for x in indirizzi) and all(not x or PORTA.fullmatch(x) for x in porte) \
        and bool(NOME.fullmatch(nome))


def modulo(r):
    """I campi per modificare la regola, o None se il modulo ne perderebbe un pezzo: allora si modifica il testo."""
    if r["tipo"] != "rule" or r["altro"] or not r["azione"] \
            or not _campi_buoni((r["scritto_da"], r["scritto_a"]), (r["porta"], r["sorgente"]), r["nome"]):
        return None
    # 0.0.0.0/0 e ::/0 sono la versione di IP, un campo vuoto vale per tutte e due. Con un indirizzo vero la versione è la sua
    da, a = ("" if x in OVUNQUE else x for x in (r["scritto_da"], r["scritto_a"]))
    return {"nome": r["nome"], "azione": r["azione"], "proto": next(k for k, v in PROTOCOLLI.items() if v == r["proto"]), "messaggio": r["messaggio"], "porta": r["porta"] or "any",
            "famiglia": "" if any(x and not x.startswith("geo:") for x in (da, a)) else r["famiglia"], "da": da, "a": a, "sorgente": r["sorgente"], "log": r["log"], "ips": r["ips"], "linea": r["linea"], "solo": r["solo"]}


class ErroreModulo(ValueError):
    """Un campo che non va: il messaggio e i valori da metterci dentro."""
    def __init__(self, testo, **valori):
        super().__init__(testo)
        self.valori = valori


def per_famiglia(testo):
    """"10.0.0.5, 2001:db8::5" -> {"4": "10.0.0.5", "6": "2001:db8::5"}. Vuoto o paesi: {}"""
    trovati = {}
    if testo.startswith("geo:"):
        return trovati
    for x in re.split(r"[\s,;]+", testo.strip(" ,;")) if testo.strip(" ,;") else []:
        try:
            v = str(ipaddress.ip_interface(x).version) if INDIRIZZO.fullmatch(x) else ""
        except ValueError:
            v = ""
        if not v:
            raise ErroreModulo(N("Controlla l'indirizzo «{x}»."), x=x)
        if v in trovati:
            raise ErroreModulo(N("In un campo va al massimo un indirizzo IPv4 e uno IPv6. Per altri indirizzi usa una rete o fai un'altra regola."))
        trovati[v] = x
    return trovati


def _porta_scritta(x):
    """La porta come la vuole nft, o "" se sono tutte."""
    if x in ("", "any"):
        return ""
    limiti = [int(p) for p in re.split("[-:]", x)] if re.fullmatch(r"[0-9]{1,5}([-:][0-9]{1,5})?", x) else [0]
    if limiti != sorted(limiti) or not 0 < limiti[0] <= limiti[-1] < 65536:
        raise ErroreModulo(N("Controlla la porta «{x}»."), x=x)
    return "-".join(map(str, limiti))


def da_scrivere(f, zona, icmp=False):
    """Dal modulo alle regole: [(campi, parole per firewallo-ctl)]. Di solito una. Due, IPv4 e poi IPv6, se ci sono indirizzi
    di tutti e due i tipi. icmp: questo Firewallo ha il comando icmp. Senza c'è solo il ping, e per tutti e due sono due regole."""
    da, a, scelta, proto = per_famiglia(f["da"]), per_famiglia(f["a"]), f["famiglia"] if f["famiglia"] in ("4", "6") else "", f["proto"]
    trovate = set(da) | set(a)
    if da and a and set(da) != set(a):
        raise ErroreModulo(N("Origine e destinazione devono avere gli stessi tipi di indirizzo: IPv4 da tutte e due le parti, IPv6 da tutte e due, o uno per tipo da ogni parte."))
    if scelta and trovate - {scelta}:
        raise ErroreModulo(N("Gli indirizzi scritti non sono della versione IP scelta."))
    if proto in ("icmp", "tutti") and (f["porta"] not in ("", "any") or f["sorgente"]):
        raise ErroreModulo(N("Le porte ci sono solo con TCP e UDP: toglile o cambia protocollo."))
    messaggio = f["messaggio"] if proto == "icmp" else ""
    if messaggio and messaggio != "ping" and not icmp:
        raise ErroreModulo(N("Questo Firewallo nelle regole conosce solo il ping: per gli altri messaggi ICMP va aggiornato."))
    if messaggio == "timestamp":                       # in IPv6 non esiste
        if "6" in (scelta, *trovate):
            raise ErroreModulo(N("La richiesta dell'ora esiste solo in IPv4."))
        scelta = "4"
    # Per nft sono due regole: il ping di un Firewallo senza il comando, e "tutti gli altri"
    doppia = proto == "icmp" and (not icmp or messaggio == "other")
    paesi_scelti = f["da"].startswith("geo:") or f["a"].startswith("geo:")
    fuori = []
    for v in sorted(trovate) or ([scelta] if scelta else ["4", "6"] if doppia else [""]):
        c = {**f, "famiglia": "" if trovate else v, "da": da[v] if da else f["da"], "a": a[v] if a else f["a"]}
        if v == "6":
            c["linea"] = c["solo"] = ""                # SD-WAN è solo IPv4
        scritti = dict(c)
        if v and not trovate and (proto != "icmp" or icmp or paesi_scelti):
            # Senza un indirizzo la versione si dice con "tutto IPv4" o "tutto IPv6" dalla parte libera
            libero = next((k for k in ("da", "a") if not c[k]), None)
            if not libero:
                raise ErroreModulo(N("Con i paesi da tutte e due le parti la regola vale per IPv4 e IPv6 insieme. Scegli i paesi da una parte sola, o cambia versione IP o messaggio."))
            scritti[libero] = next(x for x, fam in OVUNQUE.items() if fam == v)
        fuori.append((c, _parole(scritti, zona, v, icmp)))
    return fuori


def _parole(f, zona, famiglia, icmp):
    azione = f["azione"] if f["azione"] in AZIONI else "accept"
    scelte = (["ips", f["ips"]] if f["ips"] else []) + (["sdwan", f["linea"]] + (["only"] if f["solo"] else []) if f["linea"] and sceglie_linea(zona) else [])
    scelte = scelte if azione == "accept" else []
    if f["proto"] in ("tcp", "udp") or (f["proto"] == "icmp" and icmp):
        parole = ["icmp", f["messaggio"]] if f["proto"] == "icmp" else [f["proto"], f["porta"] or "any"]
        for parola, campo in (("from", "da"), ("to", "a"), ("sport", "sorgente"), ("comment", "nome")):
            parole += [parola, f[campo]] if f[campo] else []
        return parole + (["log"] if f["log"] else []) + scelte + [azione]
    # Gli altri protocolli firewallo-ctl li prende solo come testo nft
    if not NOME.fullmatch(f["nome"]):
        raise ErroreModulo(N("Nel nome vanno bene lettere senza accenti, numeri, spazi e _ . , : / -"))
    testo = []
    for campo, lato in (("da", "saddr"), ("a", "daddr")):
        if f[campo].startswith("geo:"):
            tranne, codici = paesi(f[campo])
            testo.append(f"geo {lato} {'!= ' if tranne else ''}{','.join(codici)}")
        elif f[campo]:
            testo.append(f"{'ip6' if famiglia == '6' else 'ip'} {lato} {f[campo]}")
    if f["proto"] == "icmp":
        testo.append(f"{'icmpv6' if famiglia == '6' else 'icmp'} type echo-request")
    elif f["proto"] == "tcpudp":
        testo.append("meta l4proto { tcp, udp }")
        # Prima la porta di destinazione: al contrario nft unisce le due porte in un numero solo, e la regola non si riconosce più
        testo += [f"th {lato} {p}" for lato, campo in (("dport", "porta"), ("sport", "sorgente")) if (p := _porta_scritta(f[campo]))]
    testo += scelte
    if f["log"]:
        testo.append(f'log prefix "{zona} : {f["nome"] + " " if f["nome"] else ""}"')
    return ["rule", " ".join(testo + ["counter", azione] + ([f'comment "{f["nome"]}"'] if f["nome"] else []))]


def modulo_nat(r):
    if r["tipo"] != "rule" or r["altro"] or not r["interfaccia"] or r["a"] or r["sorgente"]:
        return None
    f = {"nome": r["nome"], "interfaccia": r["interfaccia"], "da": r["scritto_da"], "proto": r["proto"].lower(),
         "porta": r["porta"] or ("any" if r["proto"] else ""), "log": r["log"]}
    if r["verso"] == "porta":
        verso, _, interna = r["diventa"].partition(":")
        buono = r["proto"] and verso and _campi_buoni((f["da"], verso), (r["porta"], interna), r["nome"])
        f.update(verso=verso, porta_interna=interna, apri="no")
    else:
        nuovo = "" if r["masquerade"] else r["diventa"]
        buono = f["da"] and not f["da"].startswith("geo:") and r["diventa"] and _campi_buoni((f["da"], nuovo), (r["porta"],), r["nome"])
        f.update(nuovo=nuovo, uscita=True)
    return f if buono else None


def zona(dati):
    """Una zona di "list" con le regole già tradotte."""
    regole = [leggi(r) for r in dati["rules"]]
    porte = [("TCP", p) for p in dati["tcp"]] + [("UDP", p) for p in dati["udp"]]
    aperture = len(porte) + sum(r["azione"] == "accept" for r in regole)
    return {"zona": dati["zone"], "regole": regole, "porte": porte, "aperture": aperture,
            "blocchi": sum(r["azione"] in ("drop", "reject") for r in regole)}


def vicine(regole):
    """A ogni regola il numero di quella sopra e sotto con cui si può scambiare. Oltre le righe scritte a mano non si passa."""
    for i, r in enumerate(regole):
        r["su"] = r["giu"] = None
        if r["tipo"] != "rule":
            continue
        for verso, altre in (("su", reversed(regole[:i])), ("giu", regole[i + 1:])):
            for x in altre:
                if x["tipo"] != "rule":
                    break
                if x["catena"] == r["catena"]:
                    r[verso] = x["n"]
                    break
    return regole


def tabella(zone):
    """Tutte le regole in una tabella sola: ogni riga ha origine e destinazione, le catene di Firewallo non si vedono."""
    righe = []
    for da in ZONE:
        for a in ZONE:
            z = zone.get(f"{da}2{a}")
            if not z:
                continue
            dove = {"zona": z["zona"], "zona_da": da, "zona_a": a}
            righe += [{**r, **dove} for r in vicine(z["regole"])]
            if z["porte"]:
                gruppi = [(p, [x for q, x in z["porte"] if q == p]) for p in ("TCP", "UDP")]
                righe.append({**dove, "tipo": "porte", "nome": "Porte aperte a tutti", "azione": "accept", "log": True, "altro": "",
                              "testo": " ".join(x for _, x in z["porte"]), "conta_porte": z.get("conta_porte", []), "gruppi": [g for g in gruppi if g[1]]})
    return righe


def conteggi(zone):
    """Per ogni zona di partenza: quante regole accettano (le porte aperte valgono una per una) e quante bloccano."""
    return [(da, sum(z["aperture"] for n, z in zone.items() if n.startswith(da + "2")),
             sum(z["blocchi"] for n, z in zone.items() if n.startswith(da + "2"))) for da in ZONE]


def leggi_nat(regola):
    """Come leggi, per le regole di firewallo.nat."""
    r = leggi(regola)
    r.update(verso="porta" if regola["chain"] == "PREROUTING" else "uscita", interfaccia="", diventa="", masquerade=False)
    if r["tipo"] != "rule":
        return r
    if m := re.search(r'\b[io]ifname "?([^"\s]+)"?', r["altro"]):
        r["interfaccia"] = m[1]
        r["altro"] = r["altro"].replace(m[0], " ", 1)
    if m := re.search(r"\b(?:(?:dnat|snat)(?: ip)? to (\S+)|(masquerade))", r["altro"]):
        r["diventa"], r["masquerade"] = m[1] or T("indirizzo dell'interfaccia"), bool(m[2])
        r["altro"] = r["altro"].replace(m[0], " ", 1)
    r["altro"] = " ".join(r["altro"].split())
    return r


# ---------- firewallo.conf ----------
ZONE_CONF = {"LANIF": "lan", "WANIF": "wan", "DMZIF": "dmz", "VPNIF": "vpns"}
CAMPI_CONF = ("LANRANGE", "DMZRANGE", "DNS1", "DNS2", "DNS3", "DNS4", "IPV6", "DEBUG", "LANG")


def zone_nat(r, conf):
    """Zona di origine e di destinazione di una regola NAT, dall'interfaccia e dalle reti di firewallo.conf; "" se non si capisce."""
    if r["tipo"] != "rule":
        return "", ""
    fuori = next((z for k, z in ZONE_CONF.items() if r["interfaccia"] in conf.get(k, "").split()), "")
    dentro = _zona_rete(r["diventa"] if r["verso"] == "porta" else r["da"], conf)
    return (fuori, dentro) if r["verso"] == "porta" else (dentro, fuori)


def _zona_rete(testo, conf):
    """La zona interna che contiene questo indirizzo o rete, anche seguito dalla porta."""
    def rete(x):
        try:
            return ipaddress.ip_network(x, strict=False)
        except ValueError:
            return None
    r = rete(testo) or rete(testo.rpartition(":")[0].strip("[]"))
    for k, z in (("LANRANGE", "lan"), ("DMZRANGE", "dmz")):
        for x in map(rete, conf.get(k, "").split()):
            if r and x and r.version == x.version and r.subnet_of(x):
                return z
    return ""


def schede(risposta):
    """Interfacce del firewall con la loro zona; anche quelle scritte in firewallo.conf che ora non ci sono."""
    zona_di = {}
    for k in ZONE_CONF:
        for nome in risposta["conf"].get(k, "").split():
            zona_di.setdefault(nome, k)
    presenti = [{**i, "presente": True} for i in risposta["interfaces"] if i["name"] != "lo"]
    nomi = {i["name"] for i in presenti}
    presenti += [{"name": n, "state": "", "addresses": [], "presente": False} for n in zona_di if n not in nomi]
    for i in presenti:
        i["zona"] = zona_di.get(i["name"], "")
    return presenti


def zone_scelte(conf, modulo):
    """Nuovi elenchi LANIF, WANIF... Chi resta nella sua zona tiene il posto: le regole possono usare $WANIF_1, $LANIF_2."""
    scelte = {k[5:]: v for k, v in modulo.items() if k.startswith("zona_") and k != "zona_nuova"}
    nuova = modulo.get("nuova", "").strip()
    if nuova:
        scelte[nuova] = modulo.get("zona_nuova", "")
    elenchi = {}
    for k in ZONE_CONF:
        prima = conf.get(k, "").split()
        tieni = [n for n in prima if scelte.get(n, k) == k]
        elenchi[k] = " ".join(tieni + [n for n, z in scelte.items() if z == k and n not in prima])
    return elenchi


# ---------- siti e app ----------
def eccezioni(testo):
    """"10.0.0.0/24,!10.0.0.5" -> (["10.0.0.0/24"], ["10.0.0.5"])"""
    pezzi = [] if testo == "any" else testo.split(",")
    return [p for p in pezzi if not p.startswith("!")], [p[1:] for p in pezzi if p.startswith("!")]


def modulo_siti(r, servizi, lan=""):
    """Campi del modulo da una regola di "firewallo-ctl sites", o quelli di una nuova."""
    if not r:
        return {"da": lan, "quic": True, "accesa": True, "servizi": [], "siti": ""}
    (da, da_no), (a, a_no) = eccezioni(r["from"]), eccezioni(r["to"])
    return {"nome": r["name"], "azione": r["action"], "accesa": r["on"], "da": ", ".join(da), "da_no": ", ".join(da_no), "a": ", ".join(a), "a_no": ", ".join(a_no),
            "proto": "" if r["proto"] == "any" else r["proto"], "porta": "" if r["port"] == "any" else r["port"], "quic": r["quic"],
            "servizi": [s for s in r["sites"] if s in servizi], "siti": ", ".join(s for s in r["sites"] if s not in servizi)}


def comando_siti(f):
    """Il contrario: le parole dopo "sites add" o "sites edit n". I valori li controlla firewallo-ctl."""
    def lista(testo, segno=""):
        return [segno + p.lstrip("!") if segno else p for p in re.split(r"[\s,;]+", testo) if p]
    parole = [f["nome"], "alert" if f["azione"] == "alert" else "block", ",".join(f["servizi"] + lista(f["siti"]))]
    for parola, campo in (("from", "da"), ("to", "a")):
        if tutti := lista(f[campo]) + lista(f[campo + "_no"], "!"):
            parole += [parola, ",".join(tutti)]
    if f["proto"] in ("tcp", "udp"):
        parole.append(f["proto"])
    if f["porta"]:
        parole += ["port", f["porta"]]
    return parole + ([] if f["quic"] else ["noquic"]) + ([] if f["accesa"] else ["off"])


# ---------- file e log ----------
FILE = {"conf": ("firewallo.conf", N("Interfacce, reti, DNS")), "nat": ("firewallo.nat", N("NAT")),
        "mangle": ("firewallo.mangle", N("Marcature e MSS")), "routes": ("route/static", N("Rotte statiche, una per riga")),
        "route": ("firewallo.route", N("Script tuo, eseguito a ogni avvio delle regole")),
        "lines": ("route/lines", N("Linee SD-WAN, una per riga")), "profiles": ("route/profiles", N("Profili SD-WAN, uno per riga")),
        "rules": ("route/rules", N("Regole di traffico SD-WAN, una per riga")),
        "sites": ("suricata/sites", N("Regole su siti e app, una per riga")),
        "dpi": ("filter/dpi", N("Traffico mandato a Suricata")), "interfaces": ("network/interfaces", N("Rete della macchina")),
        "sysctl": ("sysctl.d/firewallo.conf", N("Impostazioni del kernel"))}
# Servizi di Firewallo con una parte in italiano nel nome: il nome resta la chiave, qui solo per tradurlo quando si mostra
SERVIZI = (N("HTTP - tutto il web in chiaro"), N("HTTPS-TLS - tutto il web cifrato"), N("RDP - Desktop remoto"), N("SMB - condivisioni Windows"))
PERIODI = {"1m": N("Ultimo minuto"), "1h": N("Ultima ora"), "1d": N("Ultimo giorno"), "1w": N("Ultima settimana")}


def voce_log(riga):
    """2026-12-24T10:00:00+01:00 fw kernel: ACCEPTED tcp 80 lan2wan : IN=ens18 OUT=ens19 SRC=... -> campi"""
    m = re.match(r"(\S+) \S+ kernel: (?:\[[^]]*\] ?)?(.*?):? *(?=IN=)", riga)
    v = dict(re.findall(r"\b(IN|OUT|SRC|DST|PROTO|SPT|DPT)=(\S*)", riga))
    motivo = m[2].strip(" :") if m else ""
    return {"ora": m[1][:19].replace("T", " ") if m else "", "motivo": motivo, "riga": riga,
            "scartato": bool(re.search(r"DROP|REJECT|bad_tcp|scart|^DOS_", motivo, re.I)), **{k: v.get(k, "") for k in
            ("IN", "OUT", "SRC", "DST", "PROTO", "SPT", "DPT")}}


def breve(indirizzo):
    """I log scrivono gli IPv6 per esteso: qui nella forma corta."""
    try:
        return ipaddress.ip_address(indirizzo).compressed
    except ValueError:
        return indirizzo


def scartati(testo, quanti=5):
    """Chi compare di più nel traffico scartato, con le porte che ha cercato."""
    voci = [v for v in map(voce_log, testo.splitlines()) if v["scartato"] and v["SRC"]]
    porte = {}
    for v in voci:
        if v["DPT"]:
            porte.setdefault(v["SRC"], Counter())[v["DPT"]] += 1
    return [{"da": da, "breve": breve(da), "n": n, "porte": ", ".join(p for p, _ in porte.get(da, Counter()).most_common(3)) or "—"}
            for da, n in Counter(v["SRC"] for v in voci).most_common(quanti)]


# ---------- protezione DoS ----------
# Tipo -> nome, spiegazione e valori proposti (pacchetti al secondo, burst) per origine e per destinazione
DOS = {"syn": ("SYN flood", N("Richieste di connessione TCP"), (50, 100), (500, 1000)),
       "udp": ("UDP flood", N("Tutto l'UDP, anche una VPN WireGuard che arriva da internet"), (2000, 4000), (20000, 40000)),
       "tcp": ("TCP flood", N("Tutto il TCP, anche chi carica file su un tuo server"), (5000, 10000), (50000, 100000)),
       "icmp": ("ICMP flood", N("Ping e messaggi di errore"), (20, 50), (200, 500)),
       "ip": ("IP flood", N("Tutto il traffico insieme"), (10000, 20000), (100000, 200000))}


# ---------- ping e ICMP ----------
# Nome e spiegazione di ogni tipo di "firewallo-ctl icmp"
MESSAGGI_ICMP = {
    "ping": ("Ping", N("Chiede a una macchina se è accesa e raggiungibile.")),
    "unreachable": (N("Destinazione non raggiungibile"), N("Avvisa che una macchina o una porta non risponde. Se lo blocchi, chi si collega aspetta invece di saperlo subito.")),
    "time-exceeded": (N("Tempo scaduto"), N("Serve a traceroute. Se lo blocchi, il percorso non si vede più.")),
    "parameter-problem": (N("Pacchetto sbagliato"), N("Avvisa che un pacchetto è scritto male. Di solito si lascia passare.")),
    "redirect": (N("Cambio di strada"), N("Dice a una macchina di usare un altro router. Di solito non serve, e si può usare per deviare il traffico.")),
    "timestamp": (N("Richiesta dell'ora"), N("Chiede l'ora a una macchina, solo in IPv4. Di solito non serve.")),
    "other": (N("Tutti gli altri"), N("I tipi rari. Quelli indispensabili a IPv6 e alla dimensione dei pacchetti passano sempre e qui non ci sono."))}
MESSAGGI_REGOLA = {**{k: v[0] for k, v in MESSAGGI_ICMP.items()}, "any": N("Tutti")}
SCELTE_ICMP = {"on": N("Passa sempre"), "off": N("Bloccato sempre"), "rules": N("Decidono le regole")}


def tabella_icmp(dati, tipo):
    """Da "icmp": {(da, a): {"value", "default", "fixed"}} per un tipo di messaggio."""
    return {separa(z["zone"]): z["types"][tipo] for z in dati["zones"] if tipo in z["types"]}


def limiti_dos(dati):
    """Le righe della tabella: per ogni tipo i due limiti, per origine e per destinazione, con cosa proporre se sono spenti."""
    ci_sono = {(x["type"], x["by"]): x for x in dati["limits"]}
    return [{"nome": nome, "spiega": spiega, "limiti": [
        {**ci_sono[tipo, verso], "chiave": f"{tipo}-{verso}", "acceso": ci_sono[tipo, verso]["rate"] is not None,
         "limite": ci_sono[tipo, verso]["rate"] or proposto[0], "scorta": ci_sono[tipo, verso]["burst"] or proposto[1],
         "log": f"DOS_{tipo}_{verso}".upper()} for verso, proposto in (("src", per_origine), ("dst", per_destinazione))]}
        for tipo, (nome, spiega, per_origine, per_destinazione) in DOS.items()]


def colpi_dos(dati):
    """Chi ha superato i limiti, da "dos hits": il nome del limite, l'ora in secondi e il testo da cercare nei log."""
    return [{**x, "nome": DOS[x["type"]][0], "breve": breve(x["address"]), "quando": datetime.fromisoformat(x["last"]).timestamp(),
             "log": f"DOS_{x['type']}_{x['by']}".upper()} for x in dati["hits"] if x["type"] in DOS]


# ---------- IPS ----------
MODI_IPS = {"off": (N("Spento"), N("Nessun controllo.")),
            "alert": (N("Segnala"), N("Scrive gli attacchi negli avvisi e lascia passare tutto. Parti da qui per qualche giorno.")),
            "block": (N("Blocca"), N("Ferma gli attacchi delle firme gravi e affidabili, gli altri li segnala soltanto."))}


def ips_da_caricare(ips):
    """Le zone scelte sono diverse da quelle che il firewall acceso controlla?"""
    return set(ips["zones"] if ips["mode"] != "off" else []) != set(ips["loaded"])


# ---------- rotte statiche ----------
def testo_rotta(r):
    """La rotta scritta a parole, per vedere se è ancora la stessa."""
    if "error" in r:
        return r["text"]
    return f"{r['to']} via {r['via'] or '-'} dev {r['dev'] or '-'} metric {r['metric']} {r['comment']}".strip()


# ---------- SD-WAN ----------
SCELTE_SDWAN = {"first": (N("In ordine"), N("La prima linea dell'elenco che funziona.")),
                "latency": (N("La più veloce"), N("Quella con la latenza più bassa.")),
                "jitter": (N("La più regolare"), N("Quella con il jitter più basso: va bene per telefonate e video.")),
                "loss": (N("La più affidabile"), N("Quella che perde meno pacchetti.")),
                "balance": (N("Tutte insieme"), N("Divide le connessioni tra le linee, in base al peso."))}


def testo_sdwan(r):
    """Una linea, un profilo o una regola a parole: per vedere se è ancora la stessa e per il registro. Comincia dal nome."""
    if "error" in r:
        return r["text"]
    nota = f" # {r['comment']}" if r["comment"] else ""
    if "dev" in r:
        return f"{r['name']} {r['dev']}{' via ' + r['via'] if r['via'] else ''} check {','.join(r['check'])}{nota}"
    if "how" in r:
        limiti = "".join(f" {k.replace('_', '-')} {r[k]}" for k in ("max_latency", "max_jitter", "max_loss") if r[k] is not None)
        linee = ",".join(f"{x['name']}:{x['weight']}" for x in r["lines"])
        return f"{r['name']} {r['how']} {linee}{limiti}{nota}"
    return r["text"] + nota


def elenco_sdwan(righe):
    """Le righe con il testo e con il posto dove vanno spostandole su o giù."""
    return [{**r, "testo": testo_sdwan(r), "su": r["n"] - 1 or None, "giu": r["n"] + 1 if r["n"] < len(righe) else None} for r in righe]


def modulo_sdwan(r):
    """I campi del modulo, da una riga letta dal firewall."""
    if "dev" in r:
        return {"nome": r["name"], "interfaccia": r["dev"], "gateway": r["via"], "prova": ", ".join(r["check"]), "nota": r["comment"]}
    if "how" in r:
        return {"nome": r["name"], "come": r["how"], "linee": [(x["name"], x["weight"]) for x in r["lines"]], "nota": r["comment"],
                **{k: "" if r[v] is None else str(r[v]) for k, v in (("latenza", "max_latency"), ("jitter", "max_jitter"), ("persi", "max_loss"))}}
    return {"usa": r["target"], "solo": r["only"], "entra": r["in"], "da": r["from"], "a": r["to"], "proto": r["proto"], "porte": r["ports"],
            "dscp": "" if r["dscp"] is None else str(r["dscp"]), "nota": r["comment"]}


def comando_sdwan(tipo, f):
    """Le parole per firewallo-ctl sdwan, dopo add o edit. Quello che manca o è sbagliato lo dice lui."""
    def elenco(testo):
        return ",".join(testo.replace(",", " ").split())
    if tipo == "linea":
        parole, coppie = [f["nome"], f["interfaccia"]], (("via", f["gateway"]), ("check", elenco(f["prova"])))
    elif tipo == "profilo":
        linee = ",".join(n + (f":{p}" if p and f["come"] == "balance" else "") for n, p in f["linee"] if n)
        parole, coppie = [f["nome"], f["come"], linee], (("max-latency", f["latenza"]), ("max-jitter", f["jitter"]), ("max-loss", f["persi"]))
    else:
        parole, coppie = [f["usa"]], (("in", f["entra"]), ("from", elenco(f["da"])), ("to", elenco(f["a"])))
    for parola, valore in coppie:
        parole += [parola, valore] if valore else []
    if tipo == "regola":
        # Le porte senza protocollo si mandano lo stesso: Firewallo le rifiuta, invece di perderle in silenzio
        parole += [x for x in (f["proto"], elenco(f["porte"])) if x] + (["dscp", f["dscp"]] if f["dscp"] else []) + (["only"] if f["solo"] else [])
    return parole + (["comment", f["nota"]] if f["nota"] else [])


# ---------- blocchi proposti da BlueView ----------
_PORTA = re.compile(r"[0-9]{1,5}")
_PROTO = {"tcp", "udp"}


def _indirizzo(s):
    try:
        return str(ipaddress.ip_address((s or "").strip()))
    except ValueError:
        return ""


def _catena(c):
    try:
        da, a = separa(c)
    except ValueError:
        return ""
    return c if da in ZONE and a in ZONE else ""


def proposta_blocco(v):
    """I dati mandati da BlueView, controllati uno per uno (arrivano da un'altra pagina: niente si fida)."""
    what, remoto, host = v.get("what", ""), _indirizzo(v.get("remote")), _indirizzo(v.get("host"))
    if what not in ("ip", "connection", "host") or (what != "host" and not remoto) or (what != "ip" and not host):
        return None
    porta = v.get("port", "")
    porta = porta if _PORTA.fullmatch(porta or "") and 0 < int(porta) < 65536 else ""
    proto = v.get("proto", "").lower()
    catene = [c for c in dict.fromkeys(_catena(x.strip()) for x in v.get("chains", "").split(",")[:10]) if c]
    nome = lambda k: re.sub(r"[^A-Za-z0-9 ._:/@-]", "", v.get(k, ""))[:80]
    return {"what": what, "remote": remoto, "host": host, "remote_name": nome("remote_name"), "host_name": nome("host_name"),
            "country": nome("country")[:3], "port": porta, "proto": proto if proto in _PROTO else "",
            "chain": _catena(v.get("chain", "")), "chains": catene,
            "dir": v.get("dir", "") if v.get("dir", "") in ("in", "out", "lan") else ""}


def _fam(ip):
    return "ip6" if ":" in ip else "ip"


def _lato(zona, ip):
    """Da che parte sta l'IP esterno nella catena: wan2fw, wan2lan -> sorgente; lan2wan, fw2wan -> destinazione."""
    return "saddr" if separa(zona)[0] == "wan" else "daddr"


def scelte_blocco(p, presenti):
    """Le scelte possibili, ognuna per una sola catena, con il modulo dell'editor già compilato: o i campi del modulo
    (proto, porta, da, a, nome, azione) o il testo nft, se serve tutto il traffico (TCP, UDP, ICMP...)."""
    out, R, H = [], p["remote"], p["host"]
    if R:
        # le catene dove l'IP è stato visto (da BlueView); se non si sa: entrando verso il firewall e uscendo dalla lan
        viste = [c for c in ([p["chain"]] if p["chain"] else []) + p["chains"] if c in presenti and "wan" in separa(c)]
        for z in dict.fromkeys(viste or [c for c in ("wan2fw", "wan2lan", "lan2wan") if c in presenti]):
            lato = _lato(z, R)
            out.append({"id": f"ip-{z}", "zona": z, "titolo": T("Blocca {ip} in {zona}", ip=R, zona=z),
                        "spiega": T("Tutto il traffico che arriva da questo indirizzo, nella catena {zona}." if lato == "saddr" else
                                    "Tutto il traffico diretto a questo indirizzo, nella catena {zona}.", zona=z) + (" " + T("BlueView l'ha visto qui.") if viste else ""),
                        "modulo": {"testo": f'{_fam(R)} {lato} {R} counter drop comment "BlueView blocco {R}"'}})
    if R and H and p["chain"] in presenti and _fam(R) == _fam(H) and p["port"] and p["proto"]:
        src, dst = (R, H) if p["dir"] == "in" else (H, R)
        out.append({"id": f"connection-{p['chain']}", "zona": p["chain"], "titolo": T("Blocca solo questa connessione in {zona}", zona=p["chain"]),
                    "spiega": T("Da {da} verso {a} porta {porta}.", da=src, a=dst, porta=f"{p['port']}/{p['proto']}"),
                    "modulo": {"proto": p["proto"], "porta": p["port"], "da": src, "a": dst, "sorgente": "",
                               "nome": f"BlueView blocco {p['host_name'] or H}"[:60], "azione": "drop", "log": ""}})
    if H:
        z = (separa(p["chain"])[1] if p["dir"] == "in" else separa(p["chain"])[0]) if p["chain"] else "lan"
        if f"{z}2wan" in presenti and z != "wan":
            out.append({"id": f"host-{z}2wan", "zona": f"{z}2wan", "titolo": T("Isola {nome} da internet in {zona}", nome=p["host_name"] or H, zona=f"{z}2wan"),
                        "spiega": T("Il dispositivo non esce più su internet (resta raggiungibile nella sua rete)."),
                        "modulo": {"testo": f'{_fam(H)} saddr {H} counter drop comment "BlueView isolato {H}"'}})
    out.sort(key=lambda s: not s["id"].startswith(p["what"]))
    for s in out:
        m = s["modulo"]
        s["anteprima"] = m.get("testo") or f'{m["proto"]} dport {m["porta"]} from {m["da"]} to {m["a"]} {m["azione"]} ({m["nome"]})'
    return out


# ---------- versioni ----------
def differenze(testo):
    """L'uscita di "version diff" divisa per file: [{"nome", "righe": [(tipo, testo)]}], tipo = piu, meno, punto o vuoto.
    Le intestazioni contano solo prima del primo @@: anche una riga tolta può cominciare con "--- "."""
    elenco, dentro = [], False
    for r in testo.splitlines():
        if r.startswith("diff "):
            elenco.append({"nome": r.rsplit(" ", 1)[-1].partition("/")[2], "righe": []})
            dentro = False
        elif not elenco or (not dentro and r.startswith(("--- ", "+++ "))):
            continue
        else:
            dentro = dentro or r.startswith("@@")
            tipo = {"+": "piu", "-": "meno", "@": "punto"}.get(r[:1], "")
            elenco[-1]["righe"].append((tipo, r))
    return elenco


# ---------- traffico di ogni regola ----------
# I contatori stanno nelle regole caricate, che nft riscrive a modo suo: si abbinano a quelle dei file per significato.
def _rete(x):
    try:
        return str(ipaddress.ip_network(x, strict=False))
    except ValueError:
        return x


def _porta(x, proto):
    try:
        return x if x[:1].isdigit() else str(socket.getservbyname(x, proto.lower()))
    except OSError:
        return x


def _voci(x):
    """10.0.0.1 oppure { 80, 443 } -> elenco"""
    return [v.strip() for v in x.strip("{} ").split(",") if v.strip()]


def firma(r):
    """Quello che la regola fa, uguale per la riga del file e per come la mostra nft."""
    altro = re.sub(r"\{([^}]*)\}", lambda m: "{" + ",".join(sorted(_voci(m[1]))) + "}", uguaglia_icmp(r["altro"]).replace('"', ""))
    altro = re.sub(r"\breject with icmpx?(?: type)? port-unreachable", "reject", altro)
    return (*(tuple(sorted(map(_rete, _voci(r[k])))) for k in ("da", "a")), r["famiglia"], r["proto"], r["messaggio"],
            *(tuple(sorted(_porta(v, r["proto"]) for v in _voci(r[k]))) for k in ("sorgente", "porta")),
            r["azione"], r["nome"], r["prefisso"].strip(), " ".join(altro.split()))


def caricate(testo, tabella="filter"):
    """Regole attive di "ruleset" per catena, di una sola tabella, con i pacchetti contati (None senza counter)."""
    catene, giusta, catena = {}, False, None
    for riga in testo.splitlines():
        if m := re.match(r"table \S+ (\S+) \{", riga):
            giusta, catena = m[1] == tabella, None
        elif m := re.match(r"\tchain (\S+) \{", riga):
            catena = catene.setdefault(m[1], []) if giusta else None
        elif riga.startswith("\t}"):
            catena = None
        elif catena is not None and riga.startswith("\t\t") and not re.match(r"\s+(type \S+ hook|policy) ", riga):
            conta = re.search(r"\bcounter packets (\d+) bytes \d+", riga)
            scritta = re.sub(r"\bcounter packets \d+ bytes \d+", "counter", riga).strip()
            scritta = re.sub(r"\breject with icmpx?(?: type)? port-unreachable", "reject", scritta)
            catena.append({**leggi({"n": 0, "type": "rule", "text": scritta}), "pacchetti": int(conta[1]) if conta else None,
                           "geo": m[1] if (m := re.search(r"@geo([46])_", riga)) else ""})
    return catene


def _porta_aperta(r, zona):
    """Le porte di TCPPORT e UDPPORT diventano regole con il log "ACCEPTED tcp 22 lan2fw : "."""
    return bool(re.fullmatch(rf"ACCEPTED (tcp|udp) \S+ {zona} ?: ?", r["prefisso"]))


def abbina(elenco, libere):
    """Mette in ogni regola "attiva" e "pacchetti". Quelle non trovate tra le caricate restano non attive."""
    # Prima il significato intero, poi, per quello che nft ha riscritto, nome, log e azione se non ci sono dubbi
    def larga(r):
        return r["nome"], r["prefisso"].strip(), r["azione"]
    mancano = []
    for r in elenco:
        r["attiva"], r["pacchetti"] = False, None
        if r["tipo"] != "rule":
            continue
        # Dal testo: leggi_nat ha già tolto dei pezzi da "altro"
        cerco = firma(leggi({"n": 0, "type": "rule", "text": r["testo"]}))
        trovata = next((c for c in libere.get(r["catena"], []) if firma(c) == cerco), None)
        if trovata:
            libere[r["catena"]].remove(trovata)
            r["attiva"], r["pacchetti"] = True, trovata["pacchetti"]
            # Una regola per paese ne carica due, IPv4 e IPv6: il traffico è la somma
            altra = trovata["geo"] and next((c for c in libere[r["catena"]] if c["geo"] not in ("", trovata["geo"]) and firma(c) == cerco), None)
            if altra:
                libere[r["catena"]].remove(altra)
                r["pacchetti"] = (r["pacchetti"] or 0) + (altra["pacchetti"] or 0)
        else:
            mancano.append(r)
    for r in mancano:
        simili = [c for c in libere.get(r["catena"], []) if larga(c) == larga(r)]
        # Solo con una variabile della shell nel testo: altrimenti è diversa perché è stata cambiata e non applicata
        if "$" in r["testo"] and len(simili) == 1 and sum(larga(x) == larga(r) for x in mancano) == 1:
            r["attiva"], r["pacchetti"] = True, simili[0]["pacchetti"]


def conta(zone, testo):
    """Il traffico di tutte le regole di "list", porte aperte comprese."""
    catene = caricate(testo)
    for nome, z in zone.items():
        abbina(z["regole"], {c: [r for r in rr if not _porta_aperta(r, nome)] for c, rr in catene.items()})
        aperte = {(r["proto"], r["porta"]): r["pacchetti"] for r in catene.get(nome, []) if _porta_aperta(r, nome)}
        z["conta_porte"] = [(p, x, aperte.get((p, x.replace(":", "-")))) for p, x in z["porte"]]
    return zone


AUTOMATICA = "NAT POSTROUTING "                 # testo nel log del NAT che Firewallo fa da solo per le reti di LANRANGE


def conta_nat(elenco, testo):
    """Come conta, per firewallo.nat. Torna il conto delle regole automatiche: {rete: pacchetti}."""
    catene, automatiche = caricate(testo, "nat"), {}
    for r in catene.get("POSTROUTING", []):
        if r["prefisso"].startswith(AUTOMATICA):
            rete = r["prefisso"][len(AUTOMATICA):].split(" ")[0]
            automatiche[rete] = automatiche.get(rete, 0) + (r["pacchetti"] or 0)
    abbina(elenco, {c: [r for r in rr if not r["prefisso"].startswith(AUTOMATICA)] for c, rr in catene.items()})
    return automatiche


def corrisponde(r, v):
    """La riga di log può essere di questa regola? Più regole possono avere lo stesso testo nel log."""
    def dentro(indirizzo, elenco):
        try:
            return any(ipaddress.ip_address(indirizzo) in ipaddress.ip_network(x, strict=False) for x in elenco)
        except (ValueError, TypeError):
            return True                      # insiemi, "!=", variabili: non si può dire, si tiene

    def porta(p, elenco):
        try:
            limiti = [tuple(map(int, (_porta(x, v["PROTO"]).split("-") * 2)[:2])) for x in elenco]
            return any(a <= int(p) <= b for a, b in limiti)
        except ValueError:
            return True
    protocolli = {"ICMP": ("ICMP", "ICMPv6")}.get(r["proto"], r["proto"].split("+"))
    if r["famiglia"] and v["SRC"] and (":" in v["SRC"]) != (r["famiglia"] == "6"):
        return False
    return (not r["proto"] or v["PROTO"] in protocolli) and all(not r[k] or dentro(v[c], _voci(r[k])) for k, c in (("da", "SRC"), ("a", "DST"))) \
        and all(not r[k] or porta(v[c], _voci(r[k])) for k, c in (("sorgente", "SPT"), ("porta", "DPT")))


def primi(voci, campo, quanti=5):
    return [(breve(x), n) for x, n in Counter(v[campo] for v in voci if v[campo]).most_common(quanti)]
