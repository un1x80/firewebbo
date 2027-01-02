"""Prove di Firewebbo contro un Firewallo 27 vero in una rete isolata (demo/prepara.sh)."""
import json
import base64
import getpass
import html
import io
import os
import re
import shlex
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

import firewebbo
from firewebbo import db, lingua, qr, regole, strumenti, utenti
from firewebbo.firewall import HOST, ErroreFirewall, Firewall, NonRaggiungibile, crea_chiave
from werkzeug.security import generate_password_hash

RADICE = Path(__file__).resolve().parent.parent
PASSWORD = "una-password-lunga"


class Lettura(unittest.TestCase):
    def leggi(self, testo):
        return regole.leggi({"n": 1, "type": "rule", "text": testo})

    def test_vecchio_add_rule(self):
        r = self.leggi('ip saddr 10.0.0.0/24 ip daddr 0.0.0.0/0 tcp sport 1-65535 tcp dport 9090 log prefix "lan2wan: prova  " counter accept')
        self.assertEqual((r["nome"], r["da"], r["a"], r["proto"], r["porta"], r["sorgente"], r["azione"], r["log"], r["altro"]),
                         ("prova", "10.0.0.0/24", "", "TCP", "9090", "", "accept", True, ""))

    def test_parti_sconosciute_restano_visibili(self):
        self.assertEqual(self.leggi("ct state new meta l4proto { tcp, udp } counter jump dpi")["altro"],
                         "ct state new meta l4proto { tcp, udp } jump dpi")
        r = self.leggi("ip6 saddr fd00::/8 tcp dport { 80, 443 } counter reject")
        self.assertEqual((r["da"], r["porta"], r["azione"], r["altro"]), ("fd00::/8", "{ 80, 443 }", "reject", ""))

    def test_contatori(self):
        def riga(n, testo):
            return {"n": n, "type": "rule", "chain": "lan2wan", "text": testo}
        z = {"lan2wan": regole.zona({"zone": "lan2wan", "tcp": ["22", "25"], "udp": [], "rules": [
            riga(1, 'ip saddr 10.0.0.9/32 tcp dport { https, 80 } log prefix "lan2wan : a " counter accept comment "a"'),
            riga(2, 'tcp dport 99 counter drop'), riga(3, 'tcp dport 99 counter drop'), riga(4, 'tcp dport 77 counter drop'),
            riga(5, 'iifname $LANIF_1 udp dport 5 counter reject comment "v"'), riga(6, 'tcp dport 8 accept'),
            riga(7, 'tcp dport 55 counter drop comment "cambiata"')]})}
        r = regole.conta(z, """table inet filter {
\tchain lan2wan {
\t\ttcp dport 1 counter packets 9 bytes 9 drop
\t\tip saddr 10.0.0.9 tcp dport { 80, 443 } log prefix "lan2wan : a " counter packets 5 bytes 300 accept comment "a"
\t\ttcp dport 99 counter packets 7 bytes 1 drop
\t\ttcp dport 99 counter packets 0 bytes 0 drop
\t\tiifname "ens18" udp dport 5 counter packets 3 bytes 1 reject with icmpx port-unreachable comment "v"
\t\ttcp dport 8 accept
\t\ttcp dport 54 counter packets 4 bytes 1 drop comment "cambiata"
\t\ttcp dport 22 log prefix "ACCEPTED tcp 22 lan2wan : " counter packets 12 bytes 1 accept
\t}
}
table ip nat {
\tchain lan2wan {
\t\ttcp dport 77 counter packets 1 bytes 1 drop
\t}
}""")["lan2wan"]
        self.assertEqual([(x["attiva"], x["pacchetti"]) for x in r["regole"]],
                         [(True, 5), (True, 7), (True, 0), (False, None), (True, 3), (True, None), (False, None)])
        self.assertEqual(r["conta_porte"], [("TCP", "22", 12), ("TCP", "25", None)])

    def test_paesi(self):
        for scritta, da, modifica in (("geo saddr IT,FR tcp dport 22 counter accept", "geo:FR,IT", True), ("geo saddr != IT udp dport 1 counter drop", "geo:!IT", True),
                                      ("ip saddr != 10.0.0.1 tcp dport 1 counter drop", "!= 10.0.0.1", False), ("ip saddr 10.0.0.1 geo saddr IT tcp dport 1 counter drop", "10.0.0.1", False)):
            r = self.leggi(scritta)
            self.assertEqual((r["da"], regole.modulo(r) is not None), (da, modifica), scritta)
        self.assertEqual(regole.paesi("geo:!IT,FR"), (True, ["IT", "FR"]))

        def riga(n, testo):
            return {"n": n, "type": "rule", "chain": "wan2fw", "text": testo}
        z = {"wan2fw": regole.zona({"zone": "wan2fw", "tcp": [], "udp": [], "rules": [
            riga(1, "geo saddr IT,FR tcp dport 22 counter accept"), riga(2, "geo saddr != RU tcp dport 22 counter accept"),
            riga(3, "geo saddr RU ip saddr 10.0.0.1 counter drop"), riga(4, "geo saddr CN counter drop")]})}
        r = regole.conta(z, """table inet filter {
\tset geo4_RU {
\t\ttype ipv4_addr
\t}
\tchain wan2fw {
\t\tip saddr @geo4_FR_IT tcp dport 22 counter packets 5 bytes 1 accept
\t\tip6 saddr @geo6_FR_IT tcp dport 22 counter packets 2 bytes 1 accept
\t\tip saddr != @geo4_RU tcp dport 22 counter packets 1 bytes 1 accept
\t\tip6 saddr != @geo6_RU tcp dport 22 counter packets 0 bytes 1 accept
\t\tip saddr @geo4_RU ip saddr 10.0.0.1 counter packets 4 bytes 1 drop
\t}
}""")["wan2fw"]["regole"]
        self.assertEqual([(x["attiva"], x["pacchetti"]) for x in r], [(True, 7), (True, 1), (True, 4), (False, None)])

    def test_ips_e_linea(self):
        r = self.leggi('ip saddr 10.0.0.5 tcp dport 443 ips on sdwan riserva only log prefix "lan2wan : a " counter accept comment "ips off sdwan x a"')
        self.assertEqual((r["ips"], r["linea"], r["solo"], r["nome"], r["altro"]), ("on", "riserva", True, "ips off sdwan x a", ""))
        self.assertEqual([regole.modulo(r)[k] for k in ("ips", "linea", "solo")], ["on", "riserva", True])
        z = {"lan2wan": regole.zona({"zone": "lan2wan", "tcp": [], "udp": [], "rules": [
            {"n": n, "type": "rule", "chain": "lan2wan", "text": x} for n, x in enumerate(("tcp dport 1 ips on sdwan a counter accept", "tcp dport 2 ips off counter accept", "tcp dport 3 sdwan a only accept"), 1)]})}
        r = regole.conta(z, """table inet filter {
\tchain lan2wan {
\t\ttcp dport 1 counter packets 5 bytes 1 ct mark set ct mark | 0x20000000 accept
\t\ttcp dport 2 counter packets 6 bytes 1 ct mark set ct mark | 0x10000000 accept
\t\ttcp dport 3 accept
\t}
}""")["lan2wan"]["regole"]
        self.assertEqual([(x["attiva"], x["pacchetti"]) for x in r], [(True, 5), (True, 6), (True, None)])

    def test_log_della_regola_giusta(self):
        v = regole.voce_log("2026-12-24T10:00:00 fw kernel: lan2wan : IN=a OUT=b SRC=10.0.0.9 DST=8.8.8.8 PROTO=TCP SPT=1 DPT=443")
        for testo, si in (("ip saddr 10.0.0.0/24 tcp dport 443 accept", True), ("tcp dport { 80, https } accept", True), ("tcp dport 400-500 drop", True),
                          ("ip saddr 10.0.1.0/24 tcp dport 443 accept", False), ("udp dport 443 accept", False), ("tcp dport 80 accept", False),
                          ("ip6 daddr fd00::/8 accept", False), ("counter accept", True)):
            self.assertEqual(regole.corrisponde(self.leggi(testo), v), si, testo)

    def test_versione_ip_e_protocolli(self):
        for testo, atteso in (
                ("ip saddr 0.0.0.0/0 tcp dport 1 counter accept", ("TCP", "1", "", "4", "tcp", "4")),
                ("ip6 daddr 2001:db8::5 tcp dport 1 counter accept", ("TCP", "1", "", "6", "tcp", "")),
                ("meta nfproto ipv6 udp dport 53 counter drop", ("UDP", "53", "", "6", "udp", "6")),
                ("meta l4proto { tcp, udp } th dport 443 th sport 5 counter accept", ("TCP+UDP", "443", "5", "", "tcpudp", "")),
                ("icmp type echo-request counter accept", ("ICMP", "", "", "4", "icmp", "4")), ("icmpv6 type 128 counter drop", ("ICMP", "", "", "6", "icmp", "6")),
                ("meta l4proto . @th,0,8 { 1 . 8, 58 . 128 } counter accept", ("ICMP", "", "", "", "icmp", "")), ("geo saddr IT meta l4proto . @th,0,8 { ipv6-icmp . 0x80, icmp . 0x8 } accept", ("ICMP", "", "", "", "icmp", "")),
                ("counter drop", ("", "", "", "", "tutti", "")), ("geo saddr IT ip daddr 0.0.0.0/0 counter accept", ("", "", "", "4", "tutti", "4"))):
            r = self.leggi(testo)
            m = regole.modulo(r)
            self.assertEqual((r["proto"], r["porta"], r["sorgente"], r["famiglia"], m["proto"], m["famiglia"]), atteso, testo)
        for testo in ("meta l4proto icmp limit rate 5/second counter accept", "icmp type echo-reply counter accept", "tcp dport 5 meta l4proto udp accept", "ct state new meta l4proto { tcp, udp } jump dpi",
                      "meta l4proto { tcp, udp } th dport 1 th dport 2 accept", "meta l4proto { tcp, sctp } accept"):
            r = self.leggi(testo)
            self.assertTrue(r["altro"], testo)
            self.assertIsNone(regole.modulo(r), testo)
        # Le regole ICMP come le scrive Firewallo e come le mostra nft 1.1
        for scritta, mostrata, fam in (
                ("meta l4proto { 1, 58 }", "meta l4proto { ipv6-icmp, icmp }", ""), ("meta l4proto 1", "meta l4proto icmp", "4"), ("meta l4proto 58", "meta l4proto ipv6-icmp", "6"),
                ("meta l4proto . @th,0,8 { 1 . 8, 58 . 128 }", "meta l4proto . @th,0,8 { icmp . 0x8, ipv6-icmp . 0x80 }", ""),
                ("meta l4proto . @th,0,8 { 1 . 11, 58 . 3 }", "meta l4proto . @th,0,8 { ipv6-icmp . 0x3, icmp . 0xb }", ""),
                ("ip saddr 10.0.0.1 icmp type 8", "ip saddr 10.0.0.1 icmp type echo-request", "4"), ("icmpv6 type 137", "icmpv6 type nd-redirect", "6"),
                ("icmp type { 13, 14 }", "icmp type { timestamp-request, timestamp-reply }", "4"),
                ("icmp type != { 0, 3, 5, 8, 11-14 }", "icmp type != { echo-reply, destination-unreachable, redirect, echo-request, 11-14 }", "4"),
                ("icmpv6 type != { 1-4, 128-137, 143 }", "icmpv6 type != { 1-4, 128-137, mld2-listener-report }", "6")):
            a, b = (self.leggi(x + " counter accept") for x in (scritta, mostrata))
            self.assertEqual((regole.firma(a), a["famiglia"]), (regole.firma(b), fam), scritta)
            self.assertEqual((a["proto"], a["altro"]), ("ICMP", ""), scritta)                     # e si apre nel modulo
        self.assertNotEqual(*(regole.firma(self.leggi(f"meta l4proto . @th,0,8 {{ 1 . {x}, 58 . 1 }} accept")) for x in (3, 5)))
        # IPv4 e IPv6 uguali nel resto sono regole diverse, anche nei contatori e nei log
        self.assertNotEqual(*(regole.firma(self.leggi(f"{x} tcp dport 1 counter accept")) for x in ("ip saddr 0.0.0.0/0", "ip6 saddr ::/0")))
        v = {"SRC": "2001:db8::1", "DST": "2001:db8::2", "PROTO": "ICMPv6", "SPT": "", "DPT": ""}
        self.assertTrue(regole.corrisponde(self.leggi("icmpv6 type echo-request accept"), v))
        self.assertFalse(regole.corrisponde(self.leggi("icmp type echo-request accept"), v))
        self.assertTrue(regole.corrisponde(self.leggi("meta l4proto { tcp, udp } th dport 53 accept"), {**v, "PROTO": "UDP", "DPT": "53"}))
        self.assertFalse(regole.corrisponde(self.leggi("meta l4proto { tcp, udp } th dport 53 accept"), {**v, "PROTO": "UDP", "DPT": "54"}))

    def test_dal_modulo_alle_regole(self):
        base = dict.fromkeys(("porta", "da", "a", "sorgente", "log", "ips", "linea", "solo", "famiglia", "nome"), "") | {"messaggio": "ping"} | {"proto": "tcp", "azione": "accept"}

        def parole(icmp=False, **f):
            return [" ".join(p) for _, p in regole.da_scrivere({**base, **f}, "lan2wan", icmp)]
        self.assertEqual(parole(porta="80"), ["tcp 80 accept"])
        self.assertEqual(parole(porta="80", famiglia="6"), ["tcp 80 from ::/0 accept"])
        self.assertEqual(parole(porta="80", famiglia="4", da="geo:IT"), ["tcp 80 from geo:IT to 0.0.0.0/0 accept"])
        self.assertEqual(parole(porta="80", da="2001:db8::5, 10.0.0.5", linea="wan1"), ["tcp 80 from 10.0.0.5 sdwan wan1 accept", "tcp 80 from 2001:db8::5 accept"])
        self.assertEqual(parole(porta="80", da="10.0.0.5 2001:db8::5", a="2001:db8:1::/64 10.1.0.0/24"),
                         ["tcp 80 from 10.0.0.5 to 10.1.0.0/24 accept", "tcp 80 from 2001:db8::5 to 2001:db8:1::/64 accept"])
        self.assertEqual(parole(proto="icmp", azione="drop"), ["rule icmp type echo-request counter drop", "rule icmpv6 type echo-request counter drop"])
        for f, atteso in (({}, ["icmp ping accept"]), ({"famiglia": "6", "nome": "sei", "log": "1"}, ["icmp ping from ::/0 comment sei log accept"]), ({"da": "geo:IT", "a": "geo:FR"}, ["icmp ping from geo:IT to geo:FR accept"]),
                          ({"da": "10.0.0.1 2001:db8::1"}, ["icmp ping from 10.0.0.1 accept", "icmp ping from 2001:db8::1 accept"])):
            self.assertEqual(parole(True, proto="icmp", **f), atteso)
        for messaggio, f, atteso in (
                ("any", {}, ["icmp any accept"]), ("time-exceeded", {"a": "10.0.0.1"}, ["icmp time-exceeded to 10.0.0.1 accept"]), ("timestamp", {}, ["icmp timestamp from 0.0.0.0/0 accept"]),
                ("other", {}, ["icmp other from 0.0.0.0/0 accept", "icmp other from ::/0 accept"]), ("other", {"da": "::1"}, ["icmp other from ::1 accept"]),
                ("other", {"da": "geo:IT"}, ["icmp other from geo:IT to 0.0.0.0/0 accept", "icmp other from geo:IT to ::/0 accept"])):
            self.assertEqual(parole(True, proto="icmp", messaggio=messaggio, **f), atteso)
        for icmp, f in ((True, {"messaggio": "timestamp", "famiglia": "6"}), (True, {"messaggio": "timestamp", "da": "::1"}), (False, {"messaggio": "any"}), (True, {"messaggio": "other", "da": "geo:IT", "a": "geo:FR"})):
            with self.assertRaises(regole.ErroreModulo, msg=f):
                parole(icmp, proto="icmp", **f)
        for f in ({"da": "10.0.0.1", "a": "::1"}, {"da": "10.0.0.1 ::1", "a": "10.0.0.2"}, {"da": "10.0.0.1 10.0.0.2"}, {"da": "10.0.0.1", "famiglia": "6"}, {"da": "fe80::1%x"}, {"da": "$(x)"},
                  {"proto": "tutti", "porta": "80"}, {"proto": "icmp", "sorgente": "80"}, {"proto": "tcpudp", "porta": "0"}, {"proto": "tcpudp", "porta": "9-1"}, {"proto": "tcpudp", "porta": "80 accept"},
                  {"proto": "tutti", "nome": 'a"b'}, {"da": "geo:IT", "a": "geo:FR", "famiglia": "4"}):
            with self.assertRaises(regole.ErroreModulo, msg=f):
                parole(**f)

    def test_log_della_protezione_dos(self):
        v = regole.voce_log("2026-12-24T10:00:00 fw kernel: DOS_SYN_SRC : IN=b OUT= SRC=203.0.113.9 DST=8.8.8.8 PROTO=TCP SPT=1 DPT=443")
        self.assertEqual((v["motivo"], v["scartato"]), ("DOS_SYN_SRC", True))

    def test_differenze(self):
        d = regole.differenze("diff -ruN version-1/filter/a now/filter/a\n--- version-1/filter/a\tx\n+++ now/filter/a\tx\n"
                              "@@ -1,2 +1 @@\n uguale\n--- tolta\n+messa\ndiff -ruN version-1/b now/b\nBinary files differ")
        self.assertEqual(d, [{"nome": "filter/a", "righe": [("punto", "@@ -1,2 +1 @@"), ("", " uguale"), ("meno", "--- tolta"), ("piu", "+messa")]},
                             {"nome": "b", "righe": [("", "Binary files differ")]}])
        self.assertEqual(regole.differenze(""), [])

    def test_scartati(self):
        riga = "2026-12-24T10:00:00 fw kernel: INPUT_DROP : IN=ens19 OUT= SRC={} DST=ff02::1 PROTO=UDP SPT=1 DPT=5678"
        s = regole.scartati("\n".join([riga.format("fe80:0000:0000:0000:0a55:31ff:fe26:7765")] * 2 + [riga.format("10.0.0.9")]))
        self.assertEqual([(x["breve"], x["n"], x["porte"]) for x in s], [("fe80::a55:31ff:fe26:7765", 2, "5678"), ("10.0.0.9", 1, "5678")])

    def test_host(self):
        for no in ("-oProxyCommand=x", "a b", "a;b", "", "a@b"):
            self.assertIsNone(HOST.fullmatch(no), no)


class BloccoDaBlueView(unittest.TestCase):
    def test_dati_controllati(self):
        self.assertIsNone(regole.proposta_blocco({"what": "ip", "remote": "1.2.3.4; reboot"}))
        self.assertIsNone(regole.proposta_blocco({"what": "rm", "remote": "1.2.3.4"}))
        self.assertIsNone(regole.proposta_blocco({"what": "connection", "remote": "1.2.3.4"}))        # manca il dispositivo
        p = regole.proposta_blocco({"what": "connection", "remote": "203.0.113.9", "host": "10.0.0.5", "port": "99999",
                                    "proto": "icmp", "chain": "lan2xyz", "remote_name": 'x" ; drop', "dir": "out"})
        self.assertEqual((p["port"], p["proto"], p["chain"], p["remote_name"]), ("", "", "", "x  drop"))

    def test_scelte(self):
        tutte = {"lan2wan", "wan2lan", "wan2fw", "lan2fw"}
        p = regole.proposta_blocco({"what": "connection", "remote": "203.0.113.9", "host": "10.0.0.5", "port": "22",
                                    "proto": "tcp", "chain": "lan2wan", "dir": "out"})
        s = {x["id"]: x for x in regole.scelte_blocco(p, tutte)}
        self.assertEqual(regole.scelte_blocco(p, tutte)[0]["id"], "connection-lan2wan")            # prima quella chiesta
        self.assertEqual((s["connection-lan2wan"]["modulo"]["da"], s["connection-lan2wan"]["modulo"]["a"]), ("10.0.0.5", "203.0.113.9"))
        self.assertEqual(s["ip-lan2wan"]["modulo"]["testo"], 'ip daddr 203.0.113.9 counter drop comment "BlueView blocco 203.0.113.9"')
        self.assertEqual(set(s), {"connection-lan2wan", "ip-lan2wan", "host-lan2wan"})            # solo la catena vista
        # dal Globo: IP pubblico diretto al firewall -> wan2fw, sorgente
        p = regole.proposta_blocco({"what": "ip", "remote": "198.51.100.7", "chains": "wan2fw,bogus2x"})
        s = regole.scelte_blocco(p, tutte)
        self.assertEqual([(x["zona"], x["modulo"]["testo"].split()[1]) for x in s], [("wan2fw", "saddr")])
        p = regole.proposta_blocco({"what": "ip", "remote": "2001:db8::1"})                       # catena sconosciuta
        self.assertEqual([x["zona"] for x in regole.scelte_blocco(p, tutte)], ["wan2fw", "wan2lan", "lan2wan"])
        self.assertTrue(regole.scelte_blocco(p, tutte)[0]["modulo"]["testo"].startswith("ip6 saddr"))


@unittest.skipUnless(Path("/usr/sbin/sshd").exists(), "manca sshd")
class UnaConnessione(unittest.TestCase):
    """Con un sshd vero, su questo PC e senza root: quante connessioni si aprono."""
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(tmp.cleanup)
        self.d = Path(tmp.name)
        crea_chiave(self.d)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.d / "host")], check=True)
        (self.d / "comando").write_text('#!/bin/sh\ncase "$SSH_ORIGINAL_COMMAND" in lento) sleep 1 ;; esac\necho \'{"ok":true}\'\n')
        (self.d / "comando").chmod(0o700)
        (self.d / "chiavi").write_text(f'restrict,command="{self.d}/comando" ' + (self.d / "id_ed25519.pub").read_text())
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.porta = s.getsockname()[1]
        self.avvia()
        self.addCleanup(lambda: (self.f.chiudi(), self.sshd.terminate(), self.sshd.wait()))
        for cosa, valore in (("UTENTE", getpass.getuser()), ("APERTA", 3)):
            p = mock.patch(f"firewebbo.firewall.{cosa}", valore)
            p.start()
            self.addCleanup(p.stop)
        self.f = Firewall("127.0.0.1", self.porta, self.d)

    def avvia(self):
        self.sshd = subprocess.Popen(["/usr/sbin/sshd", "-D", "-f", "/dev/null", "-E", str(self.d / "log"), "-p", str(self.porta), "-h", str(self.d / "host"),
                                      *(x for o in ("ListenAddress=127.0.0.1", "UsePAM=no", "StrictModes=no", "PidFile=none", "MaxSessions=3", "LogLevel=VERBOSE",
                                                    f"AuthorizedKeysFile={self.d}/chiavi") for x in ("-o", o))], stderr=subprocess.DEVNULL)
        for _ in range(50):
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", self.porta)) == 0:
                    return
            time.sleep(0.1)

    def connessioni(self):
        return (self.d / "log").read_text().count("Accepted publickey")

    def insieme(self, *comandi):
        """Ognuno con il suo Firewall, come processi diversi."""
        with ThreadPoolExecutor(len(comandi)) as t:
            return list(t.map(lambda c: Firewall("127.0.0.1", self.porta, self.d).esegui(c), comandi))

    def test_una_per_tutti_i_comandi(self):
        self.assertEqual(self.insieme("a", "b", "c"), [{"ok": True}] * 3)
        for _ in range(5):
            self.f.esegui("status")
        self.assertEqual(self.connessioni(), 1)
        self.f.esegui("confirm")                                # la prova che si entra ancora
        self.assertEqual(self.connessioni(), 2)
        self.f.esegui("apply", "60")
        self.assertEqual(self.connessioni(), 2)
        self.f.esegui("status")                                 # dopo Applica: nuova
        self.f.esegui("status")
        self.assertEqual(self.connessioni(), 3)

    def test_applica_non_ferma_le_letture_in_corso(self):
        self.f.esegui("status")
        with ThreadPoolExecutor(1) as t:
            lento = t.submit(self.f.esegui, "lento")
            time.sleep(0.3)
            self.f.esegui("apply", "60")
            self.assertEqual(lento.result(), {"ok": True})

    def test_piu_comandi_di_quanti_ne_accetta_una_connessione(self):
        self.assertEqual(self.insieme(*["lento"] * 6), [{"ok": True}] * 6)      # MaxSessions=3: gli altri si collegano da soli

    def test_connessione_caduta(self):
        self.f.esegui("status")
        pid = int(re.search(r"pid=(\d+)", subprocess.run(self.f.ssh("-O", "check", presa=self.f.presa), capture_output=True, text=True).stderr)[1])
        os.kill(pid, 9)
        self.assertEqual(self.f.esegui("status"), {"ok": True})
        self.assertEqual(self.connessioni(), 2)

    def test_spento_e_poi_acceso(self):
        self.sshd.terminate()
        self.sshd.wait()
        with self.assertRaisesRegex(NonRaggiungibile, "SSH rifiutato"):
            self.insieme("a", "b", "c")
        self.avvia()
        self.assertEqual(self.f.esegui("status"), {"ok": True})

    def test_si_chiude_da_sola(self):
        """Dopo Applica la vecchia, e senza comandi per un po' anche l'altra: non ne restano in giro."""
        vive = lambda: subprocess.run(["pgrep", "-f", f"^ssh.*{self.d}/ssh-"], capture_output=True, text=True).stdout.split()
        self.f.esegui("status")
        self.f.esegui("apply", "60")
        self.f.esegui("status")
        self.assertEqual(len(vive()), 1)                         # quella di prima di Applica è già chiusa
        for _ in range(100):
            if not vive():
                break
            time.sleep(0.1)
        self.assertEqual(vive(), [])
        self.assertEqual(self.f.esegui("status"), {"ok": True})

    def test_percorso_troppo_lungo(self):
        self.f.presa = self.d / ("x" * 90)
        self.f.esegui("status")
        self.f.esegui("status")
        self.assertEqual(self.connessioni(), 2)                 # senza condividere, ma funziona


class Pagine(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.d = Path(cls.tmp.name)
        subprocess.run(["bash", "-c", f'. demo/prepara.sh "{cls.d}"'], cwd=RADICE, check=True)
        os.environ["PATH"] = f"{cls.d}/bin:{os.environ['PATH']}"
        os.environ["FIREWEBBO_DATI"] = str(cls.d / "dati")
        firewebbo.SECONDI_PROVA = 10
        cls.app = firewebbo.crea_app()
        with cls.app.app_context():
            db.scrivi("INSERT INTO utenti (nome, password, ruolo) VALUES ('ada', ?, 'amministratore')", generate_password_hash(PASSWORD))
            db.scrivi("INSERT INTO firewall (nome, host) VALUES ('Prova', 'demo.locale')")

    @classmethod
    def tearDownClass(cls):
        os.kill(int((cls.d / "rete.pid").read_text()), 15)
        cls.tmp.cleanup()

    def setUp(self):
        self.c = self.app.test_client()
        with self.app.app_context():
            db.scrivi("DELETE FROM accessi_falliti")
        self.entra()

    def gettone(self):
        with self.c.session_transaction() as s:
            return s.get("csrf", "")

    def entra(self, password=PASSWORD):
        self.c.get("/entra")
        return self.manda("/entra", nome="ada", password=password)

    def manda(self, dove, **campi):
        return self.c.post(dove, data={"csrf": self.gettone(), **campi}, follow_redirects=True)

    def pagina(self, dove):
        r = self.c.get(dove, follow_redirects=True)
        self.assertEqual(r.status_code, 200)
        return r.get_data(as_text=True)

    def file(self, zona):
        return (self.d / "etc/firewallo/filter" / zona).read_text()

    def attive(self):
        return subprocess.run(["nsenter", "-t", (self.d / "rete.pid").read_text().strip(), "-U", "-n", "--preserve-credentials",
                               "/usr/sbin/nft", "list", "ruleset"], capture_output=True, text=True).stdout

    def test_senza_accesso_non_si_vede_e_non_si_cambia_niente(self):
        altro = self.app.test_client()
        for dove in ("/", "/regole/lan2wan", "/registro", "/firewall", "/account"):
            self.assertEqual(altro.get(dove).headers["Location"], "/entra")
        self.assertEqual(altro.post("/applica").status_code, 400)
        prima = self.file("lan2wan")
        self.assertEqual(self.c.post("/regole/lan2wan/aggiungi", data={"proto": "tcp", "porta": "1"}).status_code, 400)
        self.assertEqual(self.file("lan2wan"), prima)

    def test_in_inglese_non_resta_italiano(self):
        """Apre tutte le pagine in inglese: nessun testo, titolo o etichetta deve essere rimasto in italiano."""
        self.addCleanup(self.manda, "/lingua", lingua="it")
        self.addCleanup(self.manda, "/rete", LANG="it")
        self.manda("/rete", LANG="en")                          # i messaggi che arrivano da Firewallo
        self.pagina("/")
        self.manda("/regole/lan2wan/aggiungi", proto="tcp", porta="443", nome="prova lingua", azione="accept")
        self.manda("/lingua", lingua="en")
        en = lingua.TESTI["en"]
        italiani = {k for k, v in en.items() if k not in en.values()}
        parole = re.compile(r"\b(che|non|della|delle|degli|dalla|dal|nella|sono|quando|regole|regola|porta|indirizzo|più|è|così|senza|con)\b", re.I)
        miei = re.compile("^(prova lingua|gestionale|niente social|sito web)$")      # nomi di regole: dati, non testi
        aperte, coda, rimasti = set(), ["/"], set()
        while coda:
            dove = coda.pop()
            r = self.c.get(dove, follow_redirects=True)
            if r.status_code != 200 or not r.mimetype.startswith("text/html"):
                continue
            p = r.get_data(as_text=True)
            for x in re.findall(r'href="(/[^"#]*)', p):
                x = html.unescape(x)
                forma = re.sub(r"\d+", "0", x.split("?")[0]) + "?" + ",".join(re.findall(r"(\w+)=", x))
                if forma not in aperte and not x.startswith(("/static", "/file")):
                    aperte.add(forma)
                    coda.append(x)
            p = re.sub(r"<(pre|textarea|script|code)\b.*?</\1>|<[^>]*class=\"[^\"]*mono[^>]*>[^<]*", "", p, flags=re.S)
            p = re.sub(r'<button[^>]*lang="it".*?</button>', "", p, flags=re.S)
            visti = re.findall(r">([^<]+)<", p) + re.findall(r'(?:title|aria-label|placeholder|data-attesa)="([^"]+)"', p)
            for v in {html.unescape(x).strip() for x in visti}:
                if v and not miei.search(v) and (v in italiani or parole.search(v)):
                    rimasti.add((v, dove))
        self.assertEqual("\n".join(f"{d}: {v}" for v, d in sorted(rimasti)), "")
        self.assertGreater(len(aperte), 25)

    def test_troppi_tentativi(self):
        self.manda("/esci")
        for _ in range(5):
            self.assertIn("sbagliati", self.entra("no").get_data(as_text=True))
        self.assertEqual(self.entra().status_code, 429)

    # ---------- utenti, ruoli e accessi ----------
    def altro(self, nome, ruolo="lettura", **campi):
        """Un altro browser, con un utente nuovo già entrato."""
        with self.app.app_context():
            n = db.scrivi("INSERT INTO utenti (nome, password, ruolo) VALUES (?,?,?)", nome, generate_password_hash(PASSWORD), ruolo)
        self.addCleanup(self.via, n)
        c = self.app.test_client()
        self.accedi(c, nome)
        return n, c

    def via(self, n):
        with self.app.app_context():
            db.scrivi("DELETE FROM sessioni WHERE utente=?", n)
            db.scrivi("DELETE FROM recupero WHERE utente=?", n)
            db.scrivi("DELETE FROM utenti WHERE id=?", n)

    def accedi(self, c, nome, password=PASSWORD):
        c.get("/entra")
        self.posta(c, "/entra", nome=nome, password=password)
        c.get("/account")                                       # la prima pagina crea il csrf nuovo

    def posta(self, c, dove, **campi):
        with c.session_transaction() as s:
            gettone = s.get("csrf", "")
        return c.post(dove, data={"csrf": gettone, **campi})

    def test_ogni_pagina_ha_un_ruolo(self):
        elenchi = (utenti.SENZA_ACCESSO, utenti.LETTURA, utenti.OPERATORE, utenti.AMMINISTRATORE, utenti.DI_TUTTO)
        self.assertEqual(sorted(r for e in elenchi for r in e), sorted({r.endpoint for r in self.app.url_map.iter_rules()}))
        self.assertEqual(utenti.serve("pagina_dimenticata"), "amministratore")
        self.assertTrue(utenti.di_tutto("pagina_dimenticata"))
        # il numero nell'indirizzo è un firewall, tranne per gli utenti: se no non verrebbe controllato
        self.assertEqual({r.endpoint for r in self.app.url_map.iter_rules() if "numero" in r.arguments}, utenti.NELL_INDIRIZZO | {"utente_azione"})

    def test_ruoli_su_ogni_comando(self):
        """Ogni modulo, mandato da chi non può: rifiutato, e il firewall non viene nemmeno chiamato."""
        _, lettura = self.altro("lea")
        _, operatore = self.altro("ugo", "operatore")
        valori = {"zona": "lan2wan", "nome": "conf", "n": 1, "numero": 1, "tipo": "regola", "come": "reset", "azione": "togli", "quale": "ping", "prova": "ab12"}
        provati = 0
        with mock.patch("firewebbo.firewall.Firewall.esegui", side_effect=AssertionError("comando partito")):
            for r in self.app.url_map.iter_rules():
                if "POST" not in r.methods or r.endpoint in utenti.SENZA_ACCESSO | {"account", "esci", "sessione_chiudi", "secondo_azione"}:
                    continue
                with self.app.test_request_context():
                    dove = r.build({k: v for k, v in valori.items() if k in r.arguments})[1]
                minimo = utenti.serve(r.endpoint, True, "togli")
                self.assertNotEqual(minimo, "lettura", dove)
                self.assertEqual(self.posta(lettura, dove).status_code, 403, dove)
                if minimo == "amministratore":
                    self.assertEqual(self.posta(operatore, dove).status_code, 403, dove)
                provati += 1
            for c in (lettura, operatore):
                for dove in ("/file", "/file/conf", "/backup", "/utenti", "/blueview/conferma"):
                    self.assertEqual(c.get(dove).status_code, 403, dove)
        self.assertGreater(provati, 35)
        self.assertEqual(self.posta(operatore, "/regole/lan2wan/aggiungi", proto="tcp", porta="8181", azione="accept", nome="di ugo").status_code, 302)
        self.assertIn("di ugo", self.file("lan2wan"))
        self.assertEqual(self.posta(lettura, "/firewall/1/scegli").status_code, 302)

    def test_ruoli_nessun_link_vietato(self):
        """Chi può meno non trova collegamenti che poi lo respingono."""
        for nome, ruolo in (("lea2", "lettura"), ("ugo2", "operatore")):
            _, c = self.altro(nome, ruolo)
            aperte, coda, vietati = set(), ["/"], []
            while coda:
                dove = coda.pop()
                r = c.get(dove, follow_redirects=True)
                if r.status_code == 403:
                    vietati.append(dove)
                for x in re.findall(r'<a (?![^>]*hidden)[^>]*href="(/[^"#]*)"', r.get_data(as_text=True)):
                    x = x.replace("&amp;", "&")
                    forma = re.sub(r"\d+", "0", x.split("?")[0])
                    if not x.startswith("/static") and forma not in aperte:
                        aperte.add(forma)
                        coda.append(x)
            self.assertEqual(vietati, [], ruolo)
            self.assertGreater(len(aperte), 15)

    def alcuni(self, nome, **ruoli):
        """Un utente con un ruolo su qualche firewall, già entrato, e i numeri di Prova, Beta e Gamma."""
        with self.app.app_context():
            for f in ("Beta", "Gamma"):
                if not db.riga("SELECT 1 FROM firewall WHERE nome=?", f):
                    self.addCleanup(self.con_db_scrivi, "DELETE FROM firewall WHERE id=?", db.scrivi("INSERT INTO firewall (nome, host) VALUES (?,?)", f, f"{f.lower()}.locale"))
            numeri = {f["nome"]: f["id"] for f in db.righe("SELECT * FROM firewall")}
        n, c = self.altro(nome, "alcuni")
        self.assertIn("Ruolo cambiato", self.manda(f"/utenti/{n}/ruolo", ruolo="alcuni", **{f"firewall_{numeri[k]}": r for k, r in ruoli.items()}).get_data(as_text=True))
        self.addCleanup(self.con_db_scrivi, "DELETE FROM permessi WHERE utente=?", n)
        return n, c, numeri

    def scegli(self, c, numero):
        return self.posta(c, f"/firewall/{numero}/scegli").status_code

    def test_alcuni_firewall_gli_altri_non_esistono(self):
        n, c, f = self.alcuni("pia", Prova="amministratore", Beta="lettura")
        with self.app.app_context():
            for nome in ("Prova", "Beta", "Gamma"):
                db.registra("ada", nome, "Regole applicate", f"fatto-su-{nome}")
        visto = ""
        self.scegli(c, f["Prova"])
        for dove in ("/", "/firewall", "/registro", "/registro?quali=tutti", "/registro?quali=accessi", "/account", "/blueview", "/strumenti"):
            r = c.get(dove)
            self.assertEqual(r.status_code, 200, dove)
            visto += r.get_data(as_text=True)
        self.assertIn("fatto-su-Beta", visto)
        self.assertNotIn("Gamma", visto)
        self.assertNotIn("gamma.locale", visto)
        g = f["Gamma"]
        with mock.patch("firewebbo.firewall.Firewall.esegui", side_effect=AssertionError("comando partito")), \
                mock.patch("firewebbo.firewall.contatori", side_effect=AssertionError("letto")):
            for dove in (f"/traffico/{g}", f"/strumenti/{g}/prova/ab12"):
                self.assertEqual(c.get(dove).status_code, 404, dove)
            for dove in (f"/firewall/{g}/scegli", f"/strumenti/{g}/ping/avvia", f"/strumenti/{g}/prova/ab12/ferma"):
                self.assertEqual(self.posta(c, dove).status_code, 404, dove)
            # Beta la vede, ma da lì non lancia niente; e il numero nell'indirizzo conta più di quello scelto
            self.assertEqual(self.posta(c, f"/strumenti/{f['Beta']}/ping/avvia").status_code, 403)
            self.assertEqual(c.get(f"/strumenti/{f['Beta']}/prova/ab12").status_code, 403)
        with c.session_transaction() as s:                      # un numero rimasto nella sessione non basta
            s["firewall"] = g
        self.assertNotIn("Gamma", c.get("/account").get_data(as_text=True))

    def test_alcuni_firewall_il_ruolo_cambia_con_il_firewall(self):
        n, c, f = self.alcuni("rea", Prova="amministratore", Beta="lettura", Gamma="operatore")
        attesi = {"Prova": (200, 200), "Beta": (403, 403), "Gamma": (200, 403)}
        with mock.patch("firewebbo.firewall.Firewall.apri", side_effect=NonRaggiungibile("spento")):
            for nome, codici in attesi.items():
                self.assertEqual(self.scegli(c, f[nome]), 302)
                self.assertEqual((c.get("/regole/nuova").status_code, c.get("/backup").status_code), codici, nome)
                self.assertEqual("Sola lettura</span>" in c.get("/").get_data(as_text=True), nome == "Beta")
            self.scegli(c, f["Beta"])
            self.assertEqual(self.posta(c, "/regole/lan2wan/aggiungi", proto="tcp", porta="1", azione="accept").status_code, 403)
        # Amministratore di un firewall: utenti e firewall collegati restano di chi amministra tutto
        self.scegli(c, f["Prova"])
        for dove, campi in (("/utenti/crea", {"nome": "zed", "ruolo": "amministratore"}), (f"/utenti/{n}/ruolo", {"ruolo": "amministratore"}), ("/utenti/secondo-fattore", {}),
                            ("/firewall/aggiungi", {"nome": "Y", "host": "192.0.2.9"}), (f"/firewall/{f['Prova']}/togli", {})):
            self.assertEqual(self.posta(c, dove, **campi).status_code, 403, dove)
        self.assertEqual(c.get("/utenti").status_code, 403)
        p = c.get("/firewall").get_data(as_text=True)
        self.assertNotIn("/togli", p)
        self.assertNotIn("ssh-ed25519", p)
        self.assertEqual(self.posta(c, "/regole/lan2wan/aggiungi", proto="tcp", porta="8282", azione="accept", nome="di rea").status_code, 302)
        self.assertIn("di rea", self.file("lan2wan"))

    def test_alcuni_firewall_tolto_vale_subito(self):
        n, c, f = self.alcuni("noa", Prova="operatore", Beta="lettura")
        self.assertEqual(self.scegli(c, f["Prova"]), 302)
        self.manda(f"/utenti/{n}/ruolo", ruolo="alcuni", **{f"firewall_{f['Beta']}": "lettura"})
        self.assertEqual(c.get(f"/traffico/{f['Prova']}").status_code, 404)
        self.assertEqual(c.get("/regole/nuova").status_code, 403)
        self.assertNotIn("Prova", c.get("/firewall").get_data(as_text=True))
        # senza scegliere niente non cambia niente, e i valori strani non contano
        for campi in ({}, {f"firewall_{f['Prova']}": "capo"}, {"firewall_999": "amministratore"}):
            self.assertIn("almeno un firewall", self.manda(f"/utenti/{n}/ruolo", ruolo="alcuni", **campi).get_data(as_text=True))
        self.assertEqual(c.get("/firewall").status_code, 200)
        # scollegato il suo ultimo firewall resta senza, anche se uno nuovo ne prende il numero
        self.manda(f"/firewall/{f['Gamma']}/togli")
        self.manda(f"/firewall/{f['Beta']}/togli")
        with self.app.app_context():
            db.scrivi("INSERT INTO firewall (id, nome, host) VALUES (?, 'Nuovo', 'nuovo.locale')", f["Beta"])
        self.addCleanup(self.con_db_scrivi, "DELETE FROM firewall WHERE nome='Nuovo'")
        r = c.get("/", follow_redirects=True)
        self.assertIn("Non hai ancora nessun firewall", r.get_data(as_text=True))
        self.assertNotIn("Nuovo", r.get_data(as_text=True))
        for dove in ("/account", "/registro", "/blueview", "/regole", "/log", "/firewall", "/account/secondo"):
            self.assertIn(c.get(dove).status_code, (200, 302), dove)
        self.assertEqual(c.get("/backup").status_code, 403)
        # e da tutti: di nuovo ogni firewall, senza permessi vecchi in giro
        self.manda(f"/utenti/{n}/ruolo", ruolo="lettura")
        self.assertIn("Nuovo", c.get("/firewall").get_data(as_text=True))
        with self.app.app_context():
            self.assertIsNone(db.riga("SELECT 1 FROM permessi WHERE utente=?", n))

    def test_alcuni_firewall_utente_nuovo(self):
        _, _, f = self.alcuni("eli", Beta="lettura")
        self.assertIn("almeno un firewall", self.manda("/utenti/crea", nome="tea", ruolo="alcuni").get_data(as_text=True))
        p = self.manda("/utenti/crea", nome="tea", ruolo="alcuni", **{f"firewall_{f['Gamma']}": "operatore"}).get_data(as_text=True)
        self.assertIn("<div>Gamma: Operatore</div>", p)
        self.assertIn("tea (Gamma: operatore)", self.pagina("/registro?quali=accessi"))
        with self.app.app_context():
            n = db.riga("SELECT id FROM utenti WHERE nome='tea'")["id"]
        self.assertIn("Utente eliminato", self.manda(f"/utenti/{n}/elimina").get_data(as_text=True))
        with self.app.app_context():
            self.assertIsNone(db.riga("SELECT 1 FROM permessi WHERE utente=?", n))

    def test_alcuni_firewall_nessun_link_vietato(self):
        _, c, f = self.alcuni("ari", Prova="amministratore", Beta="lettura")
        self.scegli(c, f["Prova"])
        aperte, coda = set(), ["/"]
        while coda:
            dove = coda.pop()
            r = c.get(dove, follow_redirects=True)
            self.assertNotIn(r.status_code, (403, 404), dove)
            for x in re.findall(r'<a (?![^>]*hidden)[^>]*href="(/[^"#]*)"', r.get_data(as_text=True)):
                x = x.replace("&amp;", "&")
                forma = re.sub(r"\d+", "0", x.split("?")[0])
                if not x.startswith("/static") and forma not in aperte:
                    aperte.add(forma)
                    coda.append(x)
        self.assertGreater(len(aperte), 20)

    def test_alcuni_firewall_consenso_di_blueview(self):
        """Il consenso vale per il firewall della richiesta: se intanto il ruolo lì è cambiato, la chiave non si salva."""
        n, c, f = self.alcuni("ode", Prova="amministratore", Beta="amministratore")
        for ruolo, salvata in (("operatore", ""), ("amministratore", "k" * 43)):
            self.manda(f"/utenti/{n}/ruolo", ruolo="alcuni", **{f"firewall_{f['Prova']}": "amministratore", f"firewall_{f['Beta']}": "amministratore"})
            self.scegli(c, f["Beta"])
            self.assertEqual(self.posta(c, "/blueview/collega", indirizzo="https://bv.example").status_code, 200)
            with c.session_transaction() as s:
                stato = s["abbina"]["stato"]
            self.scegli(c, f["Prova"])
            self.manda(f"/utenti/{n}/ruolo", ruolo="alcuni", **{f"firewall_{f['Prova']}": "amministratore", f"firewall_{f['Beta']}": ruolo})
            self.posta(c, "/blueview/conferma", state=stato, id="beta", key="k" * 43)
            with self.app.app_context():
                self.assertEqual(db.riga("SELECT blueview_chiave FROM firewall WHERE id=?", f["Beta"])[0], salvata)

    def test_sola_lettura_non_vede_la_chiave_di_blueview(self):
        with self.app.app_context():
            db.scrivi("UPDATE firewall SET blueview='https://bv.example/', blueview_id='prova', blueview_chiave=? WHERE nome='Prova'", "k" * 43)
        self.addCleanup(self.manda, "/blueview", indirizzo="")
        _, c = self.altro("lea3")
        p = c.get("/blueview").get_data(as_text=True)
        self.assertNotIn("k" * 43, p)
        self.assertIn("k" * 43, self.pagina("/blueview"))
        corpo = re.search(r"/embed\?t=[\w-]+\.([\w-]+)\.", p)[1]
        dati = json.loads(base64.urlsafe_b64decode(corpo + "=" * (-len(corpo) % 4)))
        self.assertEqual((dati["actions"], dati["origin"]), ([], "http://localhost"))           # guarda, ma non propone blocchi

    def test_utente_nuovo_sceglie_la_password(self):
        p = self.manda("/utenti/crea", nome="gio", ruolo="operatore").get_data(as_text=True)
        provvisoria = re.search(r'id="provvisoria" readonly value="([^"]+)"', p)[1]
        with self.app.app_context():
            n = db.riga("SELECT id FROM utenti WHERE nome='gio'")["id"]
        self.addCleanup(self.via, n)
        self.assertNotIn(provvisoria, self.pagina("/utenti") + self.pagina("/registro?quali=accessi"))
        self.assertIn("già un utente", self.manda("/utenti/crea", nome="gio", ruolo="lettura").get_data(as_text=True))
        for nome, ruolo in (("", "lettura"), ("a b", "lettura"), ("x" * 41, "lettura"), ("<b>", "lettura"), ("ivo", "capo")):
            self.assertIn("Servono un ruolo", self.manda("/utenti/crea", nome=nome, ruolo=ruolo).get_data(as_text=True))
        c = self.app.test_client()
        self.accedi(c, "gio", provvisoria)
        for dove in ("/", "/regole/lan2wan", "/traffico/1"):
            self.assertEqual(c.get(dove).headers["Location"], "/account")
        self.assertEqual(self.posta(c, "/applica").headers["Location"], "/account")
        self.posta(c, "/account", vecchia=provvisoria, nuova=provvisoria, ripeti=provvisoria)     # la stessa non vale
        self.assertEqual(c.get("/").status_code, 302)
        self.posta(c, "/account", vecchia=provvisoria, nuova="una mia password", ripeti="una mia password")
        self.assertEqual(c.get("/").status_code, 200)
        # reimpostata: fuori subito, e quella di prima non vale più
        self.assertIn('id="provvisoria"', self.manda(f"/utenti/{n}/password").get_data(as_text=True))
        self.assertEqual(c.get("/").headers["Location"], "/entra")
        self.accedi(c, "gio", "una mia password")
        self.assertEqual(c.get("/").headers["Location"], "/entra")

    def test_ruolo_e_disattivato_valgono_subito(self):
        n, c = self.altro("eva", "operatore")
        self.assertEqual(c.get("/regole/nuova").status_code, 200)
        self.assertIn("Ruolo cambiato: eva", self.manda(f"/utenti/{n}/ruolo", ruolo="lettura").get_data(as_text=True))
        self.assertEqual(c.get("/regole/nuova").status_code, 403)
        self.manda(f"/utenti/{n}/disattiva")
        self.assertEqual(c.get("/").headers["Location"], "/entra")
        self.accedi(c, "eva")
        self.assertEqual(c.get("/").headers["Location"], "/entra")
        self.manda(f"/utenti/{n}/attiva")
        self.accedi(c, "eva")
        self.assertEqual(c.get("/").status_code, 200)
        self.manda(f"/utenti/{n}/elimina")
        self.assertEqual(c.get("/").headers["Location"], "/entra")
        self.assertIn("Utente eliminato", self.pagina("/registro?quali=accessi"))

    def test_resta_sempre_un_amministratore(self):
        with self.app.app_context():
            ada = db.riga("SELECT id FROM utenti WHERE nome='ada'")["id"]
        for azione in ("disattiva", "elimina", "password", "ruolo"):
            self.assertIn("solo un altro amministratore", self.manda(f"/utenti/{ada}/{azione}", ruolo="lettura").get_data(as_text=True))
        # due amministratori che si tolgono a vicenda: il secondo comando arriva quando il primo è già disattivato
        n, c = self.altro("ivo", "amministratore")
        with self.app.app_context():
            db.scrivi("UPDATE utenti SET attivo=0 WHERE id=?", ada)
            gia_letto = dict(db.riga("SELECT utenti.*, 0 AS sessione, 0 AS vista FROM utenti WHERE id=?", ada), attivo=1)
        try:
            with mock.patch("firewebbo.utenti.di_chi", return_value=gia_letto):
                for azione in ("disattiva", "elimina", "ruolo"):
                    self.assertIn("almeno un amministratore", self.manda(f"/utenti/{n}/{azione}", ruolo="lettura").get_data(as_text=True))
        finally:
            with self.app.app_context():
                db.scrivi("UPDATE utenti SET attivo=1 WHERE id=?", ada)
        self.assertEqual(c.get("/utenti").status_code, 200)

    def test_accessi_si_chiudono_davvero(self):
        n, c = self.altro("noa")
        copia = self.app.test_client()                          # il cookie rubato
        copia.set_cookie("firewebbo", c.get_cookie("firewebbo").value)
        self.assertEqual(copia.get("/account").status_code, 200)
        with c.session_transaction() as s, self.app.app_context():
            self.assertNotIn(s["gettone"], str([tuple(r) for r in db.righe("SELECT * FROM sessioni")]))
        self.posta(c, "/esci")
        self.assertEqual(copia.get("/account").headers["Location"], "/entra")
        # scadenze: un'ora ferma, dodici in tutto. Il traffico in diretta non conta come attività
        for campo, quanto in (("vista", utenti.FERMO), ("creata", utenti.MASSIMO)):
            self.accedi(c, "noa")
            with self.app.app_context():
                db.scrivi(f"UPDATE sessioni SET {campo}=? WHERE utente=?", int(time.time()) - quanto + 30, n)
                prima = db.riga("SELECT vista FROM sessioni WHERE utente=?", n)["vista"]
                with mock.patch("firewebbo.firewall.contatori", return_value=({}, 0)):
                    self.assertEqual(c.get("/traffico/1").status_code, 200)
                self.assertEqual(db.riga("SELECT vista FROM sessioni WHERE utente=?", n)["vista"], prima)
                db.scrivi(f"UPDATE sessioni SET {campo}={campo}-60 WHERE utente=?", n)
            self.assertEqual(c.get("/account").headers["Location"], "/entra", campo)
        # un altro utente non può chiudere i miei, un amministratore sì
        self.accedi(c, "noa")
        with self.app.app_context():
            mia = db.riga("SELECT sessioni.id FROM sessioni JOIN utenti ON utenti.id=utente WHERE nome='ada' ORDER BY sessioni.id DESC")["id"]
            sua = db.riga("SELECT id FROM sessioni WHERE utente=? ORDER BY id DESC", n)["id"]
        self.assertEqual(self.posta(c, "/account/sessioni", numero=mia).status_code, 403)
        self.assertEqual(self.c.get("/account").status_code, 200)
        self.manda("/account/sessioni", numero=sua, torna="utenti")
        self.assertEqual(c.get("/account").headers["Location"], "/entra")

    def test_utenti_di_prima_restano_amministratori(self):
        f = self.d / "vecchio.db"
        con = sqlite3.connect(f)
        con.execute("CREATE TABLE utenti (id INTEGER PRIMARY KEY, nome TEXT NOT NULL UNIQUE, password TEXT NOT NULL)")
        con.execute("INSERT INTO utenti (nome, password) VALUES ('vecchio', 'x')")
        con.commit()
        con.close()
        for _ in range(2):                                      # la seconda volta non deve promuovere chi è arrivato dopo
            db.crea(f)
            con = sqlite3.connect(f)
            trovati = con.execute("SELECT nome, ruolo, attivo, cambia FROM utenti ORDER BY id").fetchall()
            con.execute("INSERT OR IGNORE INTO utenti (nome, password) VALUES ('nuovo', 'x')")
            con.commit()
            con.close()
        self.assertEqual(trovati, [("vecchio", "amministratore", 1, 0), ("nuovo", "lettura", 1, 0)])

    def test_utente_da_terminale(self):
        n, c = self.altro("tea")
        with self.app.app_context():
            db.scrivi("UPDATE utenti SET attivo=0 WHERE id=?", n)
        r = self.app.test_cli_runner().invoke(args=["utente"], input="tea\nnuova-password-1\nnuova-password-1\n")
        self.assertEqual(r.exit_code, 0, r.output)
        self.accedi(c, "tea", "nuova-password-1")
        self.assertEqual((c.get("/account").status_code, c.get("/utenti").status_code), (200, 403))    # riattivata, stesso ruolo
        r = self.app.test_cli_runner().invoke(args=["utente"], input="capo\nnuova-password-1\nnuova-password-1\n")
        with self.app.app_context():
            capo = db.riga("SELECT * FROM utenti WHERE nome='capo'")
        self.addCleanup(self.via, capo["id"])
        self.assertEqual(capo["ruolo"], "amministratore")

    # ---------- password e registro degli accessi ----------
    def test_password_deboli(self):
        for p in ("password1234567", "Password123456!!", "123456789012345", "a" * 20, "pippopippopippo", "ada123456789012", "Firewebbo-2026-!", "qwertyuiopasdfg", "corta"):
            self.assertTrue(utenti.debole(p, "ada", 15), p)
        for p in ("cavallo batteria graffetta", PASSWORD, "xK9#mPq2vL7$wRt", "482915730264815", "è più lunga così"):
            self.assertIsNone(utenti.debole(p, "ada", 15), p)
        self.assertIn("almeno 15", self.manda("/account", vecchia=PASSWORD, nuova="dodici.lette", ripeti="dodici.lette").get_data(as_text=True))
        self.assertIn("troppo facile", self.manda("/account", vecchia=PASSWORD, nuova="password1234567", ripeti="password1234567").get_data(as_text=True))

    def test_password_debole_di_prima(self):
        """Chi ne ha già una corta entra, ma la cambia subito; oppure attiva il secondo fattore e la tiene."""
        for scelta in ("password", "fattore"):
            n, _ = self.altro("pia" + scelta)
            with self.app.app_context():
                db.scrivi("UPDATE utenti SET password=? WHERE id=?", generate_password_hash("dodici.lette"), n)
            c = self.app.test_client()
            self.accedi(c, "pia" + scelta, "dodici.lette")
            self.assertEqual(c.get("/").headers["Location"], "/account")
            self.assertIn("troppo debole", c.get("/account").get_data(as_text=True))
            if scelta == "password":
                self.posta(c, "/account", vecchia="dodici.lette", nuova=PASSWORD, ripeti=PASSWORD)
            else:
                self.posta(c, "/account/secondo/inizia", password="dodici.lette")
                segreto = self.con_db("SELECT totp_nuovo FROM utenti WHERE id=?", n)["totp_nuovo"]
                p = self.posta(c, "/account/secondo/attiva", codice=self.adesso_vale(segreto)).get_data(as_text=True)
                recupero = re.search(r"<li>((?:[A-Z2-9]{4}-?){3})</li>", p)[1]
                self.posta(c, "/account/secondo/togli", password="dodici.lette", codice=recupero)     # da sola non basterebbe più
                self.assertTrue(self.con_db("SELECT totp FROM utenti WHERE id=?", n)["totp"])
            self.assertEqual(c.get("/").status_code, 200, scelta)

    def test_password_provvisoria_non_si_aggira(self):
        n, c = self.altro("pio")
        with self.app.app_context():
            db.scrivi("UPDATE utenti SET cambia=1 WHERE id=?", n)
        self.assertEqual(c.get("/account/secondo").headers["Location"], "/account")          # la conosce chi gliel'ha data

    def test_registro_degli_accessi(self):
        n, c, segreto, recuperi = self.con_fattore("lia")
        self.posta(c, "/esci")
        c = self.app.test_client()
        c.environ_base["REMOTE_ADDR"] = "192.0.2.77"
        c.get("/entra")
        self.posta(c, "/entra", nome="la-mia-password-per-sbaglio", password="x")
        self.posta(c, "/entra", nome="lia", password="x")
        self.posta(c, "/entra", nome="lia", password=PASSWORD)
        self.posta(c, "/entra/codice", codice="000000")
        self.posta(c, "/entra/codice", codice=recuperi[0])
        with self.app.app_context():
            voci = [tuple(r) for r in db.righe("SELECT utente, azione, dettaglio, riuscita FROM registro WHERE indirizzo='192.0.2.77' ORDER BY id")]
        self.assertEqual(voci, [("—", "Accesso rifiutato", "nome sconosciuto", 0), ("lia", "Accesso rifiutato", "password sbagliata", 0),
                                ("lia", "Accesso rifiutato", "password giusta, codice sbagliato", 0), ("lia", "Entrato", "con un codice di recupero", 1)])
        p = self.pagina("/registro?quali=accessi")
        self.assertIn("192.0.2.77", p)
        self.assertNotIn("per-sbaglio", p)
        self.assertNotIn("Accesso rifiutato</td>", self.pagina("/registro") + self.pagina("/registro?quali=tutti"))
        c.get("/account")
        for dove in ("/registro", "/registro?quali=accessi"):                                 # solo gli amministratori
            self.assertNotIn("192.0.2.77", c.get(dove).get_data(as_text=True))
        # chi insiste: fermo, e una riga sola
        c = self.app.test_client()
        c.environ_base["REMOTE_ADDR"] = "192.0.2.78"
        c.get("/entra")
        self.assertEqual([self.posta(c, "/entra", nome="lia", password="x").status_code for _ in range(9)], [200] * 5 + [429] * 4)
        self.assertEqual(self.con_db("SELECT count(*) AS n FROM registro WHERE indirizzo='192.0.2.78'")["n"], 6)

    def test_dietro_un_proxy(self):
        visto = lambda proxy, da, *inoltrati: utenti.DietroProxy(lambda a, _: a["REMOTE_ADDR"], proxy)(
            {"REMOTE_ADDR": da, **({"HTTP_X_FORWARDED_FOR": ", ".join(inoltrati)} if inoltrati else {})}, None)
        qui = ["127.0.0.1", "::1"]
        for proxy, da, inoltrati, atteso in (
                (qui, "127.0.0.1", ["198.51.100.4"], "198.51.100.4"), (qui, "127.0.0.1", ["1.1.1.1", "198.51.100.4"], "198.51.100.4"),     # il primo è inventato
                (qui, "192.0.2.9", ["1.1.1.1"], "192.0.2.9"), (qui, "127.0.0.1", [], "127.0.0.1"), (qui, "127.0.0.1", ["<b>"], "127.0.0.1"),
                (["172.18.0.0/16"], "172.18.0.3", ["198.51.100.4", "172.18.0.9"], "198.51.100.4"), (qui, "::ffff:127.0.0.1", ["2001:db8::5"], "2001:db8::5"),
                (qui, "", ["1.1.1.1"], "")):
            self.assertEqual(visto(proxy, da, *inoltrati), atteso, (da, inoltrati))
        self.assertEqual([utenti.rete(x) for x in ("192.0.2.1", "2001:db8:1:2:3::4", "::ffff:192.0.2.1", None)], ["192.0.2.1", "2001:db8:1:2::/64", "192.0.2.1", ""])
        # con https dichiarato chi sbaglia ferma solo sé stesso; senza, l'intestazione non conta
        for https, esiti in (("1", [200] * 5 + [429, 200]), ("", [200] * 5 + [429, 429])):
            with mock.patch.dict(os.environ, {"FIREWEBBO_HTTPS": https}):
                c = firewebbo.crea_app().test_client()
            with self.app.app_context():
                db.scrivi("DELETE FROM accessi_falliti")
            trovati = []
            for da in ["198.51.100.4"] * 6 + ["198.51.100.5"]:
                base = "https://localhost" if https else "http://localhost"
                p = c.get("/entra", base_url=base).get_data(as_text=True)
                trovati.append(c.post("/entra", base_url=base, headers={"X-Forwarded-For": da},
                                      data={"csrf": re.search(r'name="csrf" value="(\w+)"', p)[1], "nome": "ada", "password": "x"}).status_code)
            self.assertEqual(trovati, esiti)

    def test_operazioni_del_firewall_scelto(self):
        with self.app.app_context():
            n = db.scrivi("INSERT INTO firewall (nome, host) VALUES ('Zeta', '192.0.2.200')")
            db.registra("ada", "Zeta", "Regole applicate", "su-zeta")
            db.registra("ada", "Prova", "Regole applicate", "su-prova")
        self.addCleanup(self.con_db_scrivi, "DELETE FROM firewall WHERE id=?", n)
        trova = lambda dove: [x in self.pagina(dove) for x in ("su-prova", "su-zeta")]
        self.assertEqual(trova("/registro"), [True, False])
        self.assertEqual(trova("/registro?quali=tutti"), [True, True])
        self.assertEqual(trova("/registro?quali=accessi"), [False, False])
        with self.c.session_transaction() as s:
            s["firewall"] = n
        self.assertEqual(trova("/registro"), [False, True])

    def con_db_scrivi(self, sql, *valori):
        with self.app.app_context():
            db.scrivi(sql, *valori)

    def test_primo_utente_dice_il_comando_giusto(self):
        with tempfile.TemporaryDirectory() as d:
            c = firewebbo.crea_app(d).test_client()
            self.assertIn("./avvia.sh utente", c.get("/entra").text)
            with mock.patch.dict(os.environ, FIREWEBBO_CONTAINER="1"):
                self.assertIn("./docker.sh user", c.get("/entra").text)

    # ---------- strumenti ----------
    def test_strumenti_comandi(self):
        for quale, campi, atteso in (
                ("ping", {"host": "1.1.1.1", "count": "5", "size": "", "from": "ens19"}, "ping 1.1.1.1 count 5 from ens19"),
                ("mtr", {"host": "2001:db8::1"}, "mtr 2001:db8::1"), ("port", {"host": "debian.org", "port": "443"}, "port debian.org 443"),
                ("iperf", {"host": "10.0.0.9", "port": "5201", "reverse": "reverse", "udp": "50"}, "iperf 10.0.0.9 port 5201 reverse udp 50"),
                ("dns", {"name": "_dmarc.debian.org", "type": "TXT", "server": "9.9.9.9"}, "dns _dmarc.debian.org TXT 9.9.9.9"),
                ("route", {"host": "8.8.8.8", "from": "10.0.0.5"}, "route 8.8.8.8 from 10.0.0.5"), ("neigh", {}, "neigh"), ("connections", {"port": "53"}, "connections port 53")):
            self.assertEqual(" ".join(strumenti.comando(quale, campi)), atteso)
        for quale, campi in (("ping", {}), ("ping", {"host": "-f"}), ("ping", {"host": "a b"}), ("ping", {"host": "a;id"}), ("ping", {"host": "a", "count": "101"}),
                             ("ping", {"host": "a", "count": "-1"}), ("ping", {"host": "a", "from": "--x"}), ("iperf", {"host": "a", "udp": "5000"}), ("iperf", {"host": "a", "reverse": "x"}),
                             ("dns", {"name": "a", "type": "AXFR"}), ("dns", {"name": "+trace"}), ("dns", {"name": "a", "server": "@x"}), ("route", {"host": "debian.org"}), ("port", {"host": "a"})):
            with self.assertRaises(ValueError, msg=(quale, campi)):
                strumenti.comando(quale, campi)

    def test_strumenti_versione_ip(self):
        self.assertEqual(strumenti.comando("ping", {"host": "::1", "famiglia": "6"}), ["ping", "::1"])
        with self.assertRaises(ValueError):
            strumenti.comando("ping", {"host": "a", "famiglia": "5"})
        risposta = ";; ANSWER SECTION:\nwww.esempio.it.\t60\tIN\tCNAME\tesempio.it.\nesempio.it.\t60\tIN\tAAAA\t2001:db8::7\n;esempio.it. 1 IN AAAA ::1\n"
        self.assertEqual((strumenti.indirizzo_dns(risposta, "6"), strumenti.indirizzo_dns(risposta, "4")), ("2001:db8::7", ""))
        chiesti, esito = [], {"running": False, "exit": 0, "text": risposta}

        def finto(fw, *c, attesa=45):
            chiesti.append(" ".join(map(str, c)))
            return {"id": "ab12"} if c[1] == "start" else esito
        with self.app.app_context():
            n = db.riga("SELECT id FROM firewall WHERE nome='Prova'")["id"]

        def avvia(quale="ping", **f):
            chiesti.clear()
            return self.posta(self.c, f"/strumenti/{n}/{quale}/avvia", **f).json
        with mock.patch.object(Firewall, "esegui", finto):
            self.assertEqual(avvia(host="www.esempio.it", famiglia="6", count="3"), {"ok": True, "id": "ab12", "indirizzo": "2001:db8::7"})
            self.assertEqual(chiesti, ["tool start dns www.esempio.it AAAA", "tool read ab12 0", "tool start ping 2001:db8::7 count 3"])
            self.assertIn("(www.esempio.it)", self.pagina("/registro"))
            self.assertEqual(avvia("port", host="2001:db8::9", port="443", famiglia="6")["ok"], True)
            self.assertEqual(chiesti, ["tool start port 2001:db8::9 443"])
            avvia(host="www.esempio.it")
            self.assertEqual(chiesti, ["tool start ping www.esempio.it"])                       # automatica: decide il firewall
            self.assertIn("è un indirizzo IPv4", avvia(host="1.1.1.1", famiglia="6")["errore"])
            self.assertEqual(chiesti, [])
            self.assertEqual(avvia(host="www.esempio.it", famiglia="4")["errore"], "www.esempio.it non ha un indirizzo IPv4.")
            esito["exit"] = 9
            self.assertIn("non ha risposto", avvia(host="www.esempio.it", famiglia="6")["errore"])

    def test_strumenti(self):
        chiesti = []

        def finto(fw, *c, attesa=45):
            chiesti.append(c)
            if c[:2] == ("tool", "list"):
                return {"tools": [{"name": n, "present": n != "mtr", "package": n + "-pacchetto"} for n in strumenti.STRUMENTI if n != "neigh"], "running": []}
            if c[:2] == ("tool", "read"):
                return {"id": "ab12", "tool": "ping", "running": False, "exit": 0, "size": 9, "truncated": False, "text": "<b>ciao</b>"}
            return {"conf": {"conf": {}, "interfaces": []}, "tool": {"id": "ab12"}}.get(c[0], {}) if c[0] != "status" else vero(fw, *c)
        vero = Firewall.esegui
        with self.app.app_context():
            n = db.riga("SELECT id FROM firewall WHERE nome='Prova'")["id"]
        with mock.patch.object(Firewall, "esegui", finto):
            self.assertIn('data-vista="ping"', self.pagina("/strumenti"))
            self.assertIn('id="fallita" hidden', self.pagina("/strumenti/port"))
            self.assertNotIn('id="fallita"', self.pagina("/strumenti/ping"))
            self.assertIn("install -y --no-install-recommends mtr-pacchetto", self.pagina("/strumenti/mtr"))
            self.assertIn("non è nel Firewallo", self.pagina("/strumenti/neigh"))
            self.assertIn('value="192.0.2.5"', self.pagina("/strumenti/ping?host=192.0.2.5"))
            self.assertEqual(self.c.get("/strumenti/boh").status_code, 404)
            self.assertEqual(self.posta(self.c, f"/strumenti/{n}/ping/avvia", host="1.1.1.1", count="3").json, {"ok": True, "id": "ab12"})
            self.assertEqual(chiesti[-1], ("tool", "start", "ping", "1.1.1.1", "count", "3"))
            prima = len(chiesti)
            self.assertEqual(self.posta(self.c, f"/strumenti/{n}/ping/avvia", host="-f").json, {"ok": False, "errore": "Controlla il campo «Indirizzo o nome»."})
            self.assertEqual(len(chiesti), prima)
            r = self.c.get(f"/strumenti/{n}/prova/ab12?da=4")
            self.assertEqual((r.json["text"], r.json["running"], r.mimetype, r.headers.get("Set-Cookie")), ("<b>ciao</b>", False, "application/json", None))
            self.assertEqual(chiesti[-1], ("tool", "read", "ab12", 4))
            self.assertEqual(self.c.get(f"/strumenti/{n}/prova/--x").status_code, 404)
            self.assertTrue(self.posta(self.c, f"/strumenti/{n}/prova/ab12/ferma").json["ok"])
            self.assertIn("ping 1.1.1.1 count 3", self.pagina("/registro"))
            _, c = self.altro("nic")
            self.assertEqual([c.get(x).status_code for x in ("/strumenti", f"/strumenti/{n}/prova/ab12")], [403, 403])
            self.assertEqual(self.posta(c, f"/strumenti/{n}/ping/avvia", host="1.1.1.1").status_code, 403)
        with mock.patch.object(Firewall, "esegui", lambda fw, *c, **k: vero(fw, *c, **k) if c[0] != "tool" else (_ for _ in ()).throw(ErroreFirewall("usage: ..."))):
            self.assertIn("aggiorna il pacchetto", self.pagina("/strumenti"))                 # Firewallo senza strumenti

    # ---------- secondo fattore ----------
    def adesso_vale(self, segreto, scarto=0):
        return utenti.codice(segreto, int(time.time()) // utenti.PASSO + scarto)

    def con_fattore(self, nome, ruolo="lettura"):
        """Utente nuovo con il secondo fattore: numero, browser, segreto, codici di recupero."""
        n, c = self.altro(nome, ruolo)
        self.posta(c, "/account/secondo/inizia", password=PASSWORD)
        p = c.get("/account/secondo").get_data(as_text=True)
        segreto = re.search(r"<code>([A-Z2-7 ]+)</code>", p)[1].replace(" ", "")
        p = self.posta(c, "/account/secondo/attiva", codice=self.adesso_vale(segreto, -1)).get_data(as_text=True)
        return n, c, segreto, re.findall(r"<li>((?:[A-Z2-9]{4}-?){3})</li>", p)

    def test_codici_come_da_standard(self):
        segreto = base64.b32encode(b"12345678901234567890").decode()                       # valori della RFC 6238, ultime 6 cifre
        for t, atteso in ((59, "287082"), (1111111109, "081804"), (1111111111, "050471"), (1234567890, "005924"), (2000000000, "279037"), (20000000000, "353130")):
            self.assertEqual(utenti.codice(segreto, t // 30), atteso)
            for scarto, vale in ((-60, False), (-30, True), (0, True), (30, True), (60, False)) if t > 100 else ():
                with mock.patch("firewebbo.utenti.time.time", return_value=t + scarto):
                    self.assertEqual(utenti.passo_giusto(segreto, atteso) is not None, vale, (t, scarto))

    def test_secondo_fattore(self):
        n, c, segreto, recuperi = self.con_fattore("fio")
        self.assertEqual(len(set(recuperi)), utenti.QUANTI)
        with self.app.app_context():
            salvati = str([tuple(r) for r in db.righe("SELECT * FROM recupero")])
        self.assertFalse([r for r in recuperi if r in salvati or r.replace("-", "") in salvati])
        self.posta(c, "/esci")
        # la password da sola non basta, per nessuna pagina
        c = self.app.test_client()
        c.get("/entra")
        self.assertEqual(self.posta(c, "/entra", nome="fio", password=PASSWORD).headers["Location"], "/entra/codice")
        for dove in ("/", "/regole", "/account", "/account/secondo", "/traffico/1"):
            self.assertEqual(c.get(dove).headers["Location"], "/entra", dove)
        self.assertEqual(self.posta(c, "/account/secondo/togli", password=PASSWORD).headers["Location"], "/entra")
        self.assertIn("one-time-code", c.get("/entra/codice").get_data(as_text=True))
        usato = self.adesso_vale(segreto, -1)                                                # già usato per attivarlo
        for sbagliato in (usato, "", "abc", "12345", "é" * 6):
            with self.app.app_context():
                db.scrivi("DELETE FROM accessi_falliti")
            self.assertIn("Codice sbagliato", self.posta(c, "/entra/codice", codice=sbagliato).get_data(as_text=True), sbagliato)
        buono = self.adesso_vale(segreto)
        self.assertEqual(self.posta(c, "/entra/codice", codice=buono[:3] + " " + buono[3:]).headers["Location"], "/")
        self.assertEqual(c.get("/").status_code, 200)
        # lo stesso codice una seconda volta no; uno di recupero sì, una volta sola, anche scritto male
        for codice, entra in ((buono, False), (recuperi[0].lower().replace("-", " "), True), (recuperi[0], False)):
            c = self.app.test_client()
            c.get("/entra")
            self.posta(c, "/entra", nome="fio", password=PASSWORD)
            self.posta(c, "/entra/codice", codice=codice)
            self.assertEqual(c.get("/account").status_code, 200 if entra else 302, codice)

    def test_secondo_fattore_non_si_indovina(self):
        n, _, segreto, _ = self.con_fattore("ghi")
        with self.app.app_context():
            db.scrivi("DELETE FROM accessi_falliti")
        esiti = []
        for i in range(7):                                                                  # ogni volta da un indirizzo diverso
            c = self.app.test_client()
            c.environ_base["REMOTE_ADDR"] = f"192.0.2.{i}"
            c.get("/entra")
            self.posta(c, "/entra", nome="ghi", password=PASSWORD)
            esiti.append(self.posta(c, "/entra/codice", codice="000000").status_code)
        self.assertEqual(esiti, [200] * 5 + [429] * 2)
        self.assertEqual(self.posta(c, "/entra/codice", codice=self.adesso_vale(segreto)).status_code, 429)      # neanche con quello giusto

    def test_secondo_fattore_password_cambiata_a_meta(self):
        n, _, segreto, _ = self.con_fattore("leo")
        c = self.app.test_client()
        for sql in ("UPDATE utenti SET password='altra' WHERE id=?", "UPDATE utenti SET attivo=0 WHERE id=?"):
            with self.app.app_context():
                db.scrivi("UPDATE utenti SET password=?, attivo=1, totp_passo=0 WHERE id=?", generate_password_hash(PASSWORD), n)
            c.get("/entra")
            self.posta(c, "/entra", nome="leo", password=PASSWORD)
            with self.app.app_context():
                db.scrivi(sql, n)
            self.assertEqual(self.posta(c, "/entra/codice", codice=self.adesso_vale(segreto)).headers["Location"], "/entra")
        with self.app.app_context():
            db.scrivi("UPDATE utenti SET attivo=1, password=? WHERE id=?", generate_password_hash(PASSWORD), n)
        c.get("/entra")
        self.posta(c, "/entra", nome="leo", password=PASSWORD)
        with mock.patch("firewebbo.time.time", return_value=time.time() + 301):
            self.assertEqual(c.get("/entra/codice").headers["Location"], "/entra")

    def test_secondo_fattore_cambia_e_togli(self):
        n, c, segreto, recuperi = self.con_fattore("mia")
        ha = lambda: self.con_db("SELECT totp FROM utenti WHERE id=?", n)["totp"]
        for azione in ("inizia", "codici", "togli"):                                         # serve la password e un codice
            self.posta(c, f"/account/secondo/{azione}", password="sbagliata", codice=recuperi[1])
            with self.app.app_context():
                db.scrivi("DELETE FROM accessi_falliti")
            self.posta(c, f"/account/secondo/{azione}", password=PASSWORD, codice="000000")
        self.assertEqual((ha(), self.con_db("SELECT totp_nuovo FROM utenti WHERE id=?", n)["totp_nuovo"]), (segreto, ""))
        with self.app.app_context():
            db.scrivi("DELETE FROM accessi_falliti")
        self.posta(c, "/account/secondo/inizia", password=PASSWORD, codice=recuperi[1])       # telefono nuovo
        self.assertEqual(ha(), segreto)                                                      # il vecchio vale finché non prova l'altro
        nuovo = self.con_db("SELECT totp_nuovo FROM utenti WHERE id=?", n)["totp_nuovo"]
        self.posta(c, "/account/secondo/attiva", codice=self.adesso_vale(nuovo))
        self.assertEqual(ha(), nuovo)
        self.posta(c, "/account/secondo/togli", password=PASSWORD, codice=recuperi[2])        # quelli di prima non valgono più
        self.assertEqual(ha(), nuovo)
        # telefono perso: lo toglie un amministratore, e chi è dentro esce
        self.assertIn("Secondo fattore tolto: mia", self.manda(f"/utenti/{n}/fattore").get_data(as_text=True))
        self.assertEqual((ha(), self.con_db("SELECT count(*) AS n FROM recupero WHERE utente=?", n)["n"]), ("", 0))
        self.assertEqual(c.get("/").headers["Location"], "/entra")
        self.assertIn("Non attivo", self.pagina("/utenti"))

    def con_db(self, sql, *valori):
        with self.app.app_context():
            return db.riga(sql, *valori)

    def test_secondo_fattore_obbligatorio(self):
        self.assertIn("Prima attiva il tuo", self.manda("/utenti/secondo-fattore", valore="tutti").get_data(as_text=True))
        _, capo, _, recuperi = self.con_fattore("rea", "amministratore")
        _, c = self.altro("zoe", "operatore")
        self.posta(capo, "/utenti/secondo-fattore", valore="tutti")
        try:
            for dove in ("/", "/regole", "/account", "/traffico/1"):
                self.assertEqual(c.get(dove).headers["Location"], "/account/secondo", dove)
            self.assertEqual(self.posta(c, "/applica").headers["Location"], "/account/secondo")
            self.assertIn("obbligatorio: attivalo", c.get("/account/secondo").get_data(as_text=True))
            self.posta(c, "/account/secondo/inizia", password=PASSWORD)
            segreto = self.con_db("SELECT totp_nuovo FROM utenti WHERE nome='zoe'")["totp_nuovo"]
            self.posta(c, "/account/secondo/attiva", codice=self.adesso_vale(segreto))
            self.assertEqual(c.get("/").status_code, 200)
            self.posta(capo, "/account/secondo/togli", password=PASSWORD, codice=recuperi[0])
            self.assertTrue(self.con_db("SELECT totp FROM utenti WHERE nome='rea'")["totp"])
        finally:
            self.posta(capo, "/utenti/secondo-fattore", valore="")
        self.assertEqual(self.c.get("/").status_code, 200)

    def test_secondo_fattore_da_terminale(self):
        n, *_ = self.con_fattore("bob")
        self.app.test_cli_runner().invoke(args=["utente"], input="bob\nnuova-password-1\nnuova-password-1\n")
        c = self.app.test_client()
        self.accedi(c, "bob", "nuova-password-1")
        self.assertEqual(c.get("/account").status_code, 200)

    @unittest.skipUnless(shutil.which("qrencode"), "manca qrencode")
    def test_qr(self):
        for n in (17, 54, 107, 120, 155, 193, 231, 322, 425):
            testo = ("otpauth://totp/x?secret=abc&" * 20)[:n]
            loro = subprocess.run(["qrencode", "-8", "-l", "L", "-m", "0", "-t", "ASCIIi", "-o", "-", testo], capture_output=True, text=True).stdout.splitlines()
            loro = [[r[i:i + 2] != "##" for i in range(0, len(r), 2)] for r in loro]
            self.assertIn(loro, [[[bool(x) for x in r] for r in qr.matrice(testo, q)] for q in range(8)], n)

    def test_cambio_password_chiude_le_altre_sessioni(self):
        altro = self.app.test_client()
        altro.get("/entra")
        with altro.session_transaction() as s:
            gettone = s["csrf"]
        altro.post("/entra", data={"csrf": gettone, "nome": "ada", "password": PASSWORD})
        self.assertEqual(altro.get("/account").status_code, 200)
        self.assertIn("Password cambiata", self.manda("/account", vecchia=PASSWORD, nuova="quattro parole a caso", ripeti="quattro parole a caso").get_data(as_text=True))
        self.assertEqual(self.c.get("/account").status_code, 200)
        self.assertEqual(altro.get("/account").status_code, 302)
        self.manda("/account", vecchia="quattro parole a caso", nuova=PASSWORD, ripeti=PASSWORD)

    def test_pagine(self):
        p = self.pagina("/")
        self.assertIn("Attivo", p)
        self.assertIn("Traffico scartato", p)
        self.assertIn("203.0.113.10", p)
        p = self.pagina("/regole/lan2wan")
        for t in ("gestionale", "10.0.0.0/24", "tv ospiti", "443, "):
            self.assertIn(t, p)
        self.assertIn("sito_web", self.pagina("/regole/wan2dmz"))
        self.assertIn('restrict,command=&#34;', self.pagina("/firewall"))
        for no in ("/regole/dpi", "/regole/dpi/1", "/regole/nuova?da=x", "/regole/x/porte", "/nat/nuova/x"):
            self.assertEqual(self.c.get(no).status_code, 404, no)
        self.assertIn("non c&#39;è più", self.pagina("/regole/lan2wan/99"))

    def test_tabella_regole(self):
        p = self.pagina("/regole")
        riga = re.search(r'(?s)<tr [^>]*id="r-wan2dmz-1".*?</tr>', p)[0]
        for t in ('data-da="wan"', 'data-a="dmz"', "sito_web", "Accetta"):
            self.assertIn(t, riga)
        # Una regola nuova sceglie le zone nel modulo
        self.manda("/regole/aggiungi", zona_da="vpns", zona_a="dmz", proto="tcp", porta="5432", nome="database", azione="accept")
        self.assertIn("dport 5432", self.file("vpns2dmz"))
        self.assertIn('id="r-vpns2dmz-1"', self.pagina("/regole"))
        p = self.manda("/regole/aggiungi", zona_da="vpns", zona_a="dmz", proto="tcp", porta="x", nome="sbagliata").get_data(as_text=True)
        self.assertIn('value="sbagliata"', p)
        self.assertRegex(p, r'<option value="vpns" selected>')

    def test_giro_completo(self):
        p = self.manda("/regole/dmz2wan/aggiungi", proto="tcp", porta="8443", da="10.40.40.0/24", nome="l aggiornamento", azione="accept").get_data(as_text=True)
        self.assertIn("Non è ancora attiva", p)
        self.assertIn("8443", self.file("dmz2wan"))
        self.assertNotIn("dport 8443", self.attive())
        self.assertIn("Regole in prova", self.manda("/applica", torna="regole/dmz2wan").get_data(as_text=True))
        self.assertIn("dport 8443", self.attive())
        p = self.manda("/conferma", torna="regole/dmz2wan").get_data(as_text=True)
        self.assertIn("restano anche al riavvio", p)
        self.assertNotIn("Modifiche scritte ma non attive", p)
        self.assertIn("8443", (self.d / "var/lib/firewallo/rules.nft").read_text())
        n, testo = re.search(r'name="n" value="(\d+)"><input type="hidden" name="prima" value="([^"]*8443[^"]*)"', p).groups()
        testo = testo.replace("&#34;", '"')
        self.assertIn("non ho toccato niente", self.manda("/regole/dmz2wan/togli", n=n, prima="un'altra").get_data(as_text=True))
        self.assertIn("8443", self.file("dmz2wan"))
        self.manda("/regole/dmz2wan/togli", n=n, prima=testo)
        self.assertNotIn("8443", self.file("dmz2wan"))
        self.manda("/applica")
        self.manda("/conferma")
        self.assertNotIn("dport 8443", self.attive())
        self.assertIn("Regola tolta", self.pagina("/registro"))

    def test_regole_ipv4_e_ipv6(self):
        def righe():
            return [x for x in self.file("fw2vpns").replace('\\"', '"').splitlines() if "add rule inet filter fw2vpns" in x]
        prima = len(righe())
        base = {"zona_da": "fw", "zona_a": "vpns", "azione": "accept"}
        p = self.manda("/regole/aggiungi", **base, proto="tcpudp", porta="53", da="10.8.0.1 2001:db8:8::1", nome="dns doppio", log="1").get_data(as_text=True)
        self.assertIn("Regola IPv6 scritta", p)
        self.manda("/regole/aggiungi", **base, proto="tcpudp", porta="8000:8010", sorgente="53", nome="due porte")
        self.manda("/regole/aggiungi", **base, proto="icmp", nome="ping doppio")
        if "icmp_rule " in (self.d / "usr/sbin/firewallo-ctl").read_text():
            # Una regola sola per IPv4 e IPv6. Al suo posto le due di prima, che si devono riconoscere ancora
            self.assertEqual([x.split("fw2vpns ", 1)[1].split(" comment")[0] for x in righe()[prima + 3:]], ["meta l4proto . @th,0,8 { 1 . 8, 58 . 128 } counter accept"])
            m = self.pagina(f"/regole/fw2vpns/{prima + 4}")
            self.manda("/regole/fw2vpns/togli", n=prima + 4, prima=html.unescape(re.search(r'name="prima" value="([^"]*)"', m)[1]))
            for t in ("icmp", "icmpv6"):
                self.manda("/regole/libera", zona_da="fw", zona_a="vpns", testo=f'{t} type echo-request counter accept comment "ping doppio"')
        self.manda("/regole/aggiungi", **base, proto="tutti", famiglia="6", nome="tutto il sei")
        self.manda("/regole/aggiungi", **base, proto="tcp", porta="22", famiglia="4", nome="solo quattro")
        nuove = [x.split("fw2vpns ", 1)[1] for x in righe()[prima:]]
        self.assertEqual([x.split(" comment")[0] for x in nuove], [
            'ip saddr 10.8.0.1 meta l4proto { tcp, udp } th dport 53 log prefix "fw2vpns : dns doppio " counter accept',
            'ip6 saddr 2001:db8:8::1 meta l4proto { tcp, udp } th dport 53 log prefix "fw2vpns : dns doppio " counter accept',
            "meta l4proto { tcp, udp } th dport 8000-8010 th sport 53 counter accept", "icmp type echo-request counter accept", "icmpv6 type echo-request counter accept",
            "ip6 saddr ::/0 counter accept", "ip saddr 0.0.0.0/0 tcp dport 22 counter accept"])
        # Caricate si riconoscono tutte, e nell'elenco si vede per cosa valgono
        self.applica()
        p = self.pagina("/regole")
        viste = re.findall(r'(?s)<tr [^>]*id="r-fw2vpns-\d+".*?</tr>', p)[-7:]
        self.assertEqual([re.search(r'data-ip="(\d+)"', x)[1] for x in viste], ["4", "6", "46", "4", "6", "6", "4"])
        self.assertEqual([re.search(r'class="ipv"[^>]*>([^<]*)', x)[1] for x in viste], ["v4", "v6", "v4+v6", "v4", "v6", "v6", "v4"])
        self.assertFalse([x for x in viste if "Non attiva" in x])
        self.assertIn("Qualsiasi IPv4", viste[-1])
        # Da una regola sola a due: quella nuova va subito sotto
        n = prima + 7
        m = self.pagina(f"/regole/fw2vpns/{n}")
        self.assertRegex(m, r'<option value="4" selected>Solo IPv4')
        testo = html.unescape(re.search(r'name="prima" value="([^"]*)"', m)[1])
        self.manda("/regole/fw2vpns/aggiungi", n=n - 1, prima="altra", proto="icmp", azione="drop")
        self.assertEqual(len(righe()), n)                                                     # non era più quella: niente
        m = self.pagina(f"/regole/fw2vpns/{n - 6}")
        testo = html.unescape(re.search(r'name="prima" value="([^"]*)"', m)[1])
        self.manda("/regole/fw2vpns/aggiungi", n=n - 6, prima=testo, proto="tcp", porta="53", a="10.8.0.9 2001:db8:8::9", nome="spezzata", azione="accept")
        dopo = [x.split("fw2vpns ", 1)[1] for x in righe()[prima:]]
        self.assertEqual(len(dopo), 8)
        self.assertIn("ip daddr 10.8.0.9", dopo[0])
        self.assertIn("ip6 daddr 2001:db8:8::9", dopo[1])
        self.assertIn("2001:db8:8::1", dopo[2])
        # La seconda rifiutata: resta scritto solo quello che manca
        vero = Firewall.esegui
        def rotto(fw, *c, **k):
            if c[0] == "add" and "::5" in " ".join(map(str, c)):
                raise ErroreFirewall("no")
            return vero(fw, *c, **k)
        with mock.patch.object(Firewall, "esegui", rotto):
            p = self.manda("/regole/aggiungi", **base, proto="tcp", porta="1", da="10.8.0.5 2001:db8::5", nome="meta").get_data(as_text=True)
        self.assertIn("quella IPv6 no", p)
        self.assertIn('name="da" value="2001:db8::5"', p)
        p = self.manda("/regole/aggiungi", **base, proto="tcp", porta="1", da="10.8.0.5", a="2001:db8::5", nome="mista").get_data(as_text=True)
        self.assertIn("stessi tipi di indirizzo", p)
        self.assertIn('value="mista"', p)
        self.assertEqual(self.posta(self.c, "/regole/aggiungi", **base, proto="boh").status_code, 400)

    def test_pubblicare_in_ipv6(self):
        base = {"interfaccia": "ens19", "proto": "tcp", "porta": "8443", "porta_interna": "443", "nome": "doppio", "apri": "wan2dmz"}
        p = self.manda("/nat/pubblica", **base, verso="10.40.40.30", verso6="2001:db8:40::30").get_data(as_text=True)
        self.assertIn("Aperta in IPv6 in wan2dmz", p)
        f = self.file("wan2dmz")
        self.assertRegex(f, r"ip daddr 10.40.40.30 tcp dport 443 .*doppio")
        self.assertRegex(f, r"ip6 daddr 2001:db8:40::30 tcp dport 443 .*doppio")
        nat = (self.d / "etc/firewallo/nat/firewallo.nat").read_text()
        self.assertNotIn("2001:db8", nat)
        self.manda("/nat/pubblica", **{**base, "nome": "solo sei"}, verso6="2001:db8:40::31", da="2001:db8:9::/64")
        self.assertRegex(self.file("wan2dmz"), r"ip6 saddr 2001:db8:9::/64 ip6 daddr 2001:db8:40::31 tcp dport 443 .*solo sei")
        self.assertEqual((self.d / "etc/firewallo/nat/firewallo.nat").read_text(), nat)
        for f, errore in (({}, "Scrivi l&#39;indirizzo della macchina"), ({"verso6": "10.0.0.1"}, "Controlla l&#39;indirizzo"), ({"verso6": "::1", "apri": "no"}, "si apre con una regola"),
                          ({"verso6": "::1", "verso": "10.40.40.1", "da": "203.0.113.5"}, "solo in IPv4"), ({"verso": "10.40.40.1", "da": "2001:db8::1"}, "solo in IPv6")):
            p = self.manda("/nat/pubblica", **{**base, "nome": "rifiutata", **f}).get_data(as_text=True)
            self.assertIn(errore, p)
            self.assertIn('value="rifiutata"', p)
        self.assertNotIn("rifiutata", self.file("wan2dmz") + (self.d / "etc/firewallo/nat/firewallo.nat").read_text())

    def test_avvisi_ipv6(self):
        self.assertIn("si aprono su tutte le macchine", self.pagina("/regole/wan2dmz/porte"))
        self.assertNotIn("si aprono su tutte le macchine", self.pagina("/regole/lan2wan/porte"))
        p = self.pagina("/regole/nuova?da=lan&a=wan&proto=tutti&famiglia=6&azione=reject&nome=niente")
        for t in ('<option value="tutti" selected>', '<option value="6" selected>', 'value="reject" checked', 'value="niente"'):
            self.assertIn(t, p)

    def test_senza_conferma_e_firewall_che_non_risponde(self):
        self.manda("/regole/lan2dmz/aggiungi", proto="udp", porta="7777")
        self.manda("/applica")
        (self.d / "spento").touch()
        try:
            self.assertIn("quelle di prima tornano da sole", self.pagina("/"))
        finally:
            (self.d / "spento").unlink()
        time.sleep(11)
        self.assertNotIn("dport 7777", self.attive())
        self.assertIn("Modifiche scritte ma non attive", self.pagina("/"))

    def test_errori_del_firewall(self):
        p = self.manda("/regole/fw2dmz/aggiungi", proto="tcp", porta="99999", nome="resta scritto").get_data(as_text=True)
        self.assertIn("wrong port", p)
        self.assertIn('value="resta scritto"', p)
        for cattivo in ("$(touch PRESO)", "`touch PRESO`", "x'; touch PRESO; '", 'x"; touch PRESO; "', "a\nstatus"):
            self.manda("/regole/fw2dmz/aggiungi", proto="tcp", porta="80", nome=cattivo)
            self.manda("/regole/fw2dmz/aggiungi", proto="tcp", porta="80", da=cattivo)
        self.assertNotIn("add rule", self.file("fw2dmz"))
        self.assertEqual([p for p in (RADICE, self.d) if list(p.rglob("PRESO"))], [])

    def applica(self):
        self.assertIn("Regole in prova", self.manda("/applica").get_data(as_text=True))
        self.manda("/conferma")
        return self.attive()

    def test_porte_e_regola_particolare(self):
        def prima():
            return re.search(r'name="prima" value="([^"]*)"', self.pagina("/regole/vpns2fw/porte"))[1]
        vecchia = prima()
        self.manda("/regole/vpns2fw/porte", prima=vecchia, tcp="9443, 8000-8010", udp="53")
        self.assertRegex(self.file("vpns2fw"), r'TCPPORT="9443 8000[:-]8010"')
        self.assertIn("8000", self.pagina("/regole"))
        self.assertIn("Intanto le porte sono cambiate", self.manda("/regole/vpns2fw/porte", prima=vecchia, tcp="1", udp="").get_data(as_text=True))
        self.assertIn("wrong port", self.manda("/regole/vpns2fw/porte", prima=prima(), tcp="9443 8000-8010 boh", udp="53").get_data(as_text=True))
        self.manda("/regole/vpns2fw/porte", prima=prima(), tcp="8000-8010", udp="")
        self.assertRegex(self.file("vpns2fw"), r'TCPPORT="8000[:-]8010"')
        self.assertRegex(self.file("vpns2fw"), r'UDPPORT=""')
        p = self.manda("/regole/vpns2wan/libera", testo='meta l4proto icmp counter accept comment "ping vpn"').get_data(as_text=True)
        self.assertIn("ping vpn", p)
        p = self.manda("/regole/vpns2wan/libera", testo="questa non va").get_data(as_text=True)
        self.assertIn("nft refuses the rule", p)
        self.assertIn('value="questa non va"', p)
        self.assertIn("ping vpn", self.applica())

    def test_nat(self):
        p = self.manda("/nat/pubblica", interfaccia="ens19", proto="tcp", porta="8080", verso="10.40.40.20", porta_interna="80",
                       nome="intranet", apri="wan2dmz").get_data(as_text=True)
        for t in ("intranet", "10.40.40.20:80", "Aperta anche in wan2dmz"):
            self.assertIn(t, p)
        self.manda("/nat/uscita", interfaccia="ens19", da="10.40.40.0/24", nuovo="198.51.100.2", nome="uscita dmz")
        a = self.applica()
        self.assertRegex(a, r'iifname "ens19" tcp dport 8080 .*dnat to 10.40.40.20:80')
        self.assertRegex(a, r"ip daddr 10.40.40.20 tcp dport 80 .*intranet")
        self.assertIn("snat to 198.51.100.2", a)
        p = self.pagina("/nat")
        n, testo = re.search(r'name="n" value="(\d+)"><input type="hidden" name="prima" value="([^"]*8080[^"]*)"', p).groups()
        self.manda("/nat/togli", n=n, prima=testo.replace("&#34;", '"'))
        self.assertNotIn("tcp dport 8080", (self.d / "etc/firewallo/nat/firewallo.nat").read_text())
        self.assertIn('value="male"', self.manda("/nat/pubblica", interfaccia="ens19", proto="tcp", porta="1", verso="male").get_data(as_text=True))

    def test_modifica(self):
        z = self.d / "etc/firewallo/filter/fw2dmz"
        z.write_text('# mio\n' + "".join(f'$NFT "add rule inet filter fw2dmz {t}"\n' for t in (
            r'ip saddr 0.0.0.0/0 tcp dport 81 counter accept comment \"uno\"', "tcp dport 82 counter accept",
            "ip saddr { 10.0.0.1, 10.0.0.2 } tcp dport 83 counter accept", "tcp dport 84 ip saddr $LANRANGE counter accept")))

        def apri(n, extra=""):
            m = self.pagina(f"/regole/fw2dmz/{n}{extra}")
            return m, html.unescape(re.search(r'name="prima" value="([^"]*)"', m)[1])
        m, prima = apri(1)
        for t in ('value="uno"', 'value="81"', '<option value="4" selected>Solo IPv4'):
            self.assertIn(t, m)
        # Salvata senza toccare niente, resta la stessa regola: non si apre anche a IPv6
        self.manda("/regole/fw2dmz/aggiungi", n=1, prima=prima, proto="tcp", porta="81", famiglia="4", nome="uno", azione="accept")
        self.assertIn(r'ip saddr 0.0.0.0/0 tcp dport 81 counter accept comment \"uno\"', z.read_text().splitlines()[1])
        self.manda("/regole/fw2dmz/aggiungi", n=1, prima=prima, proto="udp", porta="91", da="10.0.0.9", nome="nuova", azione="drop", log="1")
        righe = z.read_text().splitlines()
        self.assertIn("ip saddr 10.0.0.9 udp dport 91", righe[1])
        self.assertIn("dport 82", righe[2])
        # Aperta prima che cambiasse: non si tocca
        self.assertIn("Intanto le regole sono cambiate", self.manda("/regole/fw2dmz/aggiungi", n=1, prima=prima, proto="tcp", porta="1").get_data(as_text=True))
        # Rifiutata: il modulo resta aperto con quello che si era scritto
        _, prima = apri(2)
        p = self.manda("/regole/fw2dmz/aggiungi", n=2, prima=prima, proto="tcp", porta="boh", nome="due", azione="accept").get_data(as_text=True)
        self.assertIn('value="boh"', p)
        # Troppo particolare per il modulo: si modifica il testo
        m, prima = apri(3)
        self.assertIn('name="testo"', m)
        self.assertIn("{ 10.0.0.1, 10.0.0.2 }", m)
        self.manda("/regole/fw2dmz/libera", n=3, prima=prima, testo=prima.replace("10.0.0.2", "10.0.0.7"))
        self.assertIn("10.0.0.7", z.read_text().splitlines()[3])
        self.assertIn('name="testo"', apri(2, "?come=testo")[0])
        self.assertIn("Modifica nel file", self.pagina("/regole/fw2dmz"))
        self.assertEqual(len(z.read_text().splitlines()), 5)

    def test_ordine(self):
        z = self.d / "etc/firewallo/filter/fw2vpns"
        z.write_text("".join(f'$NFT "add rule inet filter fw2vpns tcp dport {p} counter accept"\n' for p in (1, 2, 3)) + "X=1\n"
                     + '$NFT "add rule inet filter fw2vpns tcp dport 4 counter accept"\n')
        riga = lambda n: re.search(rf'(?s)<tr [^>]*id="r-fw2vpns-{n}".*?</tr>', self.pagina("/regole"))[0]
        posti = lambda n: re.findall(r'name="posto" value="(\d*)"', riga(n))
        self.assertEqual([posti(n) for n in (1, 2, 3, 4, 5)], [["", "2"], ["1", "3"], ["2", ""], [], []])
        prima = "tcp dport 3 counter accept"
        r = self.c.post("/regole/fw2vpns/sposta", data={"csrf": self.gettone(), "n": 3, "prima": prima, "posto": 1, "filtri": "?da=fw&cerca=a+b&x=1"})
        self.assertEqual(r.headers["Location"], "/regole?da=fw&cerca=a+b#r-fw2vpns-1")
        self.assertEqual(re.findall(r"dport (\d)", z.read_text()), ["3", "1", "2", "4"])
        self.assertIn("Intanto le regole sono cambiate", self.manda("/regole/fw2vpns/sposta", n=3, prima=prima, posto=1).get_data(as_text=True))
        self.assertIn("edit the file by hand", self.manda("/regole/fw2vpns/sposta", n=1, prima=prima, posto=5).get_data(as_text=True))
        a = self.applica()
        self.assertEqual(re.findall(r"dport (\d) ", re.search(r"(?s)chain fw2vpns {.*?}", a)[0]), ["3", "1", "2", "4"])

    def test_porte_aperte_sempre_dopo_le_regole(self):
        # Nel file TCPPORT sta sopra le regole: conta come le carica Firewallo, e la tabella deve dire lo stesso
        z = self.d / "etc/firewallo/filter/dmz2vpns"
        z.write_text('TCPPORT="70"\nUDPPORT=""\n$NFT "add rule inet filter dmz2vpns tcp dport 71 counter drop"\n')
        p = self.pagina("/regole")
        self.assertLess(p.index('id="r-dmz2vpns-1"'), p.index('id="r-dmz2vpns-porte"'))
        self.assertNotIn('name="posto"', re.search(r'(?s)id="r-dmz2vpns-porte".*?</tr>', p)[0])
        a = re.search(r"(?s)chain dmz2vpns {.*?}", self.applica())[0]
        self.assertLess(a.index("dport 71"), a.index("dport 70"))

    def test_colori_delle_zone(self):
        p = self.pagina("/regole")
        self.assertIn('class="sfuma da-lan a-wan"', p)
        gruppi = [set(re.findall(r'data-gruppo="(\w+)/', g)) for g in p.split('<tbody class="gruppo">')[1:]]
        self.assertGreater(len(gruppi), 2)
        self.assertTrue(all(len(g) == 1 for g in gruppi[:-1]))       # un gruppo per ogni coppia di zone, poi "Tutto il resto"
        self.manda("/nat/pubblica", interfaccia="ens19", proto="tcp", porta="8081", verso="10.40.40.20", porta_interna="80", nome="web", apri="no")
        self.manda("/nat/uscita", interfaccia="ens19", da="10.40.40.0/24", nome="dmz fuori")
        self.manda("/nat/uscita", interfaccia="ens77", da="172.31.0.0/16", nome="sconosciuta")
        p = self.pagina("/nat")
        self.assertRegex(p, r'class="sfuma da-wan a-dmz"[^>]*>(?:(?!</tr>).)*<b>web</b>')
        self.assertRegex(p, r'class="sfuma da-dmz a-wan"[^>]*>(?:(?!</tr>).)*<b>dmz fuori</b>')
        self.assertRegex(p, r'<tr id="n-\d+" data-gruppo[^>]*>(?:(?!</tr>).)*<b>sconosciuta</b>')

    def test_ordine_nat(self):
        f = self.d / "etc/firewallo/nat/firewallo.nat"
        for rete in ("10.21.0.0/24", "10.22.0.0/24"):
            self.manda("/nat/uscita", interfaccia="ens19", da=rete)
        p = self.pagina("/nat")
        n, prima, su = re.search(r'name="n" value="(\d+)"><input type="hidden" name="prima" value="([^"]*10\.22[^"]*)"><button[^>]*value="(\d+)"', p).groups()
        self.manda("/nat/sposta", n=n, prima=html.unescape(prima), posto=su)
        self.assertLess(f.read_text().index("10.22.0.0"), f.read_text().index("10.21.0.0"))

    def test_modifica_nat(self):
        f = self.d / "etc/firewallo/nat/firewallo.nat"
        self.manda("/nat/pubblica", interfaccia="ens7", proto="udp", porta="5060", verso="10.40.40.30", nome="voip", da="1.2.3.4", log="1", apri="no")
        n = len(re.findall(r'(?m)^\$NFT', f.read_text()))
        m = self.pagina(f"/nat/{n}")
        for t in ("<option selected>ens7</option>", 'value="voip"', 'value="1.2.3.4"', 'value="10.40.40.30"', "checked"):
            self.assertIn(t, m)
        prima = html.unescape(re.search(r'name="prima" value="([^"]*)"', m)[1])
        self.manda("/nat/pubblica", n=n, prima=prima, interfaccia="ens7", proto="udp", porta="5061", verso="10.40.40.31", nome="voip")
        self.assertIn("dport 5061 counter dnat to 10.40.40.31", f.read_text())
        self.assertNotIn("10.40.40.30", f.read_text())
        prima = html.unescape(re.search(r'name="prima" value="([^"]*5061[^"]*)"', self.pagina("/nat"))[1])
        self.manda("/nat/togli", n=n, prima=prima)
        self.assertNotIn("voip", f.read_text())

    def test_siti(self):
        if not self.ha("sites"):
            self.assertIn("Reti controllate", self.pagina("/dpi"))
            self.assertIn("Reti controllate", self.pagina("/siti/nuova"))
            return
        file = self.d / "etc/firewallo/suricata/sites"
        prima = lambda n: html.unescape(re.findall(r'name="n" value="%d"><input type="hidden" name="prima" value="([^"]*)"' % n, self.pagina("/dpi"))[0])
        p = self.pagina("/dpi")
        self.assertIn("Nessuna regola", p)
        self.assertIn("niente social</td><td>Facebook</td><td class=\"mono\">10.0.0.23", p)          # cosa hanno fermato
        self.assertNotIn("Blocchi fatti prima", p)
        p = self.pagina("/siti/nuova")
        self.assertIn('name="da" value="10.0.0.0/24"', p)
        self.assertIn('value="YouTube">', p)
        if "manca Suricata" in self.pagina("/dpi"):
            return
        r = dict(nome="niente social", azione="block", da="10.0.0.0/24 10.1.0.7", da_no="10.0.0.5", a="", porta="443", quic="1", accesa="1",
                 siti="https://www.example.com/pagina\naltro.it", servizio=["YouTube", "Facebook"])
        # un valore sbagliato: non si scrive niente e il modulo resta com'era
        p = self.manda("/siti", **{**r, "da_no": "10.9.0.5"}).get_data(as_text=True)
        self.assertIn("is not inside the networks", p)
        self.assertIn('name="da_no" value="10.9.0.5"', p)
        self.assertIn('value="Facebook" checked', p)
        self.assertFalse(file.exists() and "social" in file.read_text())
        self.assertIn("Da applicare", self.manda("/siti", **r).get_data(as_text=True))
        self.assertEqual(file.read_text(), "on|block|10.0.0.0/24,10.1.0.7,!10.0.0.5|any|any|443|quic|YouTube,Facebook,example.com,altro.it|niente social\n")
        a = self.applica()
        self.assertIn('comment "SITES niente social"', a)
        self.assertIn('comment "SITES_QUIC niente social"', a)
        p = self.pagina("/dpi")
        self.assertIn("Attiva</span>", p)
        self.assertNotIn("Da applicare", p)
        self.assertNotIn("sta ancora leggendo", p)
        self.assertIn("rule: on|block", (self.d / "var/lib/firewallo/sites/active.rules").read_text())
        self.assertIn("niente social", self.pagina("/file/sites"))
        # modulo di quella scritta: salvarlo uguale non cambia niente
        p = self.pagina("/siti/1")
        for pezzo in ('name="da" value="10.0.0.0/24, 10.1.0.7"', 'name="da_no" value="10.0.0.5"', ">example.com, altro.it</textarea>", 'value="YouTube" checked'):
            self.assertIn(pezzo, p)
        scritto = file.read_text()
        self.manda("/siti", **r, n="1", prima=prima(1))
        self.assertEqual(file.read_text(), scritto)
        self.assertIn("Intanto le regole sono cambiate", self.manda("/siti", **r, n="1", prima="x").get_data(as_text=True))
        # cambiata: segnala soltanto, verso un indirizzo, senza QUIC
        self.manda("/siti", nome="spia", azione="alert", a="1.2.3.4", proto="tcp", siti="example.com", accesa="1", n="1", prima=prima(1))
        self.assertEqual(file.read_text(), "on|alert|any|1.2.3.4|tcp|any|noquic|example.com|spia\n")
        self.assertIn("Spenta</span>", self.manda("/siti/spegni", n="1", prima=prima(1)).get_data(as_text=True))
        self.assertNotIn("SITES", self.applica())
        self.manda("/siti/accendi", n="1", prima=prima(1))
        self.assertIn('ip daddr 1.2.3.4', next(x for x in self.applica().splitlines() if "SITES spia" in x))
        self.assertEqual(self.manda("/siti/boh").status_code, 404)
        # riga rovinata a mano: si vede e si può togliere
        file.write_text(file.read_text() + "on|block|boh|any|any|any|quic|a.it|<b>rotta</b>\n")
        p = self.pagina("/dpi")
        self.assertIn("Sbagliata</span>", p)
        self.assertNotIn("<b>rotta</b>", p)
        self.manda("/siti/togli", n="2", prima=prima(2))
        self.manda("/siti/togli", n="1", prima=prima(1))
        self.assertIn("Nessuna regola", self.pagina("/dpi"))
        self.assertNotIn("SITES", self.applica())
        self.assertIn("Regola siti e app eliminata", self.pagina("/registro"))
        # blocchi di prima: si vedono, e diventano una regola con lo stesso effetto
        ctl = lambda *c: subprocess.run(["ssh", "demo", "--", shlex.join(c)], check=True, capture_output=True)
        ctl("dpi", "add", "UFFICIO", "10.0.0.0/24", "0.0.0.0/0", "tcp", "port", "80", "noquic")
        ctl("dpi", "block", "YouTube")
        self.assertIn("Blocco di <b>YouTube</b> per il traffico di <b>UFFICIO</b>", self.pagina("/dpi"))
        p = self.manda("/siti/trasforma").get_data(as_text=True)
        self.assertNotIn("Blocchi fatti prima", p)
        self.assertEqual(file.read_text(), "on|block|10.0.0.0/24|any|tcp|80|noquic|YouTube|UFFICIO\n")
        self.manda("/siti/togli", n="1", prima=prima(1))
        self.applica()
        # una rete senza niente di bloccato non diventa una regola: si toglie, e la pagina lo dice
        file.unlink()
        ctl("dpi", "add", "VUOTA", "10.0.0.0/24", "0.0.0.0/0")
        p = self.pagina("/dpi")
        self.assertIn("<button>Togli</button>", p)
        self.assertNotIn("Ogni rete diventa", p)
        self.assertIn("non è nata nessuna regola", self.manda("/siti/trasforma").get_data(as_text=True))
        self.assertNotIn("VUOTA", self.applica())

    def test_dpi(self):
        if self.ha("sites"):                                                                   # la pagina vecchia non c'è più
            return
        p = self.manda("/dpi/aggiungi", nome="UFFICIO", da="10.0.0.0/24", quic="1").get_data(as_text=True)
        self.assertIn("<b>UFFICIO</b>", p)
        self.assertIn('tutte queste reti insieme: <b class="mono">10.0.0.0/24</b>', p)
        a = self.applica()
        self.assertIn('comment "UFFICIO"', a)
        self.assertIn("UFFICIO_QUIC", a)
        if "Suricata non è installato" not in p:
            self.assertIn("YouTube bloccato", self.manda("/dpi/blocca", nome="YouTube").get_data(as_text=True))
            self.assertIn("youtube.com", (self.d / "etc/firewallo/suricata/block.rules").read_text())
            self.manda("/dpi/sblocca", nome="YouTube")
        self.manda("/dpi/togli", nome="UFFICIO")
        self.assertNotIn("UFFICIO", self.file("dpi"))
        self.assertIn("i blocchi non hanno effetto finché", self.pagina("/dpi"))

    def test_dos(self):
        p = self.pagina("/dos")
        if "do_dos" not in (self.d / "usr/sbin/firewallo-ctl").read_text():                  # Firewallo senza il comando dos
            self.assertIn("non ha ancora la protezione DoS", p)
            return
        conf = self.d / "etc/firewallo/firewallo.conf"
        prima = conf.read_text()
        self.assertNotIn(" checked", p)
        self.assertIn('name="limite-syn-src" inputmode="numeric" maxlength="7" pattern="[1-9][0-9]*" aria-label="SYN flood, per origine: pacchetti al secondo" value="50"', p)
        self.assertIn("Niente da cambiare", self.manda("/dos", **{"limite-syn-src": "70"}).get_data(as_text=True))     # spento: non conta
        self.assertEqual(conf.read_text(), prima)
        # un valore sbagliato: non si scrive niente e il modulo resta com'era
        p = self.manda("/dos", **{"acceso-syn-src": "1", "limite-syn-src": "60", "scorta-syn-src": "90", "acceso-ip-dst": "1", "limite-ip-dst": "tanti"}).get_data(as_text=True)
        self.assertIn("wrong limit", p)
        self.assertIn('value="tanti"', p)
        self.assertEqual(p.count(" checked"), 2)
        self.assertEqual(conf.read_text(), prima)
        accesi = {"acceso-syn-src": "1", "limite-syn-src": "60", "scorta-syn-src": "90", "acceso-icmp-dst": "1", "limite-icmp-dst": "200", "scorta-icmp-dst": ""}
        p = self.manda("/dos", **accesi).get_data(as_text=True)
        self.assertEqual((p.count(" checked"), p.count("Da applicare")), (2, 2))
        self.assertIn('DOS_SYN_SRC="60 90"', conf.read_text())
        self.assertIn('DOS_ICMP_DST="200 400"', conf.read_text())
        self.assertIn("@dos_syn_src4 { ip saddr limit rate over 60/second burst 90 packets }", self.applica())
        p = self.pagina("/dos")
        self.assertNotIn("Da applicare", p)
        self.assertIn('filtro=DOS_SYN_SRC" title="Vedi nei log">0</a>', p)
        self.assertIn("Protezione DoS cambiata", self.pagina("/registro"))
        self.manda("/dos")                                                                    # tutto spento
        self.assertNotIn("dos_", self.applica())

    def test_icmp(self):
        """Nessuna pagina a parte: il ping si decide con le regole, e il modulo dice se su questo Firewallo contano."""
        self.assertEqual(self.c.get("/icmp").status_code, 404)
        vero, scritti = Firewall.esegui, []

        def finto(nuovo, comando):
            def esegui(fw, *c, **k):
                if c[0] == "status":
                    return {**{x: v for x, v in vero(fw, *c, **k).items() if x != "icmp_rules_first"}, **({"icmp_rules_first": True} if nuovo else {})}
                if c[0] == "icmp":
                    if not comando:
                        raise ErroreFirewall("unknown command 'icmp'")
                    return {"ok": True, "zones": []}
                if c[0] == "add":
                    scritti.append(" ".join(c))
                    return {"ok": True, "n": 1, **({} if nuovo else {"note": "non conta"})}
                return vero(fw, *c, **k)
            return mock.patch.object(Firewall, "esegui", esegui)
        regola = {"zona_da": "wan", "zona_a": "fw", "proto": "icmp", "azione": "drop"}
        for comando in (True, False):                     # il comando icmp può restare o sparire: conta il campo di status
            with finto(True, comando):
                p = self.pagina("/regole/nuova?da=wan&a=fw&proto=icmp")
                self.assertIn("Una regola scritta qui vale di più", p)
                self.assertIn('value="redirect"', p)
                self.assertNotIn("per ora non conta", self.manda("/regole/aggiungi", **regola).get_data(as_text=True))
        with finto(False, True):
            self.assertIn("decide sul ping prima delle regole", self.pagina("/regole/nuova?da=wan&a=fw&proto=icmp"))
            self.assertIn("firewallo-ctl icmp set wan2fw ping rules", self.manda("/regole/aggiungi", **regola).get_data(as_text=True))
        self.assertEqual(scritti, ["add wan2fw icmp ping drop"] * 3)

    def test_icmp_prima_del_default(self):
        """Con il Firewallo vero: la regola sul ping viene prima del ping aperto di serie."""
        if "icmp_rules_first" not in (self.d / "usr/sbin/firewallo-ctl").read_text():
            self.skipTest("Firewallo che decide sul ping prima delle regole")
        regola = {"zona_da": "wan", "zona_a": "fw", "proto": "icmp", "azione": "drop", "nome": "niente ping"}
        self.assertIn("Una regola scritta qui vale di più", self.pagina("/regole/nuova?da=wan&a=fw&proto=icmp"))
        p = self.manda("/regole/aggiungi", **regola).get_data(as_text=True)
        self.assertIn("Modifica scritta", p)
        self.assertNotIn("per ora non conta", p)
        ingresso = re.search(r"(?s)chain INPUT \{.*?\n\t\}", self.applica())[0]
        self.assertLess(ingresso.index("jump wan2fw"), ingresso.index("jump ping_good"))
        vista = next(x for x in re.findall(r'(?s)<tr [^>]*id="r-wan2fw-\d+".*?</tr>', self.pagina("/regole")) if "niente ping" in x)
        self.assertNotIn("Non attiva", vista)
        n = re.search(r'id="r-wan2fw-(\d+)"', vista)[1]
        m = self.pagina(f"/regole/wan2fw/{n}")
        self.manda("/regole/wan2fw/togli", n=n, prima=html.unescape(re.search(r'name="prima" value="([^"]*)"', m)[1]))
        self.assertIn("passano sempre, perché servono", self.manda("/regole/aggiungi", **{**regola, "zona_da": "fw", "zona_a": "wan"}).get_data(as_text=True))
        self.applica()

    def test_icmp_ogni_messaggio(self):
        """La regola scritta si rilegge nel modulo, e una volta caricata si riconosce."""
        if "icmp_rule " not in (self.d / "usr/sbin/firewallo-ctl").read_text():
            self.skipTest("Firewallo senza il comando icmp")
        base = {"zona_da": "fw", "zona_a": "dmz", "proto": "icmp", "azione": "accept"}
        for m in regole.MESSAGGI_REGOLA:
            for dove in ({}, {"a": "10.40.40.9"}, {"a": "2001:db8:40::9"}):
                if m != "timestamp" or ":" not in dove.get("a", ""):
                    self.assertIn("Modifica scritta" if m != "other" or dove else "Regola IPv6 scritta", self.manda("/regole/aggiungi", **base, **dove, messaggio=m, nome="tipo " + m).get_data(as_text=True))
        self.manda("/regole/aggiungi", **base, messaggio="redirect", nome="tipo redirect")
        self.assertIn("esiste solo in IPv4", self.manda("/regole/aggiungi", **base, messaggio="timestamp", famiglia="6").get_data(as_text=True))
        self.assertEqual(self.manda("/regole/aggiungi", **base, messaggio="boh").status_code, 400)
        self.applica()
        viste = [x for x in re.findall(r'(?s)<tr [^>]*id="r-fw2dmz-\d+".*?</tr>', self.pagina("/regole")) if "tipo " in x]
        self.assertEqual(len(viste), 25)
        self.assertFalse([x for x in viste if "Non attiva" in x])
        self.assertIn("ICMP Tempo scaduto", "".join(viste))
        for x in reversed(viste):
            n = re.search(r'id="r-fw2dmz-(\d+)"', x)[1]
            pm = self.pagina(f"/regole/fw2dmz/{n}")
            tipo = re.search(r'name="nome"[^>]*value="tipo ([a-z-]+)"|value="tipo ([a-z-]+)"[^>]*name="nome"', pm)
            self.assertIn(f'<option value="{tipo[1] or tipo[2]}" selected', pm)
            self.manda("/regole/fw2dmz/togli", n=n, prima=html.unescape(re.search(r'name="prima" value="([^"]*)"', pm)[1]))

    def test_icmp_firewallo_di_prima(self):
        """Senza il comando icmp il ping resta in due regole."""
        vero, scritti = Firewall.esegui, []

        def finto(fw, *c, **k):
            if c[0] == "icmp":
                raise ErroreFirewall("unknown command 'icmp'")
            if c[0] == "add":
                scritti.append(" ".join(c))
                return {"ok": True, "n": 1}
            fatto = vero(fw, *c, **k)
            return {x: v for x, v in fatto.items() if x != "icmp_rules_first"} if c[0] == "status" else fatto
        with mock.patch.object(Firewall, "esegui", finto):
            self.assertIn("sono già permessi prima delle regole", self.pagina("/regole/nuova?da=wan&a=dmz&proto=icmp"))
            self.assertNotIn('value="redirect"', self.pagina("/regole/nuova?da=wan&a=dmz&proto=icmp"))
            self.assertIn("conosce solo il ping", self.manda("/regole/aggiungi", zona_da="wan", zona_a="dmz", proto="icmp", messaggio="any", azione="accept").get_data(as_text=True))
            self.manda("/regole/aggiungi", zona_da="wan", zona_a="dmz", proto="icmp", azione="accept")
        self.assertEqual(scritti, ["add wan2dmz rule icmp type echo-request counter accept", "add wan2dmz rule icmpv6 type echo-request counter accept"])

    def test_come_collegare(self):
        p = self.pagina("/firewall")
        self.assertRegex(p, r'id="riga-chiave"[^>]*>restrict,command=.*firewallo-ctl --json.* ssh-ed25519 \S+ firewebbo</textarea>')
        self.assertIn('data-copia="#riga-chiave">Copia</button>', p)

    def test_chi_supera_i_limiti_dos(self):
        vero, risposta = Firewall.esegui, {}

        def finto(fw, *a, **k):
            if a[:2] != ("dos", "hits"):
                return vero(fw, *a, **k)
            chiesti.append(a[2])
            if isinstance(risposta["r"], Exception):
                raise risposta["r"]
            return {"ok": True, "hits": risposta["r"]}
        chiesti = []
        with mock.patch.object(Firewall, "esegui", finto):
            risposta["r"] = [{"address": "203.0.113.7", "type": "syn", "by": "src", "lines": 3400, "last": "2026-12-27T23:41:00+01:00"},
                             {"address": "2001:db8:0:1::/64", "type": "udp", "by": "src", "lines": 12, "last": "2026-12-27T22:00:00+0100"},
                             {"address": "198.51.100.2", "type": "icmp", "by": "dst", "lines": 5, "last": "2026-12-27T21:00:00+01:00"}]
            p = self.pagina("/dos?periodo=1w")
            for testo in ("203.0.113.7", "2001:db8:0:1::/64", "SYN flood, per origine", "ICMP flood, per destinazione", "Chi riceve", ">3.400</a>", "periodo=1w&amp;filtro=DOS_SYN_SRC"):
                self.assertIn(testo, p)
            risposta["r"] = []
            self.assertIn("Nessuno ha superato i limiti", self.pagina("/dos?periodo=boh"))
            self.assertEqual(chiesti, ["1w", "1d"])
            risposta["r"] = NonRaggiungibile("Il firewall non ha risposto in tempo.")           # i limiti restano visibili
            p = self.pagina("/dos")
            self.assertIn("Non si può leggere adesso", p)
            self.assertIn('name="limite-syn-src"', p)
            risposta["r"] = ErroreFirewall("usage: firewallo-ctl dos set ...")                  # Firewallo senza "dos hits"
            p = self.pagina("/dos")
            self.assertNotIn("Chi ha superato", p)
            self.assertNotIn("usage:", p)
            self.assertIn('name="limite-syn-src"', p)

    def test_ips(self):
        p = self.pagina("/ips")
        if "do_ips" not in (self.d / "usr/sbin/firewallo-ctl").read_text():                  # Firewallo senza il comando ips
            self.assertIn("non ha ancora l'IPS", p)
            return
        self.assertEqual(self.c.get("/ips?periodo=1m").status_code, 404)
        self.assertEqual(self.manda("/ips/boh").status_code, 404)
        for azione, campi in (("modo", {"modo": "update"}), ("zone", {"zona": "fw2fw"}), ("zone", {"zona": "lan2wan off"}), ("ignora", {"sid": "1 --x"})):
            self.assertEqual(self.manda(f"/ips/{azione}", **campi).status_code, 400, azione)
        self.assertIn("ET SCAN &lt;b&gt;Prova&lt;/b&gt; dubbia", p)                           # testo da fuori: mai HTML
        self.assertIn("Bloccato 1 su 2", p)
        self.assertIn("203.0.113.8 → 10.40.40.10:80 TCP", p)
        if "Sul firewall mancano i programmi" in p:                                          # su questo PC non c'è Suricata
            return
        self.assertIn("Mancano le firme", p)
        self.assertRegex(p, r'value="alert" disabled')
        self.assertIn("Firme aggiornate", self.manda("/ips/firme").get_data(as_text=True))
        conf = self.d / "etc/firewallo/firewallo.conf"
        # da spento le zone si salvano, ma non c'è niente da applicare
        p = self.manda("/ips/zone", zona=["wan2dmz", "lan2fw"]).get_data(as_text=True)
        self.assertIn('IPS_ZONES="lan2fw wan2dmz"', conf.read_text())
        self.assertNotIn("Da applicare", p)
        self.assertIn("Niente da cambiare", self.manda("/ips/zone", zona=["wan2dmz", "lan2fw"]).get_data(as_text=True))
        p = self.manda("/ips/modo", modo="alert").get_data(as_text=True)
        self.assertIn("quando premi Applica", p)
        self.assertIn("Da applicare", p)
        self.assertRegex(p, r'value="alert" checked')
        a = self.applica()
        self.assertIn('comment "IPS wan2dmz"', a)
        self.assertNotIn("Da applicare", self.pagina("/ips"))
        # alert -> block vale da subito
        self.assertNotIn("quando premi Applica", self.manda("/ips/modo", modo="block").get_data(as_text=True))
        self.assertIn("drop http", (self.d / "var/lib/firewallo/ips/active/ips.rules").read_text())
        p = self.manda("/ips/ignora", sid="2900001").get_data(as_text=True)
        self.assertIn("Firme ignorate", p)
        self.assertNotIn("2900001", (self.d / "var/lib/firewallo/ips/active/ips.rules").read_text())
        self.assertNotIn("Firme ignorate", self.manda("/ips/riattiva", sid="2900001").get_data(as_text=True))
        self.manda("/ips/zone", zona=["wan2dmz"])
        self.manda("/ips/modo", modo="off")
        self.manda("/ips/zone")
        self.assertIn('IPS_ZONES=""', conf.read_text())
        self.assertNotIn("IPS ", self.applica())

    def ha(self, comando):
        return f"do_{comando} ()" in (self.d / "usr/sbin/firewallo-ctl").read_text()

    def test_rotte(self):
        p = self.pagina("/rotte")
        if not self.ha("route"):
            self.assertIn("non ha ancora le rotte statiche", p)
            return
        self.assertIn("Nessuna rotta statica", p)
        self.assertIn("10.0.0.0/24 dev ens18", p)                                              # quelle del sistema
        p = self.manda("/rotte/aggiungi", rete="10.20.0.0/16", nome="sede 2").get_data(as_text=True)
        self.assertIn("is missing", p)
        self.assertIn('value="10.20.0.0/16"', p)                                              # il modulo resta compilato
        p = self.manda("/rotte/aggiungi", rete="10.20.0.0/16", gateway="10.0.0.254", nome="sede 2").get_data(as_text=True)
        self.assertIn("Da applicare", p)
        self.manda("/rotte/aggiungi", rete="10.30.0.0/16", gateway="172.31.0.1", metrica="5")
        self.applica()
        p = self.pagina("/rotte")
        self.assertIn("Attiva</span>", p)
        self.assertIn("Non funziona</span>", p)                                               # quel gateway non c'è
        self.assertIn("10.20.0.0/16 via 10.0.0.254", p)
        self.assertIn("10.30.0.0/16 via 172.31.0.1", self.pagina("/file/routes"))
        self.assertIn("Intanto le rotte sono cambiate", self.manda("/rotte/togli", n="1", prima="x").get_data(as_text=True))
        for _ in range(2):
            prima = html.unescape(re.search(r'name="prima" value="([^"]*)"', self.pagina("/rotte"))[1])
            self.manda("/rotte/togli", n="1", prima=prima)
        self.assertIn("Nessuna rotta statica", self.pagina("/rotte"))
        self.applica()
        self.assertNotIn("via 10.0.0.254", self.pagina("/rotte"))
        self.assertIn("Rotta tolta", self.pagina("/registro"))

    def test_sdwan(self):
        p = self.pagina("/sdwan")
        if not self.ha("sdwan"):
            self.assertIn("non ha ancora SD-WAN", p)
            return
        if not self.ha("sdwan_rule"):
            self.assertIn("non ha ancora i profili", p)
            return
        def prima(dove, n=0):
            return html.unescape(re.findall(r'name="prima" value="([^"]*)"', self.pagina(dove))[n])
        def manda(dove, **k):
            return self.manda(dove, **k).get_data(as_text=True)
        def righe(nome):
            f = self.d / "etc/firewallo/route" / nome
            return [r for r in f.read_text().splitlines() if r and r[0] != "#"]
        # Due linee, e un conntrack finto se su questo PC manca
        subprocess.run(["nsenter", "-t", (self.d / "rete.pid").read_text().strip(), "-U", "-n", "--preserve-credentials", "bash", "-c",
                        "PATH=$PATH:/usr/sbin; ip link add ens22 type bridge && ip addr add 192.168.0.2/24 dev ens22 && ip link set ens22 up"], check=True)
        finto = self.d / "bin/conntrack"
        finto.write_text("#!/bin/bash\n")
        finto.chmod(0o755)
        self.manda("/rete", zona_ens22="WANIF")
        self.assertIn("Nessuna linea", p)
        self.assertIn("servono almeno due linee", p)
        self.assertNotIn("/sdwan/regola/nuova", p)
        p = manda("/sdwan/linea", nome="fibra", interfaccia="ens18", nota="di prova")                 # ens18 è LAN: rifiutata
        self.assertIn('class="avviso male"', p)
        self.assertIn('value="di prova"', p)                                                       # il modulo resta compilato
        p = manda("/sdwan/linea", nome="fibra", interfaccia="ens19", gateway="198.51.100.1", nota="principale")
        self.assertIn("SD-WAN spento</span>", p)
        manda("/sdwan/linea", nome="riserva", interfaccia="ens22", gateway="192.168.0.254", prova="9.9.9.9 8.8.4.4")
        self.assertEqual(righe("lines"), ["fibra ens19 via 198.51.100.1 # principale", "riserva ens22 via 192.168.0.254 check 9.9.9.9,8.8.4.4"])
        self.assertEqual(self.manda("/sdwan", come="boh").status_code, 400)
        self.assertIn("parte solo quando premi Applica", manda("/sdwan", come="failover"))
        # Profili
        p = manda("/sdwan/profilo", nome="voce", come="jitter", linea=["fibra", "fibra"], peso=["", ""], latenza="150")
        self.assertIn("twice", p)
        self.assertRegex(p, r'value="jitter" checked')
        p = manda("/sdwan/profilo", nome="voce", come="jitter", linea=["riserva", "fibra"], peso=["3", "1"], latenza="150", persi="0", nota="telefoni")
        self.assertIn("La più regolare", p)
        self.assertIn("persi fino al 0%", p)
        manda("/sdwan/profilo", nome="web", come="balance", linea=["fibra", "riserva"], peso=["3", ""])
        self.assertEqual(righe("profiles"), ["voce jitter riserva,fibra max-latency 150 max-loss 0 # telefoni", "web balance fibra:3,riserva"])
        p = self.pagina("/sdwan/profilo/2")
        self.assertRegex(p, r'name="nome" value="web"[^>]*readonly')
        self.assertIn('name="peso" value="3"', p)
        manda("/sdwan/profilo", n="2", prima=prima("/sdwan/profilo/2"), nome="altro", come="first", linea=["riserva", ""], peso=["3", ""])
        self.assertEqual(righe("profiles")[1], "web first riserva")
        # Regole
        self.assertIn('class="avviso male"', manda("/sdwan/regola", usa="voce", porte="80"))        # porte senza protocollo
        manda("/sdwan/regola", usa="voce", entra="lan", proto="udp", porte="5060, 10000-20000", nota="chiamate")
        p = manda("/sdwan/regola", usa="riserva", da="10.0.0.5 10.0.0.6", a="!10.0.0.0/8", dscp="46", solo="1", nota="ospiti")
        self.assertIn("altrimenti blocca", p)
        self.assertEqual(righe("rules"), ["voce in lan udp 5060,10000-20000 # chiamate", "riserva from 10.0.0.5,10.0.0.6 to !10.0.0.0/8 dscp 46 only # ospiti"])
        p = self.pagina("/sdwan/regola/2")
        for x in ('value="46"', 'name="solo" value="1" checked', 'value="!10.0.0.0/8"', "<option selected>riserva</option>"):
            self.assertIn(x, p)
        manda("/sdwan/regola", n="2", prima=prima("/sdwan/regola/2"), usa="web", proto="icmp", nota="ping")
        self.assertEqual(righe("rules")[1], "web icmp # ping")
        self.assertIn("Intanto l&#39;elenco è cambiato", manda("/sdwan/regola/togli", n="1", prima="x"))
        manda("/sdwan/regola/sposta", n="2", prima=prima("/sdwan/regola/2"), posto="1")
        self.assertEqual([r.split()[0] for r in righe("rules")], ["web", "voce"])
        self.assertIn('class="avviso male"', manda("/sdwan/profilo/togli", n="1", prima=prima("/sdwan/profilo/1")))   # lo usa una regola
        self.assertEqual(len(righe("profiles")), 2)
        for dove in ("/sdwan/boh/nuova", "/sdwan/linea/9/9"):
            self.assertEqual(self.c.get(dove).status_code, 404)
        self.assertEqual(self.manda("/sdwan/profilo/sposta", n="1", prima="x", posto="2").status_code, 404)
        # Applicate: il servizio qui non c'è, il suo stato lo scrive la prova
        self.assertIn('comment "SDWAN rule 1"', self.applica())
        p = self.pagina("/sdwan")
        self.assertIn("Attiva</span>", p)
        self.assertIn("Controllo in corso", p)
        self.assertNotIn("Da applicare", p)
        ora = int(time.time())
        (self.d / "run/firewallo/sdwan.state").write_text(f"1|fibra|ens19|down|{ora}|||100\n2|riserva|ens22|up|{ora}|51.6|3.2|0.0\n")
        p = self.pagina("/sdwan")
        for x in ("Non risponde", "Funziona", "52 ms", "3 ms", "100%"):
            self.assertIn(x, p)
        manda("/sdwan/linea/sposta", n="2", prima=prima("/sdwan/linea/2"), posto="1")
        self.assertEqual([r.split()[0] for r in righe("lines")], ["riserva", "fibra"])
        # Una riga sbagliata si vede e non rompe la pagina
        with (self.d / "etc/firewallo/route/rules").open("a") as f:
            f.write("fantasma in lan\n")
        p = self.pagina("/sdwan")
        self.assertIn("Riga sbagliata", p)
        self.assertIn('href="/file/rules"', p)
        self.assertIn("fantasma in lan", self.pagina("/file/rules"))
        self.assertIn("si modifica solo nel file", self.pagina("/sdwan/regola/3"))
        # Anche in inglese
        self.manda("/lingua", lingua="en")
        self.assertIn("Traffic rules", self.pagina("/sdwan"))
        self.manda("/lingua", lingua="it")
        # Si rimette tutto com'era
        subprocess.run(["sed", "-i", "/^fantasma/d", str(self.d / "etc/firewallo/route/rules")], check=True)
        for tipo, quante in (("regola", 2), ("profilo", 2), ("linea", 2)):
            for _ in range(quante):
                manda(f"/sdwan/{tipo}/togli", n="1", prima=prima(f"/sdwan/{tipo}/1"))
        self.assertEqual(righe("rules") + righe("profiles") + righe("lines"), [])
        self.assertIn("continua a funzionare", manda("/sdwan", come="off"))
        self.manda("/rete", zona_ens22="")
        self.assertNotIn("SDWAN", self.applica())
        self.assertIn("Regola SD-WAN aggiunta", self.pagina("/registro"))

    def test_ips_e_linea_nella_regola(self):
        sa = (self.d / "usr/share/firewallo/lib/rule.lib").exists()
        p = self.pagina("/regole/nuova")
        self.assertEqual('name="ips"' in p, sa)
        if not sa:
            self.assertNotIn("Linea internet", p)
            return
        def ultima(zona):
            return [r for r in self.file(zona).splitlines() if r.startswith("$NFT")][-1]
        def togli(zona):
            for n, prima in reversed(re.findall(r'<input type="hidden" name="n" value="(\d+)"><input type="hidden" name="prima" value="([^"]*443[13][^"]*)"', self.pagina(f"/regole?da={zona}"))):
                self.manda(f"/regole/{zona}/togli", n=n, prima=html.unescape(prima))
        self.assertNotIn('name="linea"', p)                          # nessuna linea: si dice dove aggiungerle
        self.assertIn("aggiungi prima le tue linee", p)
        self.assertIn("IPS è spento", p)
        linee = self.d / "etc/firewallo/route/lines"
        profili = self.d / "etc/firewallo/route/profiles"
        vecchie, vecchi = linee.read_text(), profili.read_text()
        linee.write_text(vecchie + "fibra ens19 via 198.51.100.1\n")
        profili.write_text(vecchi + "voce first fibra\n")
        nuova = {"zona_da": "lan", "zona_a": "wan", "proto": "tcp", "porta": "4431"}
        p = self.manda("/regole/aggiungi", **nuova, nome="scelte", ips="on", linea="voce", solo="1", azione="accept").get_data(as_text=True)
        self.assertIn("IPS: controlla", p)
        self.assertIn("Linea: voce, altrimenti blocca", p)
        self.assertIn('tcp dport 4431 ips on sdwan voce only counter accept', ultima("lan2wan"))
        n = max(map(int, re.findall(r'id="r-lan2wan-(\d+)"', p)))
        p = self.pagina(f"/regole/lan2wan/{n}")
        for x in ('value="on" selected', "<option selected>voce</option>", 'name="solo" value="1" checked', "SD-WAN è spento"):
            self.assertIn(x, p)
        prima = html.unescape(re.search(r'name="prima" value="([^"]*)"', p)[1])
        # Il firewall protegge la linea usata; una scelta sbagliata si rifiuta e il modulo resta compilato
        self.assertIn("4431", self.manda("/sdwan/profilo/togli", n="1", prima="voce first fibra:1").get_data(as_text=True))
        p = self.manda("/regole/aggiungi", **nuova, linea="boh", azione="accept").get_data(as_text=True)
        self.assertIn('class="avviso male"', p)
        self.assertIn("<option selected>boh</option>", p)
        # Una regola che blocca, o verso una rete interna, non porta con sé scelte che non valgono
        self.manda("/regole/lan2wan/aggiungi", **nuova, n=str(n), prima=prima, ips="off", linea="fibra", azione="drop")
        self.assertIn('tcp dport 4431 counter drop"', ultima("lan2wan"))
        self.manda("/regole/aggiungi", zona_da="wan", zona_a="dmz", proto="tcp", porta="4433", ips="off", linea="fibra", azione="accept")
        self.assertIn('tcp dport 4433 ips off counter accept"', ultima("wan2dmz"))
        self.assertIn("4433", self.applica())
        self.assertNotIn("Non attiva", re.search(r'<tr[^>]*data-cerca="[^"]*4433.*?</tr>', self.pagina("/regole"), re.S)[0])
        self.manda("/lingua", lingua="en")
        self.assertIn("IPS: do not inspect", self.pagina("/regole"))
        self.manda("/lingua", lingua="it")
        linee.write_text(vecchie)
        profili.write_text(vecchi)
        togli("lan2wan")
        togli("wan2dmz")
        self.assertNotIn("443", "".join(re.findall(r"dport (443[13])", self.file("lan2wan") + self.file("wan2dmz"))))

    def test_paesi(self):
        p = self.pagina("/geo")
        if not self.ha("geo"):
            self.assertIn("non ha ancora le regole per paese", p)
            self.assertNotIn("GeoIP è spento", self.pagina("/regole/nuova?da=wan&a=fw"))
            return
        self.assertEqual(self.manda("/geo/boh").status_code, 404)
        self.assertIn("Mai scaricati", p)
        self.assertIn('href="https://db-ip.com"', p)
        p = self.pagina("/regole/nuova?da=wan&a=fw")
        self.assertIn("accendi il GeoIP", p)
        self.assertNotIn('name="da_modo"', p)
        p = self.manda("/geo/accendi").get_data(as_text=True)
        self.assertIn("Ora puoi scegliere i paesi", p)
        self.assertNotIn("Mai scaricati", p)
        p = self.pagina("/regole/nuova?da=wan&a=fw")
        self.assertIn('<option value="Italia" data-codice="IT">', p)
        regola = {"zona_da": "wan", "zona_a": "fw", "proto": "tcp", "porta": "2222", "nome": "ssh paese", "azione": "accept"}
        prima = self.file("wan2fw")
        for no in ("", "ITA", "I;", "../"):
            p = self.manda("/regole/aggiungi", **regola, da_modo="solo", da_paesi=no).get_data(as_text=True)
            self.assertIn("Scegli da 1 a 20 paesi", p, no)
            self.assertIn('value="ssh paese"', p)
            self.assertRegex(p, r'name="da_modo">.*<option value="solo" selected>')
        self.assertEqual(self.file("wan2fw"), prima)
        # l'indirizzo scritto prima di scegliere il paese non conta
        self.manda("/regole/aggiungi", **regola, da="1.2.3.4", da_modo="solo", da_paesi="it, FR")
        self.assertRegex(self.file("wan2fw"), r"geo saddr (IT,FR|FR,IT) tcp dport 2222 counter accept")
        p = self.pagina("/regole")
        n = re.search(r'data-n="(\d+)" id="r-wan2fw-\d+"[^>]*ssh paese', p)[1]
        self.assertIn('Solo <span data-paesi="FR,IT">FR, IT</span>', p)
        a = self.applica()
        self.assertIn("ip saddr @geo4_FR_IT tcp dport 2222", a)
        riga = re.search(rf'(?s)<tr [^>]*id="r-wan2fw-{n}".*?</tr>', self.pagina("/regole"))[0]
        self.assertIn("Connessioni accettate", riga)                                          # riconosciuta tra le caricate
        # modifica: tutti tranne; il modulo si riapre con i paesi giusti
        m = self.pagina(f"/regole/wan2fw/{n}")
        self.assertIn('name="da_paesi" value="FR, IT"', m)
        com_era = html.unescape(re.search(r'name="prima" value="([^"]*)"', m)[1])
        self.manda("/regole/wan2fw/aggiungi", **regola, n=n, prima=com_era, da_modo="tranne", da_paesi="RU")
        self.assertIn("geo saddr != RU tcp dport 2222", self.file("wan2fw"))
        self.assertIn('Tutti tranne <span data-paesi="RU">', self.pagina("/regole"))
        # verso internet il paese è la destinazione
        self.manda("/regole/aggiungi", zona_da="lan", zona_a="wan", proto="tcp", porta="any", nome="no russia", azione="drop", a_modo="solo", a_paesi="RU", cima="1")
        self.assertIn("geo daddr RU", next(x for x in self.file("lan2wan").splitlines() if x.startswith("$NFT")))
        # NAT: davanti alle altre, e la regola del filtro ha lo stesso paese
        nat = self.d / "etc/firewallo/nat/firewallo.nat"
        p = self.manda("/nat/pubblica", interfaccia="ens19", proto="tcp", porta="4443", verso="10.40.40.50", porta_interna="443", nome="paese", da_modo="solo",
                       da_paesi="IT", apri="wan2dmz").get_data(as_text=True)
        self.assertIn('Solo <span data-paesi="IT">', p)
        self.assertIn("4443", next(x for x in nat.read_text().splitlines() if x.startswith("$NFT")))
        self.assertIn("geo saddr IT ip daddr 10.40.40.50 tcp dport 443", self.file("wan2dmz"))
        self.assertIn('name="da_paesi" value="IT"', self.pagina("/nat/1"))
        a = self.applica()
        self.assertRegex(a, r'iifname "ens19" ip saddr @geo4_IT tcp dport 4443 .*dnat to 10.40.40.50:443')
        self.assertIn("Connessioni tradotte", re.search(r'(?s)<tr id="n-1".*?</tr>', self.pagina("/nat"))[0])
        # spento: le regole restano scritte ma non caricate, e si dice
        p = self.pagina("/geo")
        self.assertIn("i paesi bloccati non sono più bloccati", p)
        self.assertEqual(p.count('title="Modifica"'), 4)
        p = self.manda("/geo/spegni").get_data(as_text=True)
        self.assertIn("quando premi Applica", p)
        self.assertIn("Regole per paese scritte: 4", p)
        self.assertNotIn("@geo", self.applica())
        self.assertIn("questa regola non funziona", self.pagina(f"/regole/wan2fw/{n}"))
        # via tutto, per le altre prove
        for zona, n in (("wan2fw", n), ("lan2wan", 1), ("wan2dmz", None)):
            t = self.pagina("/regole")
            for m in re.finditer(rf'(?s)<tr [^>]*id="r-{zona}-(\d+)".*?</tr>', t):
                if "data-paesi" in m[0]:
                    self.manda(f"/regole/{zona}/togli", n=m[1], prima=html.unescape(re.search(r'name="prima" value="([^"]*)"', m[0])[1]))
        self.manda("/nat/togli", n="1", prima=html.unescape(re.search(r'name="prima" value="([^"]*)"', self.pagina("/nat/1"))[1]))
        self.assertIn("Nessuna regola usa i paesi", self.pagina("/geo"))
        self.applica()

    def test_rete(self):
        p = self.pagina("/rete")
        self.assertIn("10.40.40.1/24", p)
        conf = self.d / "etc/firewallo/firewallo.conf"
        prima = conf.read_text()
        self.assertIn("Niente da cambiare", self.manda("/rete", zona_ens18="LANIF").get_data(as_text=True))
        self.assertEqual(conf.read_text(), prima)
        p = self.manda("/rete", zona_ens20="LANIF", zona_wg0="", nuova="ppp0", zona_nuova="WANIF", DNS4="", LANRANGE="10.0.0.0/24  10.1.0.0/24").get_data(as_text=True)
        self.assertIn("Cambiato", p)
        for riga in ('LANIF="ens18 ens20"', 'WANIF="ens19 ppp0"', 'DMZIF=""', 'VPNIF=""', 'DNS4=""', 'LANRANGE="10.0.0.0/24 10.1.0.0/24"'):
            self.assertIn(riga, conf.read_text())
        self.assertIn("wrong network", self.manda("/rete", LANRANGE="boh").get_data(as_text=True))
        conf.write_text(prima)

    def test_file(self):
        p = self.pagina("/file/route")
        md5 = re.search(r'name="md5" value="(\w+)"', p)[1]
        self.manda("/file/route", md5=md5, contenuto="# prova\r\nexport X='<b>'\r\n")
        rotte = self.d / "etc/firewallo/route/firewallo.route"
        self.assertEqual(rotte.read_text(), "# prova\nexport X='<b>'\n")
        self.assertIn("X=&#39;&lt;b&gt;", self.pagina("/file/route"))
        p = self.manda("/file/route", md5=md5, contenuto="altro").get_data(as_text=True)
        self.assertIn("changed in the meantime", p)
        self.assertIn("altro\n</textarea>", p)
        md5 = re.search(r'name="md5" value="(\w+)"', self.pagina("/file/route"))[1]
        self.assertIn("wrong syntax", self.manda("/file/route", md5=md5, contenuto="if then").get_data(as_text=True))
        self.assertIn("troppo grande", self.manda("/file/route", md5=md5, contenuto="#" * 70000).get_data(as_text=True))
        self.assertIn("File scritto", self.manda("/file/route", md5=md5, contenuto="#" * 65000).get_data(as_text=True))
        self.manda("/file/sysctl", md5="new", contenuto="net.ipv4.ip_forward=1")
        self.assertEqual((self.d / "sys/sysctl.d/firewallo.conf").read_text(), "net.ipv4.ip_forward=1\n")
        self.assertEqual(self.c.get("/file/passwd").status_code, 404)

    def test_log_e_regole_attive(self):
        p = self.pagina("/log?filtro=INPUT_DROP")
        self.assertIn("203.0.113.10:41000", p)
        self.assertNotIn("93.184.216.34", p)
        self.assertIn("chain lan2wan", self.pagina("/attive"))

    def test_backup(self):
        prima = self.file("lan2lan")
        dati = self.manda("/backup/scarica").data
        self.assertEqual(dati[:2], b"\x1f\x8b")
        self.manda("/regole/lan2lan/aggiungi", proto="tcp", porta="4321")
        self.assertIn("4321", self.file("lan2lan"))
        self.assertIn("Configurazione ripristinata", self.manda("/backup/ripristina", backup=(io.BytesIO(dati), "b.tar.gz")).get_data(as_text=True))
        self.assertEqual(self.file("lan2lan"), prima)
        self.assertIn("not a firewallo backup", self.manda("/backup/ripristina", backup=(io.BytesIO(b"x"), "b")).get_data(as_text=True))

    def test_traffico_di_una_regola(self):
        self.manda("/regole/fw2wan/aggiungi", proto="udp", porta="9999", azione="drop", nome="spia")
        n = re.search(r'id="r-fw2wan-(\d+)"[^>]*data-cerca="spia', self.pagina("/regole"))[1]
        self.assertIn("Non attiva", self.pagina("/regole"))
        self.assertIn("non tra quelle caricate", self.pagina(f"/regole/fw2wan/{n}/traffico"))
        self.applica()
        manda = "for i in 1 2 3; do echo x > /dev/udp/198.51.100.1/9999; done; timeout 0.3 bash -c 'echo > /dev/tcp/198.51.100.1/80'"
        subprocess.run(["nsenter", "-t", (self.d / "rete.pid").read_text().strip(), "-U", "-n", "--preserve-credentials", "bash", "-c", manda],
                       capture_output=True)
        p = self.pagina(f"/regole/fw2wan/{n}/traffico")
        self.assertIn('<p class="cifra">3</p>', p)
        self.assertIn("non scrive nei log", p)
        self.assertRegex(self.pagina("/regole"), rf'/regole/fw2wan/{n}/traffico"[^>]*>3</a>')
        self.assertRegex(self.pagina("/regole/fw2wan/porte/traffico"), r"TCP 80</td><td class=\"fine-riga\">[1-9]")
        tv = re.search(r'id="r-lan2wan-(\d+)"[^>]*data-cerca="tv ospiti', self.pagina("/regole"))[1]
        p = self.pagina(f"/regole/lan2wan/{tv}/traffico")
        self.assertIn("142.250.180.10:443", p)
        self.assertIn("Bloccato", p)
        self.assertNotIn("93.184.216.34", p)
        self.assertIn("93.184.216.34:443", self.pagina("/regole/lan2wan/porte/traffico?periodo=1h"))
        self.assertEqual(self.c.get("/regole/lan2wan/1/traffico?periodo=x").status_code, 404)
        self.assertIn("non c&#39;è più", self.pagina("/regole/lan2wan/99/traffico"))

    def test_traffico_del_nat(self):
        self.manda("/nat/uscita", interfaccia="ens19", da="198.51.100.2", nome="fw conta", nuovo="198.51.100.2")
        n = lambda: re.search(r'id="n-(\d+)"(?:(?!</tr>).)*fw conta', self.pagina("/nat"), re.S)[1]
        self.assertRegex(self.pagina("/nat"), r"(?s)fw conta(?:(?!</tr>).)*Non attiva")
        self.applica()
        subprocess.run(["nsenter", "-t", (self.d / "rete.pid").read_text().strip(), "-U", "-n", "--preserve-credentials", "timeout", "0.3",
                        "bash", "-c", "echo > /dev/tcp/198.51.100.1/80"], capture_output=True)
        p = self.pagina(f"/nat/{n()}/traffico")
        self.assertIn('<p class="cifra">1</p>', p)
        self.assertIn("connessioni tradotte", p)
        self.assertIn("non scrive nei log", p)
        self.assertRegex(self.pagina("/nat"), r'(?s)sito web(?:(?!</tr>).)*/traffico"[^>]*>0</a>')
        self.assertRegex(self.pagina("/nat"), r'(?s)Automatico per la LAN(?:(?!</tr>).)*/traffico\?rete=10.0.0.0/24"[^>]*>0</a>')
        p = self.pagina("/nat/automatico/traffico?rete=10.0.0.0/24")
        self.assertIn("10.0.0.10:51000", p)
        self.assertIn("Tradotto", p)
        self.assertEqual(self.c.get("/nat/automatico/traffico?rete=1.1.1.1").status_code, 404)

    def test_versioni(self):
        def ultima():
            return max(int(n) for n in re.findall(r"/versioni/(\d+)/ripristina", self.pagina("/versioni")))
        self.manda("/versioni/salva", testo="--partenza <b>")
        p, n = self.pagina("/versioni"), ultima()
        self.assertIn("partenza &lt;b&gt;", p)
        prima = self.file("lan2dmz")
        self.manda("/regole/lan2dmz/aggiungi", proto="tcp", porta="4545")
        p = self.pagina("/versioni")
        self.assertIn("Modifiche non ancora in una versione", p)
        self.assertIn("filter/lan2dmz", p)
        p = self.pagina(f"/versioni/{n}?con=oggi")
        self.assertRegex(p, r'<span class="piu">\+[^\n]*4545')
        self.applica()
        self.assertEqual(ultima(), n + 1)                                      # la fa la conferma
        self.assertNotIn("Modifiche non ancora", self.pagina("/versioni"))
        self.assertRegex(self.pagina(f"/versioni/{n + 1}"), r'<span class="piu">\+[^\n]*4545')
        self.assertIn("4545", self.pagina(f"/versioni/{n + 1}?file=filter/lan2dmz"))
        self.assertNotIn("4545", self.pagina(f"/versioni/{n}?file=filter/lan2dmz"))
        self.assertEqual(self.c.get(f"/versioni/{n}?file=../../etc/passwd").status_code, 404)
        p = self.manda(f"/versioni/{n}/ripristina").get_data(as_text=True)
        self.assertIn(f"Rimessi i file della versione {n}", p)
        self.assertIn("Modifiche scritte ma non attive", p)
        self.assertEqual(self.file("lan2dmz"), prima)
        self.assertIn("4545", self.attive())                                   # le regole cambiano solo con Applica
        self.assertIn("Questa versione non c", self.pagina("/versioni/999"))
        self.assertIn("there is no version 999", self.manda("/versioni/999/ripristina").get_data(as_text=True))
        self.assertIn("più vecchia", self.pagina("/versioni/1"))

    def test_ferma_e_riavvia(self):
        self.assertIn("Fermo: tutto aperto", self.manda("/ferma/stop").get_data(as_text=True))
        self.assertNotIn("policy drop", self.attive())
        self.assertIn("policy drop", self.applica())

    def test_testo_ostile_nelle_regole_non_diventa_html(self):
        with open(self.d / "etc/firewallo/filter/wan2wan", "a") as f:
            f.write('\n# x\necho "<script>alert(1)</script>"\n')
        p = self.pagina("/regole/wan2wan")
        self.assertNotIn("<script>alert", p)
        self.assertIn("&lt;script&gt;alert", p)

    def test_blueview(self):
        self.assertIn("Collega BlueView", self.pagina("/blueview"))
        for no in ("javascript:alert(1)", "http://x; script-src *", "http://a@b/", 'http://x/"', "x"):
            self.assertIn("Indirizzo non valido", self.manda("/blueview", indirizzo=no).get_data(as_text=True), no)
        self.manda("/blueview", indirizzo="http://localhost:8080/#/fw/live")
        r = self.c.get("/blueview")
        self.assertNotIn("errore di certificato", r.get_data(as_text=True))
        self.assertIn("; frame-src http://localhost:8080", r.headers["Content-Security-Policy"])
        self.assertTrue(r.headers["Content-Security-Policy"].endswith("http://localhost:8080"))
        p = r.get_data(as_text=True)
        self.assertIn('src="http://localhost:8080/#/fw/live"', p)
        self.assertNotIn("continua a chiedere", p)
        self.assertNotIn("frame-src", self.c.get("/").headers["Content-Security-Policy"])
        self.assertIn('<h1 class="nascosto">BlueView</h1>', r.get_data(as_text=True))     # il nome si vede già nella cornice
        self.manda("/blueview", indirizzo="https://altro.example/")
        self.assertIn("continua a chiedere", self.pagina("/blueview"))
        self.assertIn("errore di certificato", self.pagina("/blueview"))                   # solo in https
        self.manda("/blueview", indirizzo="")
        self.assertIn("Collega BlueView", self.pagina("/blueview"))

    def test_blueview_senza_password(self):
        import json, base64, hmac
        from firewebbo import biglietto_blueview
        self.assertIn("vuole BlueView in https", self.manda("/blueview", indirizzo="http://bv.example/", blueview_id="fw1").get_data(as_text=True))
        self.assertIn("Id non valido", self.manda("/blueview", indirizzo="https://bv.example/", blueview_id="x y").get_data(as_text=True))
        self.manda("/blueview", indirizzo="https://bv.example/", blueview_id="fw-1")
        with self.app.app_context():
            from firewebbo import db as D
            chiave = D.riga("SELECT blueview_chiave FROM firewall LIMIT 1")["blueview_chiave"]
        self.assertGreaterEqual(len(chiave), 40)
        r = self.c.get("/blueview"); p = r.get_data(as_text=True)
        self.assertTrue(r.headers["Content-Security-Policy"].endswith("; frame-src https://bv.example"))
        self.assertIn('src="https://bv.example/embed?t=', p)
        self.assertIn("FW_1_EMBED=" + chiave, p)
        self.assertIn('"embed_key_env": "FW_1_EMBED"', p)
        # il biglietto: firma HMAC con la chiave, kid = id, 60 secondi, sola lettura per un firewall
        t = p.split('/embed?t=')[1].split('"')[0]
        testa, corpo, firma = t.split(".")
        dec = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
        self.assertEqual(json.loads(dec(testa))["kid"], "fw-1")
        c = json.loads(dec(corpo)); self.assertEqual((c["fw"], c["exp"] - c["iat"]), ("fw-1", 60))
        self.assertEqual(dec(firma), hmac.new(chiave.encode(), f"{testa}.{corpo}".encode(), "sha256").digest())
        self.assertNotEqual(t, biglietto_blueview(chiave, "fw-1", "x"))           # un biglietto nuovo ogni volta
        self.manda("/blueview", indirizzo="https://bv.example/", blueview_id="fw-1", nuova_chiave="1")
        with self.app.app_context():
            self.assertNotEqual(D.riga("SELECT blueview_chiave FROM firewall LIMIT 1")["blueview_chiave"], chiave)
        self.manda("/blueview", indirizzo="")
        with self.app.app_context():
            self.assertEqual(D.riga("SELECT blueview_chiave FROM firewall LIMIT 1")["blueview_chiave"], "")

    def test_traffico_in_diretta(self):
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer

        class Finto(BaseHTTPRequestHandler):
            testo = ('# HELP x\nnode_network_receive_bytes_total{device="ens18"} 1.9852473e+07\nnode_network_transmit_bytes_total{device="ens18"} 42\n'
                     'node_network_receive_packets_total{device="ens18"} 7\n')

            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(self.testo.encode())

            def log_message(self, *_):
                pass
        p = self.pagina("/")
        self.assertIn('data-interfaccia="ens18" data-zona="LANIF"', p)
        self.assertIn("--web.listen-address=demo.locale:9100", p)
        with self.app.app_context():
            n = db.scrivi("INSERT INTO firewall (nome, host) VALUES ('Contatori', '127.0.0.1')")
        s = HTTPServer(("127.0.0.1", 0), Finto)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        try:
            with mock.patch("firewebbo.firewall.PORTA_CONTATORI", s.server_port):
                r = self.c.get(f"/traffico/{n}")
                self.assertEqual((r.json["ok"], r.json["interfacce"]), (True, {"ens18": [19852473.0, 42.0]}))
                self.assertIsNone(r.headers.get("Set-Cookie"))                                   # non allunga l'accesso
                Finto.testo = "un altro programma"
                self.assertEqual(self.c.get(f"/traffico/{n}").json, {"ok": False})
                s.shutdown(); s.server_close()
                self.assertEqual(self.c.get(f"/traffico/{n}").json, {"ok": False})               # spento
            self.assertEqual(self.c.get("/traffico/999").status_code, 404)
            self.assertEqual(self.app.test_client().get(f"/traffico/{n}").status_code, 302)      # senza accesso
            with mock.patch("firewebbo.firewall.mio_indirizzo", return_value="10.0.0.77"):
                p = self.pagina("/traffico/regola")
            for testo in ('value="9100"', 'value="10.0.0.77"', 'value="traffico interfacce"'):
                self.assertIn(testo, p)
        finally:
            with self.app.app_context():
                db.scrivi("DELETE FROM firewall WHERE id=?", n)

    def test_traffico_wan_contato_una_volta(self):
        def conta(wan, *schede, **altre):
            return regole.conta_wan({"conf": {"WANIF": wan, **altre}, "interfaces": [{"name": n, "state": s, "addresses": []} for n, s in schede]})
        su = [(n, "UP") for n in ("ens18", "ens19", "ens22")] + [("lo", "UNKNOWN"), ("ppp0", "UNKNOWN"), ("docker0", "UP")]
        self.assertEqual(conta("ens19 ens22 ppp0", *su, LANIF="ens18"), ["ens19", "ens22"])            # la ppp passa in una delle due
        self.assertEqual(conta("ens19 ppp0", *su, LANIF="ens18"), ["ens19", "ppp0"])                   # passa nella ens22, che non ha zona
        self.assertEqual(conta("ppp0", *su, LANIF="ens18 ens19 ens22"), ["ppp0"])
        self.assertEqual(conta("ens19 ens19.100 ens22.7", *su, LANIF="ens18"), ["ens19", "ens22.7"])
        self.assertEqual(conta(""), [])

    def test_misure_in_alto(self):
        """I numeri in alto: cosa si ricava da node_exporter, e che le interfacce della WAN si chiedono una volta al minuto."""
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer
        pieno = ('node_cpu_seconds_total{cpu="0",mode="idle"} 90\nnode_cpu_seconds_total{cpu="0",mode="user"} 10\nnode_cpu_seconds_total{cpu="1",mode="idle"} 1.0e+02\n'
                 'node_memory_MemTotal_bytes 2e+09\nnode_memory_MemAvailable_bytes 5e+08\nnode_boot_time_seconds 1000\nnode_time_seconds 4600.5\nnode_nf_conntrack_entries 71\n'
                 'node_filesystem_size_bytes{device="/dev/sda1",mountpoint="/"} 100\nnode_filesystem_avail_bytes{device="/dev/sda1",mountpoint="/"} 72\n'
                 'node_filesystem_size_bytes{device="/dev/sdb",mountpoint="/boot"} 900\n'
                 'node_network_receive_bytes_total{device="ens18"} 5\nnode_network_transmit_bytes_total{device="ens18"} 6\n'
                 'node_network_receive_bytes_total{device="ens19"} 7\nnode_network_transmit_bytes_total{device="ens19"} 8\n')

        class Finto(BaseHTTPRequestHandler):
            testo, spento = pieno, False                   # spento: un gruppo disattivato, che chiesto per nome dà 400

            def do_GET(self):
                self.send_response(400 if self.spento and "collect" in self.path else 200)
                self.end_headers()
                self.wfile.write(self.testo.encode())

            def log_message(self, *_):
                pass
        with self.app.app_context():
            n = db.scrivi("INSERT INTO firewall (nome, host) VALUES ('Misure', '127.0.0.1')")
        chiesti = []

        def esegui(fw, *c, **k):
            chiesti.append(c)
            return {"ok": True, "conf": {"WANIF": "ens19 ppp0"}}
        s = HTTPServer(("127.0.0.1", 0), Finto)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        try:
            with mock.patch("firewebbo.firewall.PORTA_CONTATORI", s.server_port), mock.patch.object(Firewall, "esegui", esegui):
                r = self.c.get(f"/misure/{n}")
                self.assertIsNone(r.headers.get("Set-Cookie"))                                   # non allunga l'accesso
                atteso = {"ok": True, "cpu": [190.0, 200.0], "ram": 75.0, "disco": 28.0, "acceso": 3600, "connessioni": 71, "wan": {"ens19": [7.0, 8.0]}}
                self.assertEqual({k: v for k, v in r.json.items() if k != "t"}, atteso)
                Finto.spento = True
                self.assertEqual({k: v for k, v in self.c.get(f"/misure/{n}").json.items() if k != "t"}, atteso)
                self.assertEqual(chiesti, [("conf",)])
                Finto.testo = 'node_network_receive_bytes_total{device="ens19"} 7\nnode_network_transmit_bytes_total{device="ens19"} 8\n'
                r = self.c.get(f"/misure/{n}").json
                self.assertEqual([r[k] for k in ("ok", "cpu", "ram", "disco", "acceso", "connessioni")], [True] + [None] * 5)
                Finto.testo = "un altro programma"
                self.assertEqual(self.c.get(f"/misure/{n}").json, {"ok": False})
                s.shutdown(); s.server_close()
                self.assertEqual(self.c.get(f"/misure/{n}").json, {"ok": False})                # spento
            self.assertEqual(self.c.get("/misure/999").status_code, 404)
            self.assertEqual(self.app.test_client().get(f"/misure/{n}").status_code, 302)       # senza accesso
        finally:
            with self.app.app_context():
                db.scrivi("DELETE FROM firewall WHERE id=?", n)
        self.assertIn('id="misure"', self.pagina("/regole"))
        self.assertNotIn('id="misure"', self.pagina("/utenti"))                                 # non riguarda un firewall

    def test_blueview_con_il_consenso(self):
        from urllib.parse import parse_qs, urlsplit

        def chiedi(dove="https://bv.example/#/x"):
            p = self.manda("/blueview/collega", indirizzo=dove).get_data(as_text=True)
            vai = urlsplit(html.unescape(re.search(r'http-equiv="refresh" content="0;url=([^"]+)"', p)[1]))
            return vai, {k: v[0] for k, v in parse_qs(vai.query).items()}

        def torna(**dati):
            return self.manda("/blueview/conferma", **dati).get_data(as_text=True)

        def salvato():
            with self.app.app_context():
                return tuple(db.riga("SELECT blueview, blueview_id, blueview_chiave, blueview_origine FROM firewall LIMIT 1"))
        vuoto, chiave = ("", "", "", ""), "k" * 43
        for no in ("http://bv.example/", "javascript:alert(1)", "https://a@b/", ""):
            self.assertIn("Indirizzo non valido", self.manda("/blueview/collega", indirizzo=no).get_data(as_text=True), no)
        self.assertEqual(chiedi("10.1.2.3")[0].netloc, "10.1.2.3")                             # https:// si può non scrivere
        vai, q = chiedi()
        self.assertEqual((vai.scheme, vai.netloc, vai.path), ("https", "bv.example", "/pair"))
        self.assertEqual((q["v"], q["app"], q["origin"], q["back"]), ("1", "Firewebbo", "http://localhost", "http://localhost/blueview/ritorno"))
        self.assertRegex(q["state"], r"^[A-Za-z0-9_-]{16,128}$")
        # il ritorno arriva da un altro sito, senza cookie: non deve crearne uno nuovo né chiedere l'accesso
        r = self.app.test_client().get("/blueview/ritorno")
        self.assertEqual((r.status_code, r.headers.get("Set-Cookie")), (200, None))
        self.assertIn('data-poi="/blueview/conferma"', r.get_data(as_text=True))
        self.assertIn('id="conferma-blueview"', self.pagina("/blueview/conferma"))
        self.assertIn("Richiesta scaduta", torna(state="x" * 32, id="fw-1", key=chiave))       # stato di un altro
        self.assertIn("Richiesta scaduta", torna(state=q["state"], id="fw-1", key=chiave))      # e quello vero è già consumato
        self.assertIn("non ha dato il consenso", torna(state=chiedi()[1]["state"], error="denied"))
        self.assertIn("non capisco", torna(state=chiedi()[1]["state"], id="fw-1", key="corta"))
        self.assertIn("non capisco", torna(state=chiedi()[1]["state"], id='x"', key=chiave))
        with mock.patch("firewebbo.CONSENSO", -1):
            q = chiedi()[1]
        self.assertIn("Richiesta scaduta", torna(state=q["state"], id="fw-1", key=chiave))
        self.assertEqual(salvato(), vuoto)
        q = chiedi()[1]
        p = torna(state=q["state"], id="fw-1", key=chiave)
        self.assertIn("BlueView collegato.", p)
        self.assertIn('src="https://bv.example/embed?t=', p)
        self.assertNotIn(chiave, p)                                                              # la chiave non si mostra più
        self.assertEqual(salvato(), ("https://bv.example/", "fw-1", chiave, "http://localhost"))
        self.assertNotIn("aperto da", p)
        with self.app.app_context():
            db.scrivi("UPDATE firewall SET blueview_origine='http://127.0.0.1:8090'")
        self.assertIn("aperto da http://127.0.0.1:8090", self.pagina("/blueview"))
        self.assertIn("BlueView collegato", self.pagina("/registro"))
        self.manda("/blueview", indirizzo="")                                                    # Scollega
        self.assertEqual(salvato(), vuoto)

    def test_blueview_id_e_non_nome(self):
        with self.app.app_context():
            altro = db.scrivi("INSERT INTO firewall (nome, host, blueview, blueview_id) VALUES ('Zeta', '10.0.0.9', 'https://bv.example/', 'fwallo')")
        try:
            self.assertIn('value="https://bv.example/"', self.pagina("/blueview"))                 # proposto l'indirizzo degli altri
            self.assertIn("userebbero la stessa chiave", self.manda("/blueview", indirizzo="https://bv.example/", blueview_id="Fwallo").get_data(as_text=True))
        finally:
            with self.app.app_context():
                db.scrivi("DELETE FROM firewall WHERE id=?", altro)

    def test_blocco_da_blueview(self):
        q = "what=ip&remote=198.51.100.7&chains=wan2fw"
        self.assertIn("Blocca 198.51.100.7 in wan2fw", self.pagina("/blueview/blocca?" + q))
        p = self.pagina("/blueview/blocca?" + q + "&scelta=ip-wan2fw")                     # editor della catena, compilato
        self.assertIn("ip saddr 198.51.100.7 counter drop", p)
        self.assertIn('name="cima" value="1" checked', p)
        self.assertNotIn("198.51.100.7", self.file("wan2fw"))                                 # niente scritto finora
        self.manda("/regole/libera", zona_da="wan", zona_a="fw", cima="1",
                   testo='ip saddr 198.51.100.7 counter drop comment "BlueView blocco 198.51.100.7"')
        prima = next(l for l in self.file("wan2fw").splitlines() if "rule" in l and "NFT" in l)
        self.assertIn("198.51.100.7", prima)                                                  # in cima alla catena
        # il testo come lo lascia il bottone "Aggiungi log" (pagina.js)
        self.assertIn('id="log-nel-testo"', p)
        self.manda("/regole/libera", zona_da="wan", zona_a="fw",
                   testo='ip saddr 198.51.100.8 log prefix "wan2fw : BlueView blocco 198.51.100.8 " counter drop comment "BlueView blocco 198.51.100.8"')
        self.assertIn('wan2fw : BlueView blocco 198.51.100.8 ', self.file("wan2fw"))
        self.assertIn("Proposta di blocco non valida", self.pagina("/blueview/blocca?what=ip&remote=x"))

    def test_firewall_collegati(self):
        self.assertIn("indirizzo valido", self.manda("/firewall/aggiungi", nome="X", host="-oProxyCommand=touch").get_data(as_text=True))
        self.manda("/firewall/aggiungi", nome="Secondo", host="10.0.0.2", porta="2222")
        with self.app.app_context():
            numero = db.riga("SELECT id FROM firewall WHERE nome='Secondo'")["id"]
        self.assertIn("Secondo", self.pagina("/firewall"))
        self.assertNotIn("10.0.0.2:2222</span>", self.manda(f"/firewall/{numero}/togli").get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()
