"""Ogni testo dell'interfaccia deve avere la sua traduzione in ogni file di firewebbo/lingue."""
import ast
import re
import tempfile
import unittest
from pathlib import Path

from jinja2 import Environment, nodes
from werkzeug.security import generate_password_hash

import firewebbo
from firewebbo import db, lingua

QUI = Path(lingua.__file__).parent
# Funzioni che prendono un testo da mostrare: quale argomento, e quali argomenti con un nome
FUNZIONI = {"T": (0,), "N": (0,), "flash": (0,), "agisci": (0,), "cambia": (0,), "registra": (2,), "scrivi_nat": (0,)}


def rami(n):
    """Le stringhe che un'espressione può valere: anche quelle dei due rami di un if."""
    if isinstance(n, ast.Constant) and isinstance(n.value, str):
        return {n.value}
    if isinstance(n, ast.IfExp):
        return rami(n.body) | rami(n.orelse)
    if isinstance(n, ast.BoolOp):
        return set().union(*map(rami, n.values))
    return set()


def testi():
    fuori = {}
    ambiente = Environment()
    for f in sorted((QUI / "templates").glob("*.html")):
        for c in ambiente.parse(f.read_text(encoding="utf-8")).find_all(nodes.Call):
            if isinstance(c.node, nodes.Name) and c.node.name in ("_", "_h") and isinstance(c.args[0], nodes.Const):
                fuori.setdefault(str(c.args[0].value), f.name)
    for f in sorted(QUI.glob("*.py")):
        for c in ast.walk(ast.parse(f.read_text(encoding="utf-8"))):
            if isinstance(c, ast.Call):
                nome = getattr(c.func, "id", getattr(c.func, "attr", ""))
                mostrati = [c.args[i] for i in FUNZIONI.get(nome, ()) if i < len(c.args)]
                mostrati += [k.value for k in c.keywords if k.arg in ("fatto", "cambiate")]
                for s in set().union(*map(rami, mostrati)):
                    fuori.setdefault(s, f.name)
    for s in lingua.NELLA_PAGINA:
        fuori.setdefault(s, "pagina.js")
    fuori.pop("", None)
    return fuori


class Lingue(unittest.TestCase):
    def test_complete(self):
        servono = testi()
        self.assertGreater(len(servono), 500)
        for sigla, catalogo in lingua.TESTI.items():
            if sigla == "it":
                continue
            with self.subTest(lingua=sigla):
                self.assertEqual({s: f for s, f in servono.items() if not catalogo.get(s)}, {}, "mancano")
                self.assertEqual(set(catalogo) - set(servono) - {"lingua"}, set(), "non servono più")

    def test_valori_e_tag(self):
        """Una traduzione usa gli stessi {valori} e gli stessi tag dell'originale."""
        for sigla, catalogo in lingua.TESTI.items():
            for s, t in catalogo.items():
                for cosa in (r"\{\w*\}", r"</?\w+[^>]*>"):
                    with self.subTest(lingua=sigla, testo=s):
                        self.assertEqual(sorted(re.findall(cosa, s)), sorted(re.findall(cosa, t)))

    def test_javascript(self):
        js = "".join(f.read_text(encoding="utf-8") for f in sorted((QUI / "static").glob("*.js")))
        self.assertEqual(set(re.findall(r'\bT\("([^"]+)"\)', js)), set(lingua.NELLA_PAGINA))

    def test_niente_testi_composti(self):
        """Un f-string non si può tradurre: gli avvisi usano {nome} e il valore a parte."""
        for f in QUI.glob("*.py"):
            for c in ast.walk(ast.parse(f.read_text(encoding="utf-8"))):
                if isinstance(c, ast.Call) and getattr(c.func, "id", "") in ("flash", "T", "N") and c.args:
                    self.assertFalse(any(isinstance(x, ast.JoinedStr) for x in ast.walk(c.args[0])), f"{f.name}:{c.lineno}")


class Scelta(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.app = firewebbo.crea_app(Path(tmp.name) / "dati")
        with self.app.app_context():
            for nome in ("ada", "bea"):
                db.scrivi("INSERT INTO utenti (nome, password) VALUES (?, ?)", nome, generate_password_hash("una-password-lunga"))
        self.c = self.app.test_client()

    def manda(self, dove, **dati):
        with self.c.session_transaction() as s:
            dati["csrf"] = s.get("csrf", "")
        return self.c.post(dove, data=dati)

    def entra(self, nome):
        self.c.get("/entra")
        self.manda("/entra", nome=nome, password="una-password-lunga")
        self.c.get("/account")

    def lingua(self, dove="/account", browser=None):
        p = self.c.get(dove, headers={"Accept-Language": browser} if browser else {}).get_data(as_text=True)
        return re.search(r'<html lang="(\w+)"', p)[1]

    def test_dal_browser(self):
        for browser, attesa in ((None, "it"), ("it-IT,it;q=0.9,en;q=0.5", "it"), ("en-US,en;q=0.9,it;q=0.5", "en"), ("de-DE,de;q=0.9", "en")):
            self.assertEqual(self.lingua("/entra", browser), attesa, browser)
        self.assertIn("Sign in", self.c.get("/entra", headers={"Accept-Language": "en"}).get_data(as_text=True))

    def test_la_scelta_resta_all_utente(self):
        self.entra("ada")
        self.assertEqual(self.manda("/lingua", lingua="en").status_code, 302)
        self.assertEqual(self.lingua(browser="it"), "en")
        self.manda("/esci")
        self.entra("bea")
        self.assertEqual(self.lingua(browser="it"), "it")       # la scelta di ada non passa a chi entra dopo
        self.manda("/esci")
        self.entra("ada")
        self.assertEqual(self.lingua(browser="it"), "en")

    def test_dalla_pagina_di_accesso(self):
        self.c.get("/entra")
        self.manda("/lingua", lingua="en")
        self.assertEqual(self.lingua("/entra", "it"), "en")
        self.assertIn("Wrong name or password.", self.manda("/entra", nome="ada", password="sbagliata").get_data(as_text=True))
        self.manda("/entra", nome="ada", password="una-password-lunga")
        self.c.get("/account")
        self.manda("/esci")
        self.entra("ada")
        self.assertEqual(self.lingua(browser="it"), "en")

    def test_sbagliata(self):
        self.c.get("/entra")
        self.assertEqual(self.manda("/lingua", lingua="../en").status_code, 400)
        self.assertEqual(self.c.post("/lingua", data={"lingua": "en"}).status_code, 400)        # senza csrf


if __name__ == "__main__":
    unittest.main()
