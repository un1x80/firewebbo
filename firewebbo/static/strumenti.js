// Strumenti di rete: avvia la prova sul firewall, ne legge il testo ogni secondo e lo mostra come numeri, tabella o grafico.
const modulo = document.querySelector("#strumento"), parla = document.documentElement.lang;
const numeroBello = (n, cifre = 1) => new Intl.NumberFormat(parla, { maximumFractionDigits: cifre }).format(n);
const milli = (n) => numeroBello(n, n < 1 ? 2 : 1) + " ms";
const elemento = (nome, testo, classe) => { const e = document.createElement(nome); if (testo !== undefined) e.textContent = testo; if (classe) e.className = classe; return e; };
const posto = (id) => document.querySelector("#" + id);

function tabella(testate, righe) {
  const giro = elemento("div", undefined, "scorri"), t = elemento("table", undefined, "fitta"), capo = t.createTHead().insertRow(), corpo = t.createTBody();
  testate.forEach((x) => capo.append(elemento("th", x)));
  righe.forEach((r) => { const riga = corpo.insertRow(); r.forEach((x) => { riga.insertCell().textContent = x; }); });
  giro.append(righe.length ? t : elemento("p", T("Niente da mostrare."), "vuoto"));
  posto("esito").replaceChildren(giro);
}
const numeri = (...coppie) => posto("numeri").replaceChildren(...coppie.map(([nome, valore]) => { const s = elemento("span", nome); s.prepend(elemento("b", valore)); return s; }));

// Una serie sola: valori in ordine, null dove manca
function andamento(valori, unita) {
  const NS = "http://www.w3.org/2000/svg", s = posto("esito").querySelector("svg") || document.createElementNS(NS, "svg");
  if (!s.isConnected) { s.setAttribute("class", "andamento"); s.setAttribute("role", "img"); posto("esito").replaceChildren(s); }
  const L = s.clientWidth || 600, A = 180, sx = 78, veri = valori.filter((v) => v !== null), alto = Math.max(...veri, 0.001);
  const p = 10 ** Math.floor(Math.log10(alto)), max = [1, 2, 5, 10].map((x) => x * p).find((x) => x >= alto), pezzi = [];
  const x = (i) => sx + i * (L - sx - 10) / Math.max(valori.length - 1, 9), y = (v) => 164 - v / max * 150;
  const metti = (nome, attributi, testo) => { const e = document.createElementNS(NS, nome); for (const k in attributi) e.setAttribute(k, attributi[k]); if (testo) e.textContent = testo; pezzi.push(e); };
  for (const q of [0, 0.5, 1]) { metti("line", { class: "griglia-asse", x1: sx, x2: L - 10, y1: y(max * q), y2: y(max * q) }); metti("text", { x: sx - 8, y: y(max * q) + 4, "text-anchor": "end" }, `${numeroBello(max * q, 2)} ${unita}`); }
  metti("path", { d: valori.map((v, i) => (v === null ? "" : (i && valori[i - 1] !== null ? "L" : "M") + x(i).toFixed(1) + " " + y(v).toFixed(1))).join("") });
  valori.forEach((v, i) => { if (v !== null && valori.length < 40) metti("circle", { cx: x(i), cy: y(v), r: 3 }); });
  s.setAttribute("viewBox", `0 0 ${L} ${A}`);
  s.setAttribute("aria-label", veri.map((v) => numeroBello(v)).join(", "));
  s.replaceChildren(...pezzi);
}

const media = (v) => v.reduce((a, b) => a + b, 0) / v.length;
// Ogni vista riceve tutto il testo arrivato finora, e se la prova è finita
const VISTE = {
  testo: (t) => { posto("uscita").textContent = t; },
  porta(t, finito, uscita) {
    if (finito) numeri([/^open$/m.test(t) ? T("Aperta") : /refused/.test(t) ? T("Chiusa: il computer c'è, ma rifiuta") : uscita === 124 || /timed out/.test(t) ? T("Nessuna risposta: filtrata o spento") : T("Non raggiungibile"), ""].reverse());
    posto("uscita").textContent = t.replace(/^open\n?$/m, "");
  },
  ping(t, finito) {
    const tempi = new Map([...t.matchAll(/icmp_seq=(\d+).*?time[=<]([\d.]+)/g)].map((m) => [Number(m[1]), Number(m[2])])), v = [...tempi.values()];
    const fine = t.match(/(\d+) packets transmitted, (\d+)/), ultimo = Math.max(0, ...tempi.keys()), mandati = fine ? Number(fine[1]) : ultimo;
    if (mandati) {
      numeri([T("Risposte"), `${v.length} / ${mandati}`], [T("Persi"), numeroBello((1 - v.length / mandati) * 100) + "%"],
        ...(v.length ? [[T("Medio"), milli(media(v))], [T("Migliore"), milli(Math.min(...v))], [T("Peggiore"), milli(Math.max(...v))]] : []));
      if (v.length > 1) andamento(Array.from({ length: Math.max(mandati, ultimo) }, (_, i) => tempi.get(i + 1) ?? null), "ms");
    }
    posto("uscita").textContent = t;
  },
  // mtr --raw: x passaggio pacchetto (mandato), h passaggio indirizzo, d passaggio nome, p passaggio microsecondi pacchetto
  mtr(t, finito) {
    const passi = [];
    for (const r of t.split("\n")) {
      const [che, n, a] = r.split(" ");
      if (!/^[xhdp]$/.test(che) || !/^\d+$/.test(n) || a === undefined) continue;
      const p = (passi[n] ??= { chi: new Set(), nome: "", mandati: 0, tempi: [] });
      if (che === "x") p.mandati++; else if (che === "h") p.chi.add(a); else if (che === "d") p.nome = a; else p.tempi.push(Number(a) / 1000);
    }
    // Oltre la destinazione mtr prova ancora qualche passaggio, senza risposta o con lo stesso indirizzo: non sono strada
    const pieni = Array.from(passi, (p) => p || { chi: new Set(), nome: "", mandati: 0, tempi: [] });
    while (pieni.length > 1 && !pieni.at(-1).chi.size && (finito || pieni.at(-1).mandati < 2)) pieni.pop();
    const chi = (p) => [...p.chi].join(), arrivo = pieni.length ? chi(pieni.at(-1)) : "";
    if (arrivo) pieni.length = pieni.findIndex((p) => chi(p) === arrivo) + 1;
    tabella([T("Passaggio"), T("Indirizzo"), T("Persi"), T("Mandati"), T("Ultimo"), T("Medio"), T("Migliore"), T("Peggiore")], pieni.map((p, i) => {
      const v = p.tempi, mandati = Math.max(p.mandati, v.length), ms = (x) => (v.length ? milli(x) : "—");
      return [i + 1, p.chi.size ? [...p.chi].join(", ") + (p.nome && !p.chi.has(p.nome) ? ` (${p.nome})` : "") : T("nessuna risposta"),
        // L'ultimo mandato può essere ancora in viaggio
        mandati ? numeroBello(Math.max(0, 1 - v.length / Math.max(1, mandati - (finito || mandati === v.length ? 0 : 1))) * 100) + "%" : "—", mandati, ms(v.at(-1)), ms(media(v)), ms(Math.min(...v)), ms(Math.max(...v))];
    }));
    if (finito && !passi.length) posto("uscita").textContent = t;
  },
  // Righe di iperf3: con più connessioni vale quella [SUM]
  iperf(t) {
    const righe = [...t.matchAll(/^\[\s*(SUM|\d+)\]\s+([\d.]+)-([\d.]+)\s+sec\s+[\d.]+ \w*Bytes\s+([\d.]+) ([KMGT]?)bits\/sec(.*)$/gm)];
    const somma = righe.some((r) => r[1] === "SUM"), buone = righe.filter((r) => !somma || r[1] === "SUM");
    const mega = (r) => Number(r[4]) * { "": 1e-6, K: 1e-3, M: 1, G: 1e3, T: 1e6 }[r[5]], finale = buone.filter((r) => /sender|receiver/.test(r[6])).at(-1);
    const v = buone.filter((r) => !/sender|receiver/.test(r[6]) && r[3] - r[2] > 0.5 && r[3] - r[2] < 1.6).map(mega);
    if (v.length) {
      const bello = (n) => (n >= 1000 ? numeroBello(n / 1000, 2) + " Gbit/s" : numeroBello(n) + " Mbit/s");
      numeri([finale ? T("Media") : T("Velocità"), bello(finale ? mega(finale) : v.at(-1))], [T("Migliore"), bello(Math.max(...v))], [T("Peggiore"), bello(Math.min(...v))]);
      andamento(v, "Mbit/s");
    }
    posto("uscita").textContent = t;
  },
  vicini(t, finito) {
    if (!finito) return;
    try {
      tabella([T("Indirizzo"), "MAC", T("Interfaccia"), T("Stato")], JSON.parse(t).map((x) => [x.dst, x.lladdr || "—", x.dev, (x.state || []).join(", ")]));
    } catch { posto("uscita").textContent = t; }
  },
  connessioni(t, finito) {
    if (!finito) return;
    const righe = t.split("\n").map((r) => {
      const c = {}; for (const [, k, v] of r.matchAll(/(\w+)=(\S+)/g)) if (!(k in c)) c[k] = v;
      const byte = [...r.matchAll(/bytes=(\d+)/g)].reduce((a, m) => a + Number(m[1]), 0);
      return c.src && { proto: r.match(/\b(tcp|udp|icmpv6|icmp|gre|esp|sctp)\b/)?.[1] || "", ...c, stato: r.match(/\b[A-Z][A-Z_]{4,}\b/)?.[0] || "", byte };
    }).filter(Boolean).sort((a, b) => b.byte - a.byte);
    if (!righe.length && /error|unknown/i.test(t)) { posto("uscita").textContent = t; return; }
    const conByte = righe.some((r) => r.byte), con = (ip, p) => (p ? (ip.includes(":") ? `[${ip}]:${p}` : `${ip}:${p}`) : ip);
    tabella([T("Protocollo"), T("Da"), T("A"), T("Stato"), ...(conByte ? [T("Byte")] : [])],
      righe.map((r) => [r.proto.toUpperCase(), con(r.src, r.sport), con(r.dst, r.dport), r.stato || "—", ...(conByte ? [numeroBello(r.byte, 0)] : [])]));
  },
};

if (modulo) {
  const avvia = modulo.querySelector("button"), ferma = posto("ferma"), stato = posto("stato");
  let corrente = null;                                     // la prova che si sta guardando
  const dici = (testo, tipo) => stato.replaceChildren(elemento("span", testo, "spia " + tipo));
  const chiedi = async (dove, opzioni) => (await fetch(dove, { redirect: "error", ...opzioni })).json();
  const indirizzo = (id) => modulo.dataset.prova.replace("PROVA", encodeURIComponent(id));
  const libero = (si) => { avvia.disabled = !si; ferma.hidden = si; };
  const manda = () => ({ method: "POST", body: new URLSearchParams(new FormData(modulo)) });

  async function segui(prova) {
    let testo = "", da = 0, guasti = 0;
    while (corrente === prova) {
      let r;
      try { r = await chiedi(`${indirizzo(prova.id)}?da=${da}`); } catch { r = null; }
      if (corrente !== prova) return;
      if (!r?.ok) {
        if (++guasti < 4) { await new Promise((ok) => setTimeout(ok, 2000)); continue; }        // una prova che riempie la linea può rallentare le risposte
        dici(r?.errore || T("Il firewall non risponde."), "male"); break;
      }
      guasti = 0; testo += r.text; da = r.size;
      VISTE[modulo.dataset.vista](testo, !r.running, r.exit);
      if (!r.running) {
        const [detto, tipo] = r.truncated ? [T("Fermato: il risultato era troppo lungo"), "medio"] : prova.fermata ? [T("Fermato"), "medio"]
          : r.exit === 124 && modulo.dataset.vista !== "porta" ? [T("Fermato: tempo massimo raggiunto"), "medio"] : r.exit && modulo.dataset.vista !== "porta" ? [T("Finito con un errore"), "male"] : [T("Finito"), "bene"];
        dici(detto, tipo);
        if (posto("fallita")) posto("fallita").hidden = !r.exit || prova.fermata || /refused/.test(testo);          // chi rifiuta ha risposto: il pacchetto è uscito
        if (r.exit && !posto("uscita").textContent) posto("uscita").textContent = testo;
        break;
      }
      await new Promise((ok) => setTimeout(ok, 1000));
    }
    if (corrente === prova) { corrente = null; libero(true); }
  }

  modulo.addEventListener("submit", async (e) => {
    e.preventDefault(); e.stopImmediatePropagation();
    if (posto("fallita")) posto("fallita").hidden = true;
    libero(false); ferma.hidden = true; dici(T("In corso…"), "medio");
    for (const x of ["numeri", "esito", "uscita"]) posto(x).replaceChildren();
    let r;
    try { r = await chiedi(modulo.dataset.avvia, manda()); } catch { r = null; }
    if (!r?.ok) { dici(r?.errore || T("Il firewall non risponde."), "male"); libero(true); return; }
    if (r.indirizzo) dici(`${T("In corso…")} ${modulo.elements.host.value.trim()} → ${r.indirizzo}`, "medio");
    libero(false); corrente = { id: r.id, fermata: false }; segui(corrente);
  });
  ferma.addEventListener("click", () => { if (corrente) { corrente.fermata = true; chiedi(indirizzo(corrente.id) + "/ferma", manda()).catch(() => {}); } });
  // Chi lascia la pagina non lascia una prova che riempie la linea
  addEventListener("pagehide", () => { if (corrente) navigator.sendBeacon(indirizzo(corrente.id) + "/ferma", new URLSearchParams(new FormData(modulo))); });
}
