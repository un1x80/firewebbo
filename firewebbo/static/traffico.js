// Centro di controllo: traffico in diretta delle interfacce. I contatori li legge il server da node_exporter; qui la differenza
// tra due letture diventa bit al secondo. Si ferma quando la pagina non si vede.
const live = document.querySelector("#traffico"), OGNI = 2000, FINESTRA = 300;           // ms tra le letture, secondi nel grafico
const lingua = document.documentElement.lang, storia = new Map(), righeLive = new Map();
document.querySelectorAll("tr[data-interfaccia]").forEach((r) => righeLive.set(r.dataset.interfaccia, r));
let prima = null, scelta = "", puntato = null, ultimo = 0;

const bit = (n) => {
  const [d, u] = n >= 1e9 ? [1e9, "Gb/s"] : n >= 1e6 ? [1e6, "Mb/s"] : n >= 1e3 ? [1e3, "kb/s"] : [1, "b/s"];
  return new Intl.NumberFormat(lingua, { maximumFractionDigits: n / d < 10 && d > 1 ? 1 : 0 }).format(n / d) + " " + u;
};
const svg = (nome, attributi, testo) => {
  const e = document.createElementNS("http://www.w3.org/2000/svg", nome);
  for (const [k, v] of Object.entries(attributi)) e.setAttribute(k, v);
  if (testo !== undefined) e.textContent = testo;
  return e;
};
// Massimo dell'asse: un numero tondo (1, 2, 5 per dieci), mai sotto 10 kb/s
const tondo = (n) => {
  const p = 10 ** Math.floor(Math.log10(Math.max(n, 1e4)));
  return [1, 2, 5, 10].map((x) => x * p).find((x) => x >= n) ?? 1e4;
};
// Una linea per serie; dove mancano letture si interrompe
const linea = (punti, i, x, y) => {
  let d = "", dopo = null;
  for (const p of punti) { d += (dopo !== null && p.t - dopo < 8 ? "L" : "M") + x(p.t).toFixed(1) + " " + y(p.v[i]).toFixed(1); dopo = p.t; }
  return d;
};

function piccolo(nome) {
  const s = righeLive.get(nome).querySelector("svg"), punti = storia.get(nome).filter((p) => p.t > ultimo - 60);
  const max = tondo(Math.max(0, ...punti.flatMap((p) => p.v))), x = (t) => 100 - (ultimo - t) / 60 * 100, y = (v) => 21 - v / max * 19;
  s.replaceChildren(...[0, 1].map((i) => svg("path", { class: i ? "esce" : "entra", d: linea(punti, i, x, y) })));
}

function grande() {
  const s = live.querySelector("svg"), L = s.clientWidth || 380, A = 210, sx = 62, giu = A - 22;
  const punti = storia.get(scelta) || [], max = tondo(Math.max(0, ...punti.flatMap((p) => p.v)));
  const x = (t) => L - 6 - (ultimo - t) / FINESTRA * (L - 6 - sx), y = (v) => giu - v / max * (giu - 10), pezzi = [];
  s.setAttribute("viewBox", `0 0 ${L} ${A}`);
  for (const q of [0, 0.5, 1]) pezzi.push(svg("line", { class: "griglia-asse", x1: sx, x2: L - 6, y1: y(max * q), y2: y(max * q) }), svg("text", { x: sx - 8, y: y(max * q) + 4, "text-anchor": "end" }, bit(max * q)));
  for (const m of [4, 2]) pezzi.push(svg("text", { x: x(ultimo - m * 60), y: A - 5, "text-anchor": "middle" }, `-${m} min`));
  pezzi.push(svg("text", { x: L - 6, y: A - 5, "text-anchor": "end" }, T("adesso")));
  for (const i of [0, 1]) pezzi.push(svg("path", { class: i ? "esce" : "entra", d: linea(punti, i, x, y) }));
  const p = puntato === null ? null : punti.reduce((a, b) => (!a || Math.abs(x(b.t) - puntato) < Math.abs(x(a.t) - puntato) ? b : a), null);
  if (p) {
    pezzi.push(svg("line", { class: "mirino", x1: x(p.t), x2: x(p.t), y1: 10, y2: giu }));
    for (const i of [0, 1]) pezzi.push(svg("circle", { class: i ? "esce" : "entra", cx: x(p.t), cy: y(p.v[i]), r: 4 }));
  }
  s.replaceChildren(...pezzi);
  // La legenda dice i valori di adesso, o del punto sotto il puntatore
  const v = (p || punti.at(-1))?.v;
  live.querySelectorAll("[data-valore]").forEach((e, i) => { e.textContent = v ? bit(v[i]) : "—"; });
  live.querySelector("[data-quando]").textContent = p ? new Date(p.t * 1000).toLocaleTimeString(lingua) : T("adesso");
}

function scegli(nome) {
  scelta = nome;
  live.querySelector("h3").textContent = nome;
  righeLive.forEach((r, n) => { r.classList.toggle("scelta", n === nome); r.querySelector("button").setAttribute("aria-pressed", n === nome); });
  if (ultimo) grande();
}

function mostra(ora) {
  ultimo = ora.t;
  for (const [nome, r] of righeLive) {
    const a = prima?.interfacce[nome], b = ora.interfacce[nome], s = ora.t - (prima?.t ?? 0);
    const valori = a && b && s > 0.2 && s < 8 && b[0] >= a[0] && b[1] >= a[1] ? b.map((n, i) => (n - a[i]) * 8 / s) : null;
    if (!storia.has(nome)) storia.set(nome, []);
    const h = storia.get(nome);
    if (valori) h.push({ t: ora.t, v: valori });
    while (h.length && h[0].t < ora.t - FINESTRA) h.shift();
    r.querySelectorAll("[data-live]").forEach((e, i) => { e.textContent = valori ? bit(valori[i]) : "—"; });
    piccolo(nome);
  }
  prima = ora;
  grande();
}

async function leggiTraffico() {
  let attesa = OGNI;
  if (!document.hidden) {
    try {
      const r = await fetch(live.dataset.dove, { redirect: "error" }), d = await r.json();
      document.querySelectorAll(".solo-live").forEach((e) => { e.hidden = !d.ok; });
      document.querySelector("#senza-traffico").hidden = d.ok;
      if (d.ok) mostra(d); else { prima = null; attesa = 30000; }
    } catch { prima = null; attesa = 10000; }                                             // rete caduta o accesso scaduto
  } else prima = null;
  setTimeout(leggiTraffico, attesa);
}

if (live && righeLive.size) {
  righeLive.forEach((r, n) => r.addEventListener("click", () => { scegli(n); localStorage.setItem(live.dataset.dove, n); }));
  const g = live.querySelector("svg");
  g.addEventListener("pointermove", (e) => { puntato = e.clientX - g.getBoundingClientRect().left; if (ultimo) grande(); });
  g.addEventListener("pointerleave", () => { puntato = null; if (ultimo) grande(); });
  const ricordata = localStorage.getItem(live.dataset.dove);                                 // una per ogni firewall
  scegli(righeLive.has(ricordata) ? ricordata : ([...righeLive].find(([, r]) => r.dataset.zona === "WANIF") || [...righeLive][0])[0]);
  leggiTraffico();
}
