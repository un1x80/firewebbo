// I numeri in alto: traffico della WAN, CPU, RAM, disco, acceso da, connessioni. Li legge il server da node_exporter; CPU e traffico sono
// contatori, qui diventano la differenza tra due letture. Si ferma quando la pagina non si vede.
const lingua = document.documentElement.lang;
const bit = (n) => {
  const [d, u] = n >= 1e9 ? [1e9, "Gb/s"] : n >= 1e6 ? [1e6, "Mb/s"] : n >= 1e3 ? [1e3, "kb/s"] : [1, "b/s"];
  return new Intl.NumberFormat(lingua, { maximumFractionDigits: n / d < 10 && d > 1 ? 1 : 0 }).format(n / d) + " " + u;
};
const riga = document.querySelector("#misure");
if (riga) {
  const OGNI = 5000, chiave = "misure" + riga.dataset.dove;
  const scrivi = (nome, testo, n = 0) => {
    const e = riga.querySelector(`[data-misura="${nome}"]`);
    e.textContent = testo ?? "—";
    e.className = n >= 92 ? "male" : n >= 80 ? "medio" : "";
  };
  const percento = (nome, n) => scrivi(nome, n === null ? null : Math.round(n) + "%", n ?? 0);
  const durata = (s) => {
    const m = Math.floor(s / 60), h = Math.floor(m / 60), g = Math.floor(h / 24);
    return g ? T("{g}g {h}h").replace("{g}", g).replace("{h}", h % 24) : h ? `${h}h ${m % 60}m` : `${m}m`;
  };
  // Dell'ultima lettura si tiene una copia: cambiando pagina CPU e traffico ci sono già alla prima
  let prima = null;
  try { prima = JSON.parse(sessionStorage.getItem(chiave)); } catch { /* si riparte */ }

  const calcola = (a, b) => {
    const s = b.t - (a?.t ?? 0), valida = a && s > 0.5 && s < 60, velo = [null, null];
    const nomi = Object.keys(b.wan);
    if (valida && nomi.length && nomi.every((n) => a.wan[n] && b.wan[n].every((v, i) => v >= a.wan[n][i])))
      for (const i of [0, 1]) velo[i] = nomi.reduce((t, n) => t + b.wan[n][i] - a.wan[n][i], 0) * 8 / s;
    const giri = valida && a.cpu && b.cpu ? b.cpu[1] - a.cpu[1] : 0;
    return { velo, cpu: giri > 0 ? Math.min(100, Math.max(0, 100 * (1 - (b.cpu[0] - a.cpu[0]) / giri))) : null };
  };
  const mostra = (d, c) => {
    scrivi("entra", c.velo[0] === null ? null : bit(c.velo[0]));
    scrivi("esce", c.velo[1] === null ? null : bit(c.velo[1]));
    percento("cpu", c.cpu); percento("ram", d.ram); percento("disco", d.disco);
    scrivi("acceso", d.acceso === null ? null : durata(d.acceso));
    scrivi("connessioni", d.connessioni === null ? null : new Intl.NumberFormat(lingua).format(d.connessioni));
  };
  const stato = (ok) => { riga.querySelector(".numeri-vivi").hidden = !ok; riga.querySelector(".spiega").hidden = ok; };

  const leggi = async () => {
    let attesa = OGNI;
    if (!document.hidden) {
      try {
        const r = await fetch(riga.dataset.dove, { redirect: "error" }), d = await r.json();
        stato(d.ok);
        if (d.ok) {
          const c = calcola(prima, d);
          mostra(d, c);
          if (c.cpu === null) attesa = 1500;                                               // prima lettura: la seconda arriva presto
          prima = { ...d, c };
          sessionStorage.setItem(chiave, JSON.stringify(prima));
        } else { prima = null; sessionStorage.removeItem(chiave); attesa = 30000; }
      } catch { attesa = 10000; }                                                          // rete caduta o accesso scaduto
    }
    setTimeout(leggi, attesa);
  };
  if (prima?.c && Date.now() / 1000 - prima.t < 60) mostra(prima, prima.c);
  leggi();
}
