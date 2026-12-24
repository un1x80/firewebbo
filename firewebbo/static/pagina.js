// Conto alla rovescia delle regole in prova: a zero ricarica, e la pagina dice com'è andata.
// GET della pagina, non reload: dopo un invio di modulo reload lo rimanderebbe.
const striscia = document.querySelector("[data-secondi]");
if (striscia) {
  const fine = Date.now() + Number(striscia.dataset.secondi) * 1000;
  const conto = striscia.querySelector(".conto");
  const passo = setInterval(() => {
    const restano = Math.max(0, Math.ceil((fine - Date.now()) / 1000));
    conto.textContent = restano;
    if (restano === 0) {
      clearInterval(passo);
      setTimeout(() => location.replace(location.pathname), 2000);
    }
  }, 500);
}
// Un comando sul firewall dura qualche secondo: il bottone lo dice e non si preme due volte.
document.addEventListener("submit", (e) => {
  const b = e.submitter || e.target.querySelector("button");
  if (!b || b.dataset.attesa === "") return;
  b.disabled = true;
  b.textContent = b.dataset.attesa || "Un momento…";
});
// Tornando indietro col browser i bottoni restano come li ha lasciati: si ricarica
addEventListener("pageshow", (e) => { if (e.persisted) location.reload(); });
// Log dal vivo: si ricarica da sola, ma non mentre si scrive nei filtri
const vivo = document.querySelector("[data-ricarica]");
if (vivo) setInterval(() => {
  if (!document.hidden && !document.querySelector(".barra :focus")) location.reload();
}, vivo.dataset.ricarica * 1000);
// Le tendine si chiudono cliccando fuori o con Esc
const chiudi = (tranne) => document.querySelectorAll(".tendina[open]").forEach((t) => { if (!t.contains(tranne)) t.open = false; });
document.addEventListener("click", (e) => chiudi(e.target));
document.addEventListener("keydown", (e) => { if (e.key === "Escape") chiudi(null); });
// Filtri della tabella delle regole: le righe sono già tutte nella pagina
const filtri = document.querySelector("#filtri");
if (filtri) {
  const righe = [...document.querySelectorAll("tr[data-da]")];
  const nessuna = document.querySelector("#nessuna");
  const filtra = () => {
    const f = Object.fromEntries(new FormData(filtri));
    const cerca = f.cerca.trim().toLowerCase();
    let viste = 0;
    for (const r of righe) {
      const si = (!f.da || r.dataset.da === f.da) && (!f.a || r.dataset.a === f.a)
        && (!f.azione || r.dataset.azione === f.azione) && (!cerca || r.dataset.cerca.toLowerCase().includes(cerca));
      r.hidden = !si;
      viste += si;
    }
    nessuna.hidden = viste > 0;
    document.querySelector("#quante").textContent = viste === righe.length ? `${viste} regole` : `${viste} di ${righe.length} regole`;
    const q = new URLSearchParams(Object.entries(f).filter(([, v]) => v));
    history.replaceState(null, "", location.pathname + (q.size ? "?" + q : "") + location.hash);
    // "Aggiungi regola" parte dalle zone che si stanno guardando
    const nuova = document.querySelector("#nuova");
    nuova.href = nuova.pathname + "?" + new URLSearchParams({ da: f.da || "lan", a: f.a || "wan" });
  };
  filtri.addEventListener("input", filtra);
  filtri.addEventListener("submit", (e) => { e.preventDefault(); e.stopPropagation(); }, true);
  filtra();
}
// Dopo aver spostato o eliminato una regola la tabella torna con gli stessi filtri
document.addEventListener("submit", (e) => {
  if (!filtri || !e.target.closest("tr[data-da]")) return;
  const q = Object.assign(document.createElement("input"), { type: "hidden", name: "filtri", value: location.search });
  e.target.append(q);
});
// Trascinare il numero di una regola: si lascia solo su una regola tra le stesse due zone
let presa = null;
const lascia = () => document.querySelectorAll(".sopra, .sotto, .presa").forEach((r) => r.classList.remove("sopra", "sotto", "presa"));
document.querySelectorAll(".ordine[draggable]").forEach((o) => {
  o.addEventListener("dragstart", (e) => {
    presa = o.closest("tr");
    e.dataTransfer.effectAllowed = "move";
    e.dataTransfer.setData("text/plain", presa.dataset.n);
    e.dataTransfer.setDragImage(presa, 20, 20);
    presa.classList.add("presa");
  });
  o.addEventListener("dragend", () => { lascia(); presa = null; });
});
document.querySelectorAll("tr[data-n]").forEach((r) => {
  const va = () => presa && r !== presa && r.dataset.n && r.dataset.gruppo === presa.dataset.gruppo;
  const giu = () => Number(r.dataset.n) > Number(presa.dataset.n);
  r.addEventListener("dragover", (e) => { if (va()) { e.preventDefault(); r.classList.add(giu() ? "sotto" : "sopra"); } });
  r.addEventListener("dragleave", () => r.classList.remove("sopra", "sotto"));
  r.addEventListener("drop", (e) => {
    if (!va()) return;
    e.preventDefault();
    const b = [...presa.querySelectorAll(".ordine button")].find((x) => !x.disabled);
    b.value = r.dataset.n;
    b.form.requestSubmit(b);
  });
});

// BlueView nella cornice propone un blocco (messaggio blueview:block): si apre la pagina di Firewebbo che lo mostra.
// Solo dalla cornice e dall'indirizzo di BlueView; i campi li ricontrolla il server, e la regola la conferma chi guarda.
const cornice = document.querySelector("iframe[data-blueview]");
if (cornice) addEventListener("message", (e) => {
  const m = e.data;
  if (e.origin !== cornice.dataset.blueview || e.source !== cornice.contentWindow || !m || m.type !== "blueview:block") return;
  const q = new URLSearchParams();
  for (const k of ["what", "remote", "host", "remote_name", "host_name", "country", "port", "proto", "chain", "chains", "dir"])
    if (typeof m[k] === "string" && m[k]) q.set(k, m[k].slice(0, 100));
  location.href = cornice.dataset.blocca + "?" + q;
});
