// I testi nella lingua della pagina: li scrive il server (lingua.py, NELLA_PAGINA)
const TESTI = JSON.parse(document.querySelector("#testi")?.textContent || "{}");
const T = (testo) => TESTI[testo] || testo;
// Chi può solo guardare: i campi non si scrivono (i bottoni li toglie il foglio di stile, e comunque il server rifiuta)
if (document.body.classList.contains("sola-lettura")) document.querySelectorAll("main form[method=post] :is(input, select, textarea)").forEach((e) => { e.disabled = true; });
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
  b.textContent = b.dataset.attesa || T("Un momento…");
});
// Tornando indietro col browser i bottoni restano come li ha lasciati: si ricarica
addEventListener("pageshow", (e) => { if (e.persisted) location.reload(); });
// Ritorno da BlueView: ritorno.js ha messo da parte la risposta, qui si manda al server. In ogni altra pagina si butta.
const abbina = JSON.parse(sessionStorage.getItem("abbina") || "{}");
sessionStorage.removeItem("abbina");
const conferma = document.querySelector("#conferma-blueview");
if (conferma) {
  for (const k of ["state", "id", "key", "error"]) conferma.elements[k].value = abbina[k] || "";
  conferma.submit();
}
// Copia il testo di un campo. Gli appunti ci sono solo in https o su localhost: altrimenti si usa il modo vecchio
document.querySelectorAll("[data-copia]").forEach((b) => b.addEventListener("click", async () => {
  const campo = document.querySelector(b.dataset.copia), prima = b.dataset.prima ??= b.textContent;
  let fatto = true;
  try { await navigator.clipboard.writeText(campo.value); } catch { campo.select(); fatto = document.execCommand("copy"); }
  b.textContent = fatto ? T("Copiato") : T("Premi Ctrl+C");
  setTimeout(() => { b.textContent = prima; }, 2500);
}));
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
        && (!f.azione || r.dataset.azione === f.azione) && (!f.ip || r.dataset.ip.includes(f.ip)) && (!cerca || r.dataset.cerca.toLowerCase().includes(cerca));
      r.hidden = !si;
      viste += si;
    }
    nessuna.hidden = viste > 0;
    document.querySelector("#quante").textContent = viste === righe.length ? T("{p1} regole").replace("{p1}", viste) : T("{n} di {tutte} regole").replace("{n}", viste).replace("{tutte}", righe.length);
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

// Editor nftables: un bottone aggiunge o toglie il log dal testo della regola, con lo stesso prefisso che scrive firewallo-ctl
// ("lan2wan : nome "). Le parole tra virgolette (il nome) non contano come comandi.
const LOG = /(^|\s)log(\s+(prefix\s+"[^"]*"|(level|group|snaplen|queue-threshold)\s+\S+|flags\s+(ip options|tcp \S+|\S+)))*(?=\s|$)/;
const coperto = (testo) => testo.replace(/"[^"]*"/g, (s) => `"${"_".repeat(s.length - 2)}"`);
const haLog = (testo) => LOG.test(coperto(testo));
const toglieLog = (testo) => {
  const m = LOG.exec(coperto(testo));
  return m ? (testo.slice(0, m.index) + " " + testo.slice(m.index + m[0].length).trimStart()).trim() : testo;
};
const metteLog = (testo, zona) => {
  testo = testo.trim();
  const c = /(?:^|\s)comment\s+"([^"]*)"/.exec(testo);
  const nome = c ? c[1].replace(/[^a-zA-Z0-9 _.,:/-]/g, "").trim().slice(0, 60) : "";
  // Prima del contatore e dell'azione: dopo un drop nft non scriverebbe più niente
  const m = /(^|\s)(counter|accept|drop|reject|return|jump|goto|queue|continue|comment)(?=\s|$)/.exec(coperto(testo));
  const dove = m ? m.index + m[1].length : testo.length;
  return `${testo.slice(0, dove).trim()} log prefix "${zona} : ${nome ? nome + " " : ""}" ${testo.slice(dove)}`.trim();
};
const bottoneLog = document.querySelector("#log-nel-testo");
if (bottoneLog) {
  const { testo, zona_da, zona_a } = bottoneLog.form.elements;
  const zona = () => `${zona_da.value}2${zona_a.value}`;
  const dice = () => { bottoneLog.textContent = haLog(testo.value) ? T("Togli log") : T("Aggiungi log"); };
  bottoneLog.addEventListener("click", () => {
    testo.value = haLog(testo.value) ? toglieLog(testo.value) : metteLog(testo.value, zona());
    dice();
  });
  testo.addEventListener("input", dice);
  // Cambiando zona cambia anche il nome della catena nel log
  let prima = zona();
  for (const z of [zona_da, zona_a]) z.addEventListener("change", () => {
    testo.value = testo.value.replace(`log prefix "${prima} : `, `log prefix "${zona()} : `);
    prima = zona();
  });
  bottoneLog.parentElement.hidden = false;
  dice();
}

// Porte solo con TCP e UDP, il messaggio solo con ICMP. La versione IP si sceglie solo senza indirizzi, altrimenti è la loro
const versioneIp = document.querySelector(".senza-indirizzo");
if (versioneIp) {
  const campi = versioneIp.closest("form").elements;
  const mostra = () => {
    const porte = !["icmp", "tutti"].includes(campi.proto.value);
    document.querySelectorAll(".se-porte").forEach((s) => { s.hidden = !porte; s.querySelector("input").disabled = !porte; });
    document.querySelectorAll(".se-icmp").forEach((s) => { s.hidden = campi.proto.value !== "icmp"; });
    versioneIp.hidden = campi.famiglia.disabled = ["da", "a"].some((k) => campi[k].value.trim() && !campi[`${k}_modo`]?.value);
  };
  versioneIp.closest("form").addEventListener("input", mostra);
  addEventListener("pageshow", mostra);
  mostra();
}

// IPS e linea internet nella regola: solo se accetta, e la linea solo da una rete interna verso internet
const scelteRegola = document.querySelectorAll(".se-accetta");
if (scelteRegola.length) {
  const { azione, zona_da, zona_a, famiglia } = scelteRegola[0].closest("form").elements;
  const mostra = () => scelteRegola.forEach((s) => {
    s.hidden = azione.value !== "accept" || (s.classList.contains("se-internet") && !(zona_a.value === "wan" && ["lan", "dmz", "vpns"].includes(zona_da.value) && famiglia.value !== "6"));
  });
  for (const x of [...azione, zona_da, zona_a, famiglia]) x.addEventListener("change", mostra);
  mostra();
}

// Paesi: i nomi al posto delle sigle, che così si trovano anche con la ricerca della tabella
const nomi = new Intl.DisplayNames([document.documentElement.lang], { type: "region" });
const nomePaese = (sigla) => { try { return nomi.of(sigla); } catch { return sigla; } };
document.querySelectorAll("[data-paesi]").forEach((s) => {
  s.title = s.textContent;
  s.textContent = s.dataset.paesi.split(",").map(nomePaese).join(", ");
  const riga = s.closest("tr[data-cerca]");
  if (riga) riga.dataset.cerca += " " + s.textContent;
});
// Nel modulo di una regola il paese si sceglie solo dalla parte di internet, e al posto dell'indirizzo.
// Le sigle restano nel campo che si manda; qui sopra si cerca per nome e si toglie con un clic.
const elencoPaesi = document.querySelector("#paesi");
document.querySelectorAll(".da-dove").forEach((q) => {
  const guarda = q.closest("form").elements[q.dataset.guarda];
  const modo = q.querySelector("select");
  const quali = q.querySelector(".quali");
  const indirizzo = q.querySelector("label:not(.modo):not(.quali)");
  const nota = document.querySelector("#nota-paesi");
  const mostra = () => {
    const scelto = modo && modo.value !== "";
    const internet = q.dataset.wan.split(" ").includes(guarda.value);
    q.querySelectorAll(".modo").forEach((x) => { x.hidden = !internet && !scelto; });
    if (quali) quali.hidden = !scelto;
    indirizzo.hidden = scelto;
    if (nota) nota.hidden = ![...document.querySelectorAll(".da-dove select")].some((s) => s.value);
  };
  guarda.addEventListener("change", mostra);
  if (modo) modo.addEventListener("change", mostra);
  if (quali && elencoPaesi) {
    const vero = quali.querySelector("input");
    const cerca = Object.assign(document.createElement("input"), { placeholder: T("Scrivi il nome, per esempio Italia"), autocomplete: "off" });
    const scelti = Object.assign(document.createElement("div"), { className: "scelti" });
    const opzioni = [...elencoPaesi.options].map((o) => ({ nome: o.value, sigla: o.dataset.codice }));
    let sigle = vero.value.split(/[\s,]+/).filter(Boolean);
    const scrivi = () => {
      vero.value = sigle.join(",");
      scelti.replaceChildren(...sigle.map((s) => {
        const b = Object.assign(document.createElement("button"), { type: "button", title: T("Togli"), textContent: `${(opzioni.find((o) => o.sigla === s) || { nome: s }).nome} ×` });
        b.addEventListener("click", () => { sigle = sigle.filter((x) => x !== s); scrivi(); });
        return b;
      }));
    };
    // Il nome intero, la sigla, o un pezzo di nome se è di un paese solo
    const prendi = () => {
      const t = cerca.value.trim().toLowerCase();
      if (!t) return cerca.setCustomValidity("");
      const pezzi = opzioni.filter((o) => o.nome.toLowerCase().includes(t));
      const o = opzioni.find((x) => x.nome.toLowerCase() === t || x.sigla.toLowerCase() === t) || (pezzi.length === 1 && pezzi[0]);
      cerca.setCustomValidity(o ? "" : T("Scegli un paese dall'elenco"));
      if (!o) return cerca.reportValidity();
      if (!sigle.includes(o.sigla)) sigle.push(o.sigla);
      cerca.value = "";
      scrivi();
    };
    vero.type = "hidden";
    cerca.setAttribute("list", "paesi");
    quali.append(cerca);
    quali.after(scelti);
    cerca.addEventListener("change", prendi);
    cerca.addEventListener("input", (e) => {
      cerca.setCustomValidity("");
      if (!e.inputType || e.inputType === "insertReplacementText") prendi();   // scelto dall'elenco
    });
    cerca.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); prendi(); } });
    // Cambiando idea sul paese quello che si stava scrivendo non deve fermare il modulo
    modo.addEventListener("change", () => { if (!modo.value) { cerca.value = ""; cerca.setCustomValidity(""); } scelti.hidden = !modo.value; });
    scelti.hidden = !modo.value;
    scrivi();
  }
  mostra();
  // Ricaricando la pagina il browser rimette quello che si era scelto senza dirlo: si riguarda quando ha finito
  addEventListener("pageshow", () => (modo || guarda).dispatchEvent(new Event("change")));
});
