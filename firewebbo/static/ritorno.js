// Ritorno da BlueView (/pair): chiave e risposta sono dopo il #. Prima cosa: toglierle dalla barra e dalla cronologia.
const dati = Object.fromEntries(new URLSearchParams(location.hash.slice(1)));
history.replaceState(null, "", location.pathname);
sessionStorage.setItem("abbina", JSON.stringify(dati));
// Questa navigazione parte da Firewebbo, quindi il cookie dell'accesso c'è di nuovo
location.replace(document.body.dataset.poi);
