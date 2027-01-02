# Firewebbo – Firewallo UI

Interfaccia web per [Firewallo](https://github.com/un1x80/firewallo), da tenere **fuori** dal firewall.
Si collega in SSH ed esegue `firewallo-ctl`.

**Sul firewall serve:**

- Firewallo 27.1 o successivo;
- `prometheus-node-exporter`, per i numeri in alto (traffico della WAN, CPU, RAM, disco, connessioni) e il traffico in diretta delle interfacce (porta TCP 9100, aperta solo al computer
  con Firewebbo). È lo stesso che usa BlueView. Se manca, il Centro di controllo mostra i comandi per installarlo e prepara la regola
  per la porta; il resto di Firewebbo funziona lo stesso.

## Provarla senza un firewall

    ./demo/avvia.sh

Fa partire un Firewallo vero in una rete isolata di questo PC (serve la cartella `../firewallo-27`).
Utente `demo`, password `demo-firewebbo-prova`.

## Installarla con Docker

    git clone https://github.com/un1x80/firewebbo.git && cd firewebbo
    ./docker.sh

Fa qualche domanda, crea il primo utente e dice l'indirizzo https da aprire. Backup, aggiornamento, certificato e problemi:
[docs/INSTALLAZIONE.md](docs/INSTALLAZIONE.md) ([English](docs/INSTALL.md)).

Un esempio completo, con due sedi, una VPN e BlueView: [docs/GUIDA-COMPLETA.md](docs/GUIDA-COMPLETA.md) ([English](docs/FULL-GUIDE.md)).

## Usarla senza Docker

    ./avvia.sh utente     # crea il primo utente, amministratore
    ./avvia.sh            # http://127.0.0.1:8090

Poi in **Firewall collegati** aggiungi il firewall, e metti la riga che vedi in `/root/.ssh/authorized_keys` del firewall.
La chiave lancia solo `firewallo-ctl`, ma da lì si cambiano file che il firewall esegue da root: **chi entra in Firewebbo,
o copia la cartella `dati/`, comanda il firewall**. Se la modifica dei file e il ripristino dei backup non ti servono,
in quella riga scrivi `FIREWALLO_CTL_EDIT=no xargs` al posto di `xargs`: il resto continua a funzionare.

Si fa tutto quello che c'è nel menù di Firewallo: regole, porte, NAT, interfacce, file di configurazione, log, backup,
versioni della configurazione (elenco, differenze, ritorno a una versione), protezione DoS (limiti contro i flood dalla WAN,
con i pacchetti scartati), IPS a zone con Suricata (modo, zone, avvisi, firme da ignorare), regole e porte pubblicate per paese (GeoIP),
regole su siti e app (origine con eccezioni, destinazione, porta, servizi dell'elenco o siti scritti a mano, blocca o segnala),
rotte statiche, avvio e arresto. Per ogni regola si vede quanto ha accettato o bloccato (il contatore di nftables) e, se scrive nei log,
le singole connessioni. File e backup fino a 64 KB.

Verso ogni firewall tiene una connessione SSH sola, per tutte le pagine e tutti gli utenti, e la chiude dopo due minuti senza comandi.
Solo Conferma ne apre una nuova, apposta: così si è sicuri che con le regole in prova si entra ancora.

Ascolta solo su questo PC. Per usarla dalla rete installala con Docker, che ha già https, oppure mettile davanti un proxy https (nginx, Caddy) e avviala con
`FIREWEBBO_HTTPS=1`: senza https le password passano in chiaro.

Il proxy deve passare l'indirizzo di chi si collega in `X-Forwarded-For` (Caddy lo fa da solo): serve per il registro degli accessi e per
fermare solo chi sbaglia. Firewebbo ci crede solo se la richiesta arriva dal proxy: su questo PC non c'è altro da fare, se il proxy sta altrove
o in un altro container scrivi il suo indirizzo o la sua rete in `FIREWEBBO_PROXY` (per esempio `172.18.0.0/16`). Senza, tutti sembrano
arrivare dal proxy, e cinque password sbagliate fermano tutti per cinque minuti.

## Utenti e accessi

Gli altri utenti si creano da **Amministrazione → Utenti**: Firewebbo dà una password provvisoria, da cambiare al primo accesso.

| Ruolo | Cosa può fare |
|---|---|
| Sola lettura | vede tutto, tranne file e backup; non cambia niente |
| Operatore | cambia regole, NAT, protezioni, rotte e SD-WAN, e le applica |
| Amministratore | tutto: anche rete, file, backup, ritorno a una versione, firewall collegati, BlueView, utenti e fermare il firewall |

Il ruolo vale su tutti i firewall, oppure **solo su alcuni**: in **Utenti** scegli **Solo alcuni firewall…** e, per ognuno, il ruolo o «Non lo vede».
I firewall non assegnati per quell'utente non esistono: né nel menù, né nelle Operazioni, né scrivendo l'indirizzo a mano. Chi è amministratore solo di
alcuni lì può fare tutto, anche file e backup, ma non aggiunge firewall e non gestisce gli utenti. Un firewall collegato in seguito va assegnato.

Ruolo cambiato, firewall tolto, utente disattivato o password reimpostata valgono subito, anche per chi è già dentro. Un accesso si chiude dopo un'ora
senza fare niente, e comunque dopo 12 ore; in **Account** ognuno vede i suoi e li può chiudere. Deve restare sempre un amministratore attivo.

**Password:** almeno 15 caratteri, 10 con il secondo fattore, e non tra le più comuni (l'elenco è in `firewebbo/comuni.txt`: nessuna password esce
da questo PC). Chi ne ha una più debole la cambia al prossimo accesso, oppure attiva il secondo fattore. Accessi riusciti e rifiutati, con
l'indirizzo, sono in **Log e rapporti → Operazioni → Accessi e utenti**.

**Secondo fattore:** in **Account → Secondo fattore** si collega un'app per i codici (Aegis, Google Authenticator, ...). Per entrare servono
password e codice; dieci codici di recupero valgono una volta ciascuno, se si perde il telefono. In **Utenti** un amministratore lo rende
obbligatorio per tutti, o lo toglie a chi è rimasto fuori. L'orologio di questo PC deve essere giusto: i codici dipendono dall'ora.

Se nessuno riesce più a entrare, `./avvia.sh utente` con un nome che c'è già gli dà una password nuova, lo riattiva e toglie il secondo fattore; con un nome nuovo
crea un amministratore. Gli utenti che c'erano prima dei ruoli restano amministratori.

## Strumenti

**Strumenti** lancia dal firewall ping, traceroute, MTR, prova di velocità (iperf3), DNS, prova di una porta TCP, strada verso un indirizzo, vicini e
connessioni aperte, con i risultati dal vivo. Li usano operatori e amministratori, e ogni avvio finisce in Operazioni. Serve un Firewallo con
`firewallo-ctl tool`; i programmi che mancano sul firewall (`mtr-tiny`, `traceroute`, `iperf3`, `bind9-dnsutils`) li indica la pagina.

## Lingue

Firewebbo parla italiano e inglese. Usa la lingua del browser; ognuno può cambiarla dalla pagina di accesso o dal menù
con il proprio nome, e la scelta resta. I messaggi che arrivano dal firewall seguono la lingua di Firewallo, in
Interfacce e zone, "Lingua dei messaggi".

Per aggiungere una lingua copia `firewebbo/lingue/en.json` in `firewebbo/lingue/<sigla>.json`, per esempio `de.json`,
e traduci la parte destra di ogni riga. `{p1}` e gli altri nomi tra graffe, `<b>` e `<code>` restano come sono.
Per controllare che non manchi niente: `.venv/bin/python -m unittest tests/test_lingue.py`.

## Collegare BlueView

In Firewebbo apri **BlueView**, scrivi il suo indirizzo https e premi **Collega**. Si apre BlueView: entra come amministratore, controlla
il firewall e premi **Consenti**. Torni in Firewebbo già collegato, senza file da modificare né riavvii. Va fatto una volta per ogni firewall.
Per scollegare: in Firewebbo **BlueView**, **Impostazioni**, **Scollega**; per ritirare il permesso, in BlueView **Gestione**,
**Applicazioni collegate**.

La chiave la crea BlueView e torna dopo il `#` dell'indirizzo, che il browser non manda ai server: non finisce nei log. Il permesso vale per
l'indirizzo con cui hai aperto Firewebbo: `127.0.0.1` e `localhost` sono due indirizzi diversi.
Con un BlueView che non ha ancora la pagina `/pair` resta **Collega a mano**.

## BlueView: errore di certificato nella cornice

La cornice di BlueView la apre il browser, non Firewebbo: per questo in Firewebbo non c'è una spunta per ignorare il certificato.
Con `BLUEVIEW_TLS=internal` BlueView firma i certificati con una sua autorità, che il browser non conosce. Va importata una volta
su ogni computer da cui si apre Firewebbo:

1. Nella cartella di BlueView estrai il certificato dell'autorità (è pubblico, non è un segreto):

       docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt ./blueview-ca.crt

2. In Firefox apri `about:preferences#privacy`, poi **Certificati → Mostra certificati… → Autorità → Importa…**, scegli il file e
   spunta la fiducia per l'identificazione di siti web. In Chrome: **Impostazioni → Privacy e sicurezza → Sicurezza → Gestisci certificati**.
3. Ricarica Firewebbo.

- Accettare l'eccezione a mano non basta: il certificato di BlueView dura 12 ore e poi cambia. L'autorità invece dura circa 10 anni.
- Se si cancella il volume `caddy-data` di BlueView l'autorità cambia, e va importata di nuovo. I normali riavvii non la toccano.
- Con un nome DNS pubblico e Let's Encrypt (`BLUEVIEW_TLS=` un indirizzo email) non serve importare niente.

## Com'è fatta

| File | Cosa fa |
|---|---|
| `firewebbo/__init__.py` | pagine, accesso, operazioni |
| `firewebbo/firewall.py` | collegamento SSH |
| `/blueview` | mostra [BlueView](https://github.com/un1x80/BlueView) in una cornice. È un programma a parte: ogni firewall ha il suo indirizzo. Con l'**id del firewall in BlueView** Firewebbo entra senza password (biglietto firmato con una chiave condivisa, valido una volta per 60 secondi; BlueView in https, sola lettura, solo quel firewall): si collega con il consenso dato in BlueView (sopra), o a mano: allora la pagina mostra cosa aggiungere a `.env` e `firewalls.json` di BlueView. Senza l'id BlueView chiede il suo accesso. Dalla cornice BlueView può proporre un blocco (IP, connessione, dispositivo verso internet): si apre `/blueview/blocca`: scegli cosa bloccare e la catena giusta (quella dove BlueView ha visto il traffico, es. `wan2fw` per un IP che bussa al firewall, `lan2wan` per una destinazione su internet), poi si apre l'editor della regola già compilato, con "In cima alla catena"; salvi e applichi come le altre |
| `firewebbo/regole.py` | traduce le regole nft in campi da mostrare |
| `firewebbo/db.py` | SQLite: utenti, firewall collegati, registro |
| `docker.sh`, `Dockerfile`, `compose.yml`, `docker/` | installazione con Docker |
| `dati/` | database, chiave SSH e segreti: **non va pubblicata** e va nei backup |

Le regole non si copiano nel database: si leggono ogni volta dal firewall, così il menù di Firewallo e la web
vedono le stesse cose. La conferma usa sempre una connessione SSH nuova: se le regole in prova chiudono fuori Firewebbo,
la conferma non può arrivare e dopo 60 secondi tornano quelle di prima.

## Prove

    .venv/bin/python -m unittest tests/test_lingue.py tests/test_firewebbo.py

## Licenza

Copyright (C) 2026 un1x80. Firewebbo è software libero: puoi ridistribuirlo e modificarlo secondo la GNU General Public License, versione 3 o,
a tua scelta, una successiva, come [Firewallo](https://github.com/un1x80/firewallo). È distribuito senza alcuna garanzia. Il testo è in [LICENSE](LICENSE).

L'elenco delle password comuni (`firewebbo/comuni.txt`) viene da [SecLists](https://github.com/danielmiessler/SecLists), licenza MIT, riportata nel file.
