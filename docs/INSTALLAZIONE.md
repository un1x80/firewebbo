# Installare Firewebbo con Docker

[English](INSTALL.md)

## Cosa serve

- Un computer Linux **che non sia il firewall**, acceso quando vuoi usare Firewebbo. Docker aggiunge regole nftables sue, che sul firewall potrebbero
  scontrarsi con quelle di Firewallo.
- [Docker Engine](https://docs.docker.com/engine/install/) con il comando `docker compose`, e `git`.
- Che questo computer arrivi in SSH al firewall, e che i browser arrivino alla porta https di questo computer.
- Sul firewall: Firewallo 27.1 o successivo.

Provata su Linux. Con Docker Desktop (Windows, Mac) non è provata: usa la rete del computer, che lì funziona in modo diverso.

## Installare

    git clone https://github.com/un1x80/firewebbo.git
    cd firewebbo
    ./docker.sh

Lo script chiede:

| Domanda | Cosa rispondere |
|---|---|
| Indirizzo o nome | quello che scriverai nel browser: l'IP di questo computer (già proposto) o un nome |
| Porta https | `8443` va bene quasi sempre. `443` se è libera e vuoi un indirizzo senza porta |
| Certificato | `internal` in una rete interna; un'email per Let's Encrypt, solo con un nome pubblico e la porta 443 raggiungibile da internet |
| Nome e password | il primo utente, amministratore: almeno 15 caratteri |

Alla fine dice l'indirizzo da aprire. Firewebbo riparte da solo quando riaccendi il computer.

## Il certificato nel browser

Con `internal` il browser avvisa che non conosce il certificato. Per toglierlo, una volta su ogni computer da cui apri Firewebbo, importa
`firewebbo-ca.crt` (lo script lo scrive nella cartella; è pubblico, non è un segreto):

- **Firefox:** `about:preferences#privacy` → **Certificati → Mostra certificati… → Autorità → Importa…**, e spunta la fiducia per i siti web.
- **Chrome:** **Impostazioni → Privacy e sicurezza → Sicurezza → Gestisci certificati**.

Accettare l'eccezione a mano non basta: il certificato cambia ogni 12 ore. L'autorità che importi invece dura circa 10 anni.
Se perdi il file: `./docker.sh certificato`.

## Collegare il primo firewall

1. In Firewebbo apri **Amministrazione → Firewall collegati**, scrivi nome e indirizzo e aggiungilo.
2. Copia la riga che compare e mettila sul firewall in `/root/.ssh/authorized_keys`.
3. Se SSH è chiuso da quella rete, aprilo in Firewallo all'indirizzo di questo computer.

## Tutti i giorni

| Comando | Cosa fa |
|---|---|
| `./docker.sh utente` | crea un amministratore; con un nome che c'è già gli dà una password nuova e toglie il secondo fattore |
| `./docker.sh backup` | salva tutto in `firewebbo-<data>.tar.gz`. Firewebbo si ferma per qualche secondo |
| `./docker.sh ripristina <file>` | rimette un backup. Prima salva i dati di adesso in `firewebbo-prima-<data>.tar.gz` |
| `./docker.sh aggiorna` | fa un backup, scarica la versione nuova e riavvia |
| `docker compose logs -f` | mostra cosa succede |
| `docker compose down` | ferma tutto; i dati restano. `./docker.sh` riavvia |

**Il backup contiene la chiave SSH: chi lo ha comanda i firewall.** Tienilo su un altro computer e al sicuro.
Il certificato non è nel backup: su un computer nuovo ne nasce un altro, da importare di nuovo.

**Non usare `docker compose down -v`**: cancella anche utenti, firewall collegati e chiave.

### Tornare alla versione di prima

    git log --oneline                         # scegli la versione
    git checkout <versione>
    ./docker.sh ripristina firewebbo-<data>.tar.gz

Per riprendere gli aggiornamenti: `git checkout main`, poi `./docker.sh aggiorna`.

## Passare da Firewebbo senza Docker

Ferma quello di adesso (Ctrl+C dove hai lanciato `./avvia.sh`), poi:

    ./docker.sh importa /percorso/di/firewebbo/dati

Utenti, firewall e chiave restano gli stessi: sui firewall non c'è niente da cambiare. La cartella `dati` di prima non viene toccata.
Cambia l'indirizzo di Firewebbo, quindi **BlueView va collegato di nuovo** dalla sua pagina.

## Cambiare indirizzo, porta o certificato

Modifica `.env` e rilancia `./docker.sh`.

| Voce | Significato |
|---|---|
| `FIREWEBBO_NOME` | indirizzo o nome nel browser |
| `FIREWEBBO_PORTA` | porta https |
| `FIREWEBBO_TLS` | `internal`, o un'email per Let's Encrypt |
| `FIREWEBBO_PORTA_INTERNA` | porta tra Caddy e Firewebbo, solo su questo computer: cambiala se è occupata |
| `FIREWEBBO_FUSO` | fuso orario, per esempio `Europe/Rome` |
| `FIREWEBBO_LINGUA` | lingua dei messaggi nel terminale: `it` o `en` |

## Se qualcosa non va

| Cosa vedi | Cosa fare |
|---|---|
| Non parte | `docker compose logs`: di solito è una porta occupata. Cambiala in `.env` |
| Il browser non arriva alla pagina | il firewall di questo computer (ufw, firewalld) deve lasciar entrare la porta https |
| Errore di certificato, o pagina che non si apre | l'indirizzo nel browser deve essere proprio quello di `FIREWEBBO_NOME` |
| Il codice del secondo fattore è rifiutato | l'orologio di questo computer deve essere giusto |
| Let's Encrypt non dà il certificato | il nome deve puntare qui e la 443 deve essere raggiungibile da internet: `docker compose logs caddy` |

## Com'è fatta

Due container: **Firewebbo**, che ascolta solo su `127.0.0.1`, e **Caddy**, che ci mette davanti https. Firewebbo gira con un utente senza privilegi;
i due container hanno i file del programma in sola lettura. I dati stanno nel volume `firewebbo_dati`, i certificati in `firewebbo_certificati`.
Usano la rete del computer, non quella di Docker, perché Firewebbo deve sapere con quale indirizzo lo vedono i firewall e chi si collega.
