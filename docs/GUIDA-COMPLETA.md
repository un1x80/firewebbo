# Firewebbo: guida completa, dall'installazione all'uso

[English](FULL-GUIDE.md)

Questa guida segue un caso d'esempio dall'inizio alla fine: installi Firewebbo su un server, colleghi due firewall in due sedi (uno nella stessa rete,
uno dietro una VPN), scrivi una regola e la applichi, colleghi BlueView, crei gli utenti, fai aggiornamenti e backup.

L'esempio è lo stesso della [guida completa di BlueView](https://github.com/un1x80/BlueView/blob/main/docs/GUIDA-COMPLETA.md): puoi seguirle una dopo l'altra.
BlueView è facoltativo. Nomi e indirizzi sono **inventati**: metti i tuoi.

## 1. Il caso d'esempio

Il cliente d'esempio (**Cliente Esempio**) ha due sedi, collegate da una VPN WireGuard:

| Cosa | Nome | Indirizzi |
|---|---|---|
| Firewall della sede di Perugia | `fw-perugia` | WAN `203.0.113.10` (ens19), LAN `192.168.10.1/24` |
| Firewall della sede di Firenze | `fw-firenze` | WAN `198.51.100.20` (PPPoE, ppp0), LAN `192.168.20.1/24` |
| VPN tra le due sedi | WireGuard | `10.99.0.1` (Perugia) ↔ `10.99.0.2` (Firenze) |
| Server Firewebbo | `firewebbo` | `192.168.10.6`, nella LAN di Perugia |
| Server BlueView (facoltativo) | `blueview` | `192.168.10.5`, nella LAN di Perugia |
| PC dell'amministratore | | `192.168.10.50` |

```mermaid
flowchart LR
  INET((Internet))
  subgraph PG["Sede di Perugia · 192.168.10.0/24"]
    PC["PC dell'amministratore<br/>192.168.10.50"]
    FB["Server Firewebbo<br/>192.168.10.6"]
    BV["Server BlueView<br/>192.168.10.5"]
    FWPG["fw-perugia<br/>WAN 203.0.113.10<br/>LAN 192.168.10.1"]
  end
  subgraph FI["Sede di Firenze · 192.168.20.0/24"]
    FWFI["fw-firenze<br/>WAN 198.51.100.20 (PPPoE)<br/>LAN 192.168.20.1"]
  end
  INET --- FWPG
  INET --- FWFI
  PC -->|"HTTPS 8443"| FB
  PC -->|"HTTPS 443<br/>cornice di BlueView"| BV
  FB -->|"SSH 22<br/>traffico in diretta 9100"| FWPG
  FB -.->|"SSH 22 e 9100<br/>dentro la VPN"| FWFI
  FWPG <-.->|"VPN WireGuard<br/>10.99.0.1 ↔ 10.99.0.2"| FWFI
```

**Chi apre la connessione:** sempre Firewebbo verso i firewall, mai il contrario. La cornice di BlueView la apre il browser dell'amministratore:
Firewebbo e BlueView non si parlano direttamente.

| Dove | Cosa deve passare |
|---|---|
| Server Firewebbo | in entrata 8443/tcp dai PC degli amministratori |
| `fw-perugia` | catena `lan2fw`: da 192.168.10.6 porte 22 e 9100 |
| `fw-firenze` (Firewebbo è oltre la VPN) | catena `vpns2fw`: da 192.168.10.6 porte 22 e 9100 |
| `fw-perugia`, per il traffico della VPN | catena `lan2vpns`: da 192.168.10.6 a 192.168.20.1 porte 22 e 9100 |

La 9100 serve solo per vedere il traffico delle interfacce in diretta (punto 5). Il resto usa SSH.

## 2. Come funziona Firewebbo

Firewebbo sta **fuori** dal firewall. Ci entra in SSH con una sua chiave, che può lanciare un solo comando: `firewallo-ctl`. Le regole non le copia: le
legge ogni volta dal firewall, quindi la pagina web e il menù di Firewallo mostrano sempre le stesse cose.

Una modifica passa da tre momenti: la **scrivi**, la **applichi**, la **confermi**. Se qualcosa va storto e non confermi, tornano le regole di prima.

```mermaid
sequenceDiagram
  actor A as Amministratore
  participant F as Firewebbo
  participant W as Firewall
  A->>F: Salva la regola
  F->>W: la scrive nel file (non è ancora attiva)
  A->>F: Applica
  F->>W: carica le regole in prova per 60 secondi
  alt Funziona tutto
    A->>F: Conferma e salva
    F->>W: conferma con una connessione SSH nuova
    Note over W: le regole restano, anche al riavvio
  else Nessuna conferma, o Firewebbo è rimasto fuori
    Note over W: dopo 60 secondi tornano le regole di prima
  end
```

## 3. Installare Firewebbo (192.168.10.6)

Serve un server Linux con `git` e [Docker Engine](https://docs.docker.com/engine/install/), compreso il comando `docker compose`. **Non deve essere il
firewall.** Può essere lo stesso server di BlueView: le porte proposte sono diverse (8443 e 443).

    git clone https://github.com/un1x80/firewebbo.git
    cd firewebbo
    ./docker.sh

Se l'utente non può usare Docker, lancialo con `sudo`. Nell'esempio si risponde così:

| Domanda | Risposta |
|---|---|
| Indirizzo o nome | `192.168.10.6` |
| Porta https | `8443` |
| Certificato | `internal` |
| Nome e password | il primo utente, amministratore: almeno 15 caratteri |

Dal PC apri **https://192.168.10.6:8443**. Il browser avvisa che non conosce il certificato: per toglierlo importa una volta su ogni PC il file
`firewebbo-ca.crt`, che lo script ha scritto nella cartella. I passaggi sono in [INSTALLAZIONE.md](INSTALLAZIONE.md#il-certificato-nel-browser).

Poi apri **Amministrazione → Account → Secondo fattore** e collega un'app per i codici: chi entra qui comanda i firewall.

## 4. Collegare i firewall

Su ogni firewall serve **Firewallo 27.1 o successivo**. Per controllare, sul firewall: `firewallo-ctl status`.

### 4.1 fw-perugia (stessa rete di Firewebbo)

1. In Firewebbo apri **Amministrazione → Firewall collegati** e copia la riga della chiave con **Copia**.
2. Entra in `fw-perugia` come root e incolla la riga in fondo al file, senza toccare le altre:

       mkdir -p -m 700 /root/.ssh
       nano /root/.ssh/authorized_keys

3. In **Collega un firewall** scrivi nome `fw-perugia`, indirizzo `192.168.10.1`, porta SSH `22`, e premi **Collega**.
4. Apri il **Centro di controllo**: in alto deve comparire **Attivo**.

Con la configurazione iniziale di Firewallo la porta 22 è già aperta dalla LAN. Se l'hai chiusa, aprila a `192.168.10.6` come al punto 4.2, con `lan2fw`
al posto di `vpns2fw`.

### 4.2 fw-firenze (oltre la VPN)

Qui le connessioni attraversano due firewall, e devono passare da entrambi.

**1. Su `fw-perugia`, da Firewebbo.** Apri **Regole e NAT → Aggiungi regola**:

| Campo | Valore |
|---|---|
| Nome | `Firewebbo verso Firenze` |
| Azione | Accetta |
| Origine | zona LAN, indirizzo `192.168.10.6` |
| Destinazione | zona VPN, indirizzo `192.168.20.1` |
| Servizio | TCP, porta `22` |

Premi **Salva**, poi **Applica**, controlla che tutto funzioni e premi **Conferma e salva**.

**2. Su `fw-firenze`, come root**, da dove ci entri già adesso (Firewebbo non ci arriva ancora):

    firewallo-ctl add vpns2fw tcp 22 from 192.168.10.6 comment "Firewebbo"
    firewallo-ctl apply 120

Entro 120 secondi apri una **seconda** sessione SSH verso il firewall. Se entri, da lì:

    firewallo-ctl confirm && firewallo-ctl save

Se non entri, non fare niente: tornano le regole di prima.

**3. La chiave e il collegamento.** Ripeti i passi del punto 4.1 con nome `fw-firenze` e indirizzo `192.168.20.1`. La riga della chiave è la stessa.

Da adesso scegli il firewall dal menù con il suo nome, in alto a destra. Tutte le pagine riguardano quello scelto.

### 4.3 Se non si collega

| Messaggio | Cosa controllare |
|---|---|
| Il firewall rifiuta la chiave | la riga in `authorized_keys` deve essere intera e su una riga sola |
| Il firewall non risponde | la VPN, e le due regole del punto 4.2 |
| SSH rifiutato | il servizio SSH è fermo, o la porta è un'altra |
| Sul firewall manca firewallo-ctl | Firewallo è più vecchio della 27.1 |
| L'impronta SSH del firewall è cambiata | se hai reinstallato il firewall, scollegalo e collegalo di nuovo. Se non lo hai reinstallato, scopri il perché prima di andare avanti |

## 5. Il traffico in diretta

Nel **Centro di controllo** ogni interfaccia può mostrare quanto traffico entra ed esce adesso. Serve `prometheus-node-exporter` sul firewall, lo stesso
che usa BlueView: se hai già seguito la sua guida c'è già, e manca solo la regola.

1. Nel Centro di controllo apri **Vuoi vedere qui il traffico in diretta?**. Se il programma manca, copia i comandi e incollali sul firewall.
2. Premi **Prepara la regola**: si apre già compilata, con la porta 9100 aperta solo a `192.168.10.6`.
3. Premi **Salva**, poi **Applica** e **Conferma e salva**.

Per `fw-firenze` ci sono due differenze: nella regola preparata cambia la zona di origine da LAN a **VPN**, e su `fw-perugia` aggiungi una regola come quella
del punto 4.2 con la porta `9100`.

## 6. Tutti i giorni

### 6.1 Una regola, dall'inizio alla fine

Il PC dell'amministratore (`192.168.10.50`) deve aprire in https i dispositivi della sede di Firenze. Il traffico attraversa i due firewall, quindi le regole
sono due:

| Campo | Su `fw-perugia` | Su `fw-firenze` |
|---|---|---|
| Nome | `Admin verso Firenze` | `Admin da Perugia` |
| Azione | Accetta | Accetta |
| Origine | LAN, `192.168.10.50` | VPN, `192.168.10.50` |
| Destinazione | VPN, `192.168.20.0/24` | LAN, `192.168.20.0/24` |
| Servizio | TCP, `443` | TCP, `443` |

Per ogni firewall:

1. Sceglilo in alto a destra e apri **Regole e NAT → Aggiungi regola**.
2. Compila e premi **Salva**. In alto compare **Modifiche scritte ma non attive**.
3. Premi **Applica**. Parte il conto alla rovescia di 60 secondi: prova ad aprire una pagina dal PC.
4. Premi **Conferma e salva**. Se qualcosa non va, premi **Torna indietro** o lascia scadere il tempo.

Nell'elenco delle regole la colonna **Traffico** dice quante connessioni ha accettato ogni regola. Se resta a zero, il traffico non arriva lì: cercalo in
**Log e rapporti → Log del firewall**. Tra le stesse due zone vince la prima regola che corrisponde.

### 6.2 Dove si trovano le cose

| Menù | Cosa ci fai |
|---|---|
| Centro di controllo | stato del firewall, interfacce, problemi trovati |
| Log e rapporti | log del firewall, regole caricate, operazioni fatte da Firewebbo e da chi |
| Strumenti | ping, traceroute, MTR, prova di velocità, DNS, prova di una porta, in IPv4 o IPv6, lanciati **dal firewall** |
| BlueView | la dashboard di BlueView per il firewall scelto (punto 7) |
| Regole e NAT | regole per IPv4, IPv6 o tutti e due, porte pubblicate, regole per paese (GeoIP) |
| Ping e ICMP (in Regole e NAT) | chi può fare ping e quali messaggi ICMP passano, per ogni zona, in IPv4 e IPv6. Da WAN a Firewall, «Bloccato sempre» fa sì che il firewall non risponda ai ping da internet |
| Protezione DoS, IPS, Blocco siti e app | limiti contro i flood, attacchi riconosciuti da Suricata, siti e servizi da bloccare |
| Rete | interfacce e zone, rotte statiche, SD-WAN |
| File | i file di configurazione di Firewallo |
| Versioni e backup | tornare a una configurazione precedente del firewall |
| Amministrazione | firewall collegati, utenti, il tuo account |

Se da Firenze un sito non si apre, per esempio, scegli `fw-firenze`, apri **Strumenti** e prova il DNS e poi il ping: vedi quello che vede il firewall.
Quando manca un programma, la pagina dice come installarlo.

## 7. BlueView dentro Firewebbo

[BlueView](https://github.com/un1x80/BlueView) raccoglie log, connessioni e metriche dei firewall. Collegandolo lo vedi dentro Firewebbo, senza un'altra
password, in sola lettura e solo per il firewall scelto.

**Prima:** BlueView deve essere installato e avere già i due firewall, come nella
[sua guida](https://github.com/un1x80/BlueView/blob/main/docs/GUIDA-COMPLETA.md). Con `BLUEVIEW_TLS=internal` importa nel browser anche il suo certificato
([come si fa](../README.md#blueview-errore-di-certificato-nella-cornice)), altrimenti la cornice resta vuota.

1. In Firewebbo scegli `fw-perugia` e apri **BlueView**.
2. Scrivi `https://192.168.10.5` e premi **Collega**.
3. Si apre BlueView: entra come amministratore, controlla che il firewall sia `fw-perugia` e premi **Consenti**.
4. Torni in Firewebbo, già collegato.
5. Ripeti con `fw-firenze`: l'indirizzo è già proposto.

```mermaid
sequenceDiagram
  actor A as Browser dell'amministratore
  participant F as Firewebbo<br/>192.168.10.6:8443
  participant B as BlueView<br/>192.168.10.5
  A->>F: Collega
  F-->>A: vai a chiedere il consenso a BlueView
  A->>B: richiesta per fw-perugia
  B-->>A: chiede l'accesso e il consenso
  A->>B: Consenti
  B-->>A: chiave per questo firewall
  A->>F: consegna la chiave
  Note over A,B: da qui la cornice si apre senza password
  A->>B: cornice con un biglietto firmato, valido 60 secondi
```

**Bloccare da BlueView.** Dalla cornice puoi proporre un blocco, per esempio di un indirizzo che bussa al firewall. BlueView non scrive regole: Firewebbo apre
la regola già compilata, tu la controlli, la salvi e la applichi come le altre.

**Scollegare:** in Firewebbo **BlueView → Impostazioni → Scollega**; in BlueView **Gestione → Applicazioni collegate**.

Il permesso vale per l'indirizzo con cui apri Firewebbo. Se lo cambi, collega di nuovo.

## 8. Gli utenti

In **Amministrazione → Utenti** crea un utente per ogni persona. Firewebbo mostra una volta sola una password provvisoria, da cambiare al primo accesso.

| Ruolo | Per chi | Cosa può fare |
|---|---|---|
| Sola lettura | chi deve solo controllare | vede tutto, tranne file e backup |
| Operatore | chi gestisce le regole | cambia regole, NAT, protezioni e SD-WAN, e le applica |
| Amministratore | chi gestisce tutto | anche rete, file, backup, firewall collegati, utenti e fermare il firewall |

Il ruolo può valere su tutti i firewall, oppure solo su alcuni. Per esempio, a chi segue la sede di Firenze:

1. In **Ruolo** scegli **Solo alcuni firewall…**.
2. Per `fw-firenze` scegli **Operatore**, per `fw-perugia` lascia **Non lo vede**.
3. Premi **Crea utente**.

Quella persona vede solo `fw-firenze`: l'altro firewall per lei non esiste. Chi è amministratore solo di alcuni firewall lì può fare tutto, ma non aggiunge
firewall e non gestisce gli utenti. Un firewall collegato in seguito va assegnato a mano.

Dalla stessa pagina puoi rendere obbligatorio il secondo fattore. Chi ha fatto cosa è in
**Log e rapporti → Operazioni**.

## 9. Aggiornamenti e backup

Sul server, nella cartella `firewebbo`:

| Comando | Cosa fa |
|---|---|
| `./docker.sh update` | fa un backup, scarica la versione nuova e riavvia |
| `./docker.sh backup` | salva utenti, firewall collegati e chiave in `firewebbo-<data>.tar.gz` |
| `./docker.sh restore <file>` | rimette un backup |
| `./docker.sh user` | password nuova a chi è rimasto fuori, o un altro amministratore |

**Il backup contiene la chiave SSH: chi lo ha comanda i firewall.** Tienilo su un altro computer, al sicuro.

Questo backup riguarda Firewebbo. La configurazione dei firewall è a parte: si salva e si ripristina da **Versioni e backup**, per ogni firewall.

Tornare alla versione di prima, cambiare indirizzo o porta, risolvere problemi: [INSTALLAZIONE.md](INSTALLAZIONE.md).

## Riepilogo degli indirizzi dell'esempio

| Indirizzo | Cos'è | Dove compare |
|---|---|---|
| `192.168.10.6` | server Firewebbo | browser, regole sui due firewall |
| `192.168.10.5` | server BlueView | pagina BlueView di Firewebbo |
| `192.168.10.1` | fw-perugia, LAN | Firewall collegati |
| `192.168.20.1` | fw-firenze, LAN | Firewall collegati, regola su fw-perugia |
| `192.168.10.50` | PC dell'amministratore | apre https://192.168.10.6:8443; regola del punto 6.1 |
| `10.99.0.1` / `10.99.0.2` | estremi della VPN | solo nel disegno |
| `203.0.113.10`, `198.51.100.20` | WAN delle due sedi | solo nel disegno: Firewebbo non le usa |
