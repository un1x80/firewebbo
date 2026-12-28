# Installing Firewebbo with Docker

[Italiano](INSTALLAZIONE.md)

For a full example, from installation to daily use with two sites: [FULL-GUIDE.md](FULL-GUIDE.md).

## What you need

- A Linux computer **that is not the firewall**, on whenever you want to use Firewebbo. Docker adds nftables rules of its own, which on the firewall could
  clash with Firewallo's.
- [Docker Engine](https://docs.docker.com/engine/install/) with the `docker compose` command, and `git`.
- This computer must reach the firewall over SSH, and browsers must reach the https port of this computer.
- On the firewall: Firewallo 27.1 or later.

Tested on Linux. Not tested with Docker Desktop (Windows, Mac): it uses the computer's own network, which works differently there.

## Installing

    git clone https://github.com/un1x80/firewebbo.git
    cd firewebbo
    ./docker.sh

The script asks for:

| Question | What to answer |
|---|---|
| Address or name | what you will type in the browser: the IP of this computer (already suggested) or a name |
| https port | `8443` is nearly always fine. `443` if it is free and you want an address without a port |
| Certificate | `internal` on an internal network; an email for Let's Encrypt, only with a public name and port 443 reachable from the internet |
| Name and password | the first user, an administrator: at least 15 characters |

At the end it tells you the address to open. Firewebbo starts again by itself when you turn the computer back on.

## The certificate in the browser

With `internal` the browser warns that it does not know the certificate. To remove the warning, once on every computer you open Firewebbo from, import
`firewebbo-ca.crt` (the script writes it in the folder; it is public, not a secret):

- **Firefox:** `about:preferences#privacy` → **Certificates → View Certificates… → Authorities → Import…**, and tick trust for websites.
- **Chrome:** **Settings → Privacy and security → Security → Manage certificates**.

Accepting the exception by hand is not enough: the certificate changes every 12 hours. The authority you import lasts about 10 years.
If you lose the file: `./docker.sh certificate`.

## Connecting the first firewall

1. In Firewebbo open **Administration → Linked firewalls**, type name and address and add it.
2. Copy the line that appears and put it on the firewall in `/root/.ssh/authorized_keys`.
3. If SSH is closed from that network, open it in Firewallo to the address of this computer.

## Every day

| Command | What it does |
|---|---|
| `./docker.sh user` | creates an administrator; with an existing name it sets a new password and removes the second factor |
| `./docker.sh backup` | saves everything in `firewebbo-<date>.tar.gz`. Firewebbo stops for a few seconds |
| `./docker.sh restore <file>` | restores a backup. First it saves the present data in `firewebbo-before-<date>.tar.gz` |
| `./docker.sh update` | takes a backup, downloads the new version and restarts |
| `docker compose logs -f` | shows what is going on |
| `docker compose down` | stops everything; the data stay. `./docker.sh` starts it again |

**The backup holds the SSH key: whoever has it controls the firewalls.** Keep it on another computer, in a safe place.
The certificate is not in the backup: a new computer creates another one, to be imported again.

**Do not use `docker compose down -v`**: it also deletes users, linked firewalls and the key.

### Going back to the previous version

    git log --oneline                         # pick the version
    git checkout <version>
    ./docker.sh restore firewebbo-<date>.tar.gz

To get updates again: `git checkout main`, then `./docker.sh update`.

## Moving from Firewebbo without Docker

Stop the present one (Ctrl+C where you started `./avvia.sh`), then:

    ./docker.sh import /path/to/firewebbo/dati

Users, firewalls and key stay the same: nothing to change on the firewalls. The old `dati` folder is not touched.
The address of Firewebbo changes, so **BlueView has to be connected again** from its page.

## Changing address, port or certificate

Edit `.env` and run `./docker.sh` again.

| Entry | Meaning |
|---|---|
| `FIREWEBBO_HOST` | address or name in the browser |
| `FIREWEBBO_PORT` | https port |
| `FIREWEBBO_TLS` | `internal`, or an email for Let's Encrypt |
| `FIREWEBBO_INTERNAL_PORT` | port between Caddy and Firewebbo, on this computer only: change it if it is taken |
| `FIREWEBBO_TZ` | time zone, for example `Europe/Rome` |
| `FIREWEBBO_LANG` | language of the terminal messages: `it` or `en` |

## If something goes wrong

| What you see | What to do |
|---|---|
| It does not start | `docker compose logs`: usually a port is taken. Change it in `.env` |
| The browser does not reach the page | the firewall of this computer (ufw, firewalld) must let the https port in |
| Certificate error, or the page does not open | the address in the browser must be exactly the one in `FIREWEBBO_HOST` |
| The second factor code is refused | the clock of this computer must be right |
| Let's Encrypt gives no certificate | the name must point here and 443 must be reachable from the internet: `docker compose logs caddy` |

## How it is made

Two containers: **Firewebbo**, listening on `127.0.0.1` only, and **Caddy**, which puts https in front of it. Firewebbo runs as an unprivileged user;
both containers have their program files read-only. The data are in the `firewebbo_data` volume, the certificates in `firewebbo_certs`.
They use the computer's network, not Docker's, because Firewebbo must know which address the firewalls see it from, and who is connecting.
