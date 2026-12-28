#!/bin/bash
# Firewebbo in Docker.   ./docker.sh                    installa e avvia (la prima volta fa le domande)
#                        ./docker.sh utente             crea un amministratore, o gli dà una password nuova
#                        ./docker.sh backup [file]      salva database, chiave SSH e segreti
#                        ./docker.sh ripristina <file>  rimette un backup al posto dei dati di adesso
#                        ./docker.sh importa <cartella> porta qui i dati di un Firewebbo usato senza Docker
#                        ./docker.sh aggiorna           fa un backup, scarica la versione nuova e riavvia
#                        ./docker.sh certificato        scrive firewebbo-ca.crt, da importare nel browser
# Per fermarlo: docker compose down. I dati restano; li cancella solo "docker compose down -v".
set -euo pipefail
cd "$(dirname "$0")"
umask 077
l=${LC_ALL:-${LANG:-}}; l=${l:0:2}; [ "$l" = it ] || l=en
d () { if [ $l = it ] ; then echo "$1" ; else echo "$2" ; fi ; }
muori () { d "$1" "$2" >&2 ; exit 1 ; }
val () { sed -n "s/^$1=//p" .env | tail -1 ; }
chiedi () { local r ; read -rp "$(d "$1" "$2") [$3]: " r ; echo "${r:-$3}" ; }
occupata () { (exec 3<> "/dev/tcp/127.0.0.1/$1") 2> /dev/null ; }
# Un container usa e getta con gli stessi dati, senza terminale: per leggere e scrivere archivi
dati () { docker compose run --rm -T --no-deps firewebbo "$@" ; }

prepara () { # .env, se manca
[ ! -f .env ] || return 0
local ip nome porta tls interna=8090 fuso
ip=$(ip -4 route get 1.1.1.1 2> /dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -1)
nome=$(chiedi "Indirizzo o nome con cui aprire Firewebbo dal browser" "Address or name to open Firewebbo from the browser" "${ip:-localhost}")
[[ "$nome" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] || muori "Indirizzo non valido: senza https:// e senza porta." "Wrong address: without https:// and without port."
porta=$(chiedi "Porta https" "https port" 8443)
[[ "$porta" =~ ^[0-9]{1,5}$ ]] && [ "$porta" -ge 1 ] && [ "$porta" -le 65535 ] || muori "Porta non valida." "Wrong port."
! occupata "$porta" || muori "La porta $porta è già usata da un altro programma: scegline un'altra." "Port $porta is already used by another program: choose another one."
while occupata $interna || [ $interna = "$porta" ] ; do interna=$((interna+1)) ; done
tls=$(chiedi "Email per un certificato Let's Encrypt (solo con un nome pubblico e la porta 443), o internal" "Email for a Let's Encrypt certificate (only with a public name and port 443), or internal" internal)
[[ "$tls" = internal || "$tls" =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+$ ]] || muori "Serve un'email, o internal." "An email is needed, or internal."
[ "$tls" = internal ] || [ "$porta" = 443 ] || muori "Con Let's Encrypt la porta deve essere 443." "With Let's Encrypt the port must be 443."
fuso=$(timedatectl show -p Timezone --value 2> /dev/null || cat /etc/timezone 2> /dev/null || echo Europe/Rome)
printf '%s\n' "FIREWEBBO_NOME=$nome" "FIREWEBBO_PORTA=$porta" "FIREWEBBO_TLS=$tls" "FIREWEBBO_PORTA_INTERNA=$interna" "FIREWEBBO_FUSO=$fuso" "FIREWEBBO_LINGUA=$l" > .env
}
certificato () {
[ "$(val FIREWEBBO_TLS)" = internal ] || return 0
local n
for n in 1 2 3 4 5 6 7 8 9 10 ; do
	if docker compose exec -T caddy cat /data/caddy/pki/authorities/local/root.crt > firewebbo-ca.crt 2> /dev/null ; then
		chmod 644 firewebbo-ca.crt
		d "Certificato da importare nel browser: $PWD/firewebbo-ca.crt" "Certificate to import in the browser: $PWD/firewebbo-ca.crt" ; return 0
	fi
	sleep 1
done
rm -f firewebbo-ca.crt ; muori "Il certificato non c'è: guarda docker compose logs caddy" "There is no certificate: see docker compose logs caddy"
}
# Caddy legge il suo file senza privilegi: deve poterlo leggere chiunque
avvia () { chmod a+r docker/Caddyfile ; docker compose up -d --build --wait || muori "Non parte: guarda docker compose logs" "It does not start: see docker compose logs" ; }
pronto () { d "Firewebbo è su https://$(val FIREWEBBO_NOME):$(val FIREWEBBO_PORTA)" "Firewebbo is at https://$(val FIREWEBBO_NOME):$(val FIREWEBBO_PORTA)" ; }
salva () { # file
[ ! -e "$1" ] || muori "$1 c'è già." "$1 already exists."
local acceso ; acceso=$(docker compose ps -q --status running firewebbo)
# Fermo, così il database è intero
[ -z "$acceso" ] || docker compose stop firewebbo
if dati tar -C /dati --exclude='./ssh-*' -cz . > "$1.parte" && tar -tzf "$1.parte" ./firewebbo.db ./id_ed25519 ./segreto > /dev/null ; then mv "$1.parte" "$1"
else rm -f "$1.parte" ; [ -z "$acceso" ] || docker compose start firewebbo ; muori "Backup non riuscito." "The backup failed." ; fi
[ -z "$acceso" ] || docker compose start firewebbo
d "Salvato in $1. Contiene la chiave dei firewall: tienilo al sicuro." "Saved in $1. It holds the key to the firewalls: keep it safe."
}
metti () { # archivio: controllato prima di toccare i dati
local prima r ; prima=firewebbo-prima-$(date +%Y%m%d-%H%M%S).tar.gz
tar -tzf "$1" ./firewebbo.db ./id_ed25519 ./segreto > /dev/null 2>&1 || muori "$1 non è un backup di Firewebbo." "$1 is not a Firewebbo backup."
docker compose build -q firewebbo
read -rp "$(d "I dati di adesso (utenti, firewall collegati, chiave) vengono sostituiti. Scrivi si per continuare: " "The present data (users, connected firewalls, key) will be replaced. Type yes to go on: ")" r
[[ "$r" = si || "$r" = sì || "$r" = yes ]] || muori "Annullato." "Cancelled."
if dati test -e /dati/firewebbo.db ; then salva "$prima" ; fi
docker compose stop firewebbo
dati sh -c 'find /dati -mindepth 1 -delete && tar -C /dati --no-same-owner -xz && chmod 700 /dati' < "$1"
avvia
}

command -v docker > /dev/null && docker compose version > /dev/null 2>&1 || muori "Serve Docker con il comando «docker compose»: https://docs.docker.com/engine/install/" "Docker with the \"docker compose\" command is needed: https://docs.docker.com/engine/install/"
docker info > /dev/null 2>&1 || muori "Docker è spento, o questo utente non può usarlo: prova con sudo." "Docker is off, or this user cannot use it: try with sudo."
[ $# -gt 0 ] || set -- installa
[ "$1" = installa ] || [ -f .env ] || [ "$1" = importa ] || [ "$1" = ripristina ] || muori "Prima installa: ./docker.sh" "Install it first: ./docker.sh"
case "$1" in
	installa) prepara ; avvia
		if ! docker compose exec -T firewebbo python -c 'import sqlite3,sys; sys.exit(not sqlite3.connect("/dati/firewebbo.db").execute("SELECT count(*) FROM utenti").fetchone()[0])' ; then
			d "Il primo utente, amministratore:" "The first user, an administrator:" ; docker compose exec firewebbo utente ; fi
		certificato ; pronto ;;
	utente) docker compose exec firewebbo utente ;;
	backup) salva "${2:-firewebbo-$(date +%Y%m%d-%H%M%S).tar.gz}" ;;
	ripristina) [ -f "${2:-}" ] || muori "Quale file? ./docker.sh ripristina <file>" "Which file? ./docker.sh ripristina <file>" ; prepara ; metti "$2" ; certificato ; pronto ;;
	importa) [ -f "${2:-}/firewebbo.db" ] || muori "In quella cartella non c'è firewebbo.db." "There is no firewebbo.db in that folder."
		[ -n "$(docker compose ps -q --status running firewebbo 2> /dev/null)" ] || ! occupata 8090 || muori "La porta 8090 risponde: ferma prima il Firewebbo di adesso." "Port 8090 answers: stop the present Firewebbo first."
		prepara ; t=$(mktemp -d) ; trap 'rm -rf "$t"' EXIT
		tar -C "$2" --exclude='./ssh-*' -czf "$t/dati.tar.gz" . ; metti "$t/dati.tar.gz" ; certificato ; pronto ;;
	aggiorna) salva "firewebbo-$(date +%Y%m%d-%H%M%S).tar.gz" ; (umask 022 ; git pull --ff-only) ; docker compose build --pull ; docker compose pull -q caddy ; avvia ; pronto ;;
	certificato) certificato ;;
	*) sed -n '2,9p' "$0" ; exit 2 ;;
esac
