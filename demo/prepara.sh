#!/bin/bash
# Firewallo vero in una rete isolata di questo PC, per provare Firewebbo senza un firewall. Non serve root.
# uso: . demo/prepara.sh [cartella]     (serve ../firewallo-27, oppure FIREWALLO=/percorso)
# Il comando "ssh" finto entra nella rete isolata ed esegue proprio la riga command= di authorized_keys.
QUI=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
D=${1:-$QUI/lavoro}; F=${FIREWALLO:-$QUI/../../firewallo-27}
[ -x "$F/usr/sbin/firewallo-ctl" ] || { echo "manca Firewallo 27 in $F"; return 1 2>/dev/null || exit 1; }
mkdir -p "$D/bin" "$D/sys/network" "$D/sys/sysctl.d" "$D/var/log/firewallo/suricata"; cp -r "$F/etc" "$F/usr" "$D/"
grep -rlIE '/(etc|usr/share|usr/libexec|var/log|var/lib|run)/firewallo' "$D/etc" "$D/usr" | xargs sed -i -E \
    "s#/(etc|usr/share|usr/libexec|var/log|var/lib|run)/firewallo#$D/\1/firewallo#g"
echo "VERS=\"$(sed -n '1s/.*(\(.*\)).*/\1/p' "$F/debian/changelog")\"" > "$D/usr/share/firewallo/lib/version"
Z=$D/etc/firewallo/filter
printf '\n$NFT "add rule inet filter lan2wan ip saddr 10.0.0.0/24 tcp dport 8090 counter accept comment \\"gestionale\\""\n$NFT "add rule inet filter lan2wan ip saddr 10.0.0.66 udp dport 443 log prefix \\"lan2wan : tv \\" counter drop comment \\"tv ospiti\\""\n' >> "$Z/lan2wan"
printf '\nnft "add rule ip filter wan2dmz ip saddr 0.0.0.0/0 ip daddr 10.40.40.10/32 tcp sport 1-65535 tcp dport 443 log prefix \\"wan2dmz: sito_web  \\" counter accept"\n' >> "$Z/wan2dmz"
printf '\n$NFT "add rule inet filter vpns2lan ip saddr 10.8.0.0/24 tcp dport 3389 counter accept comment \\"desktop remoto\\""\n' >> "$Z/vpns2lan"
cat > "$D/bin/systemd-run" <<A
#!/bin/bash
for a in "\$@"; do case "\$a" in --on-active=*) s=\${a#*=} ;; --on-boot=*) s=\$(( \${a#*=} - \$(cut -d. -f1 /proc/uptime) )) ;; esac; done
setsid bash -c 'sleep '\$s' && exec "\$@"' _ "\${@: -2}" > /dev/null 2>&1 & echo \$! > "$D/timer.pid"
A
cat > "$D/bin/systemctl" <<A
#!/bin/bash
case "\$*" in "is-active firewallo-suricata.service") echo active ;; *start*firewallo-suricata*|*reload*firewallo-suricata*)
    echo "[1 - Suricata-Main] \$(date '+%F %T') Notice: detect: rule reload complete" >> "$D/var/log/firewallo/suricata/suricata.log" ;; esac
[ "\$*" != "stop firewallo-rollback.timer" ] || [ ! -e "$D/timer.pid" ] || pkill -P "\$(cat "$D/timer.pid")" sleep
exit 0
A
printf 'auto lo\niface lo inet loopback\n\nauto ens18\niface ens18 inet static\n\taddress 10.0.0.1/24\n' > "$D/sys/network/interfaces"
echo '$NFT "add rule ip nat PREROUTING iifname \"ens19\" tcp dport 443 counter dnat to 10.40.40.10 comment \"sito web\""' >> "$D/etc/firewallo/nat/firewallo.nat"
cat > "$D/bin/journalctl" <<A
#!/bin/bash
for i in 50 40 30 20 10; do t=\$(date -d "\$i seconds ago" +%FT%T%:z)
echo "\$t fw kernel: ACCEPTED tcp 443 lan2wan : IN=ens18 OUT=ens19 SRC=10.0.0.\$i DST=93.184.216.34 LEN=60 PROTO=TCP SPT=5\${i}00 DPT=443"
echo "\$t fw kernel: lan2wan : tv IN=ens18 OUT=ens19 SRC=10.0.0.66 DST=142.250.180.\$i LEN=60 PROTO=UDP SPT=6\${i}00 DPT=443"
echo "\$t fw kernel: NAT POSTROUTING 10.0.0.0/24 ifout ens19: IN= OUT=ens19 SRC=10.0.0.\$i DST=93.184.216.34 LEN=60 PROTO=TCP SPT=5\${i}00 DPT=443"
echo "\$t fw kernel: INPUT_DROP : IN=ens19 OUT= SRC=203.0.113.\$i DST=198.51.100.2 LEN=40 PROTO=TCP SPT=4\${i}00 DPT=23"; done
A
cat > "$D/bin/curl" <<A
#!/bin/bash
#Elenchi dei paesi finti (GEO_MIN nel finto ssh)
while [ \$# -gt 0 ]; do [ "\$1" != -o ] || o=\$2; shift; done
printf '%s\n' 203.0.113.0,203.0.113.127,IT 203.0.113.128,203.0.113.255,RU 192.0.2.0,192.0.2.255,FR 2001:db8:1::,2001:db8:1::ff,IT 2001:db8:2::,2001:db8:2::ff,RU | gzip -c > "\$o"
A
cat > "$D/bin/suricata-update" <<A
#!/bin/bash
#Firme finte: la demo non scarica niente
while [ \$# -gt 0 ]; do [ "\$1" != -o ] || o=\$2; shift; done
f() { echo "alert http any any -> \\\$HOME_NET any (msg:\"\$1\"; flow:established,to_server; http.uri; content:\"\$2\"; classtype:trojan-activity; sid:\$3; rev:1; metadata:confidence \$4, signature_severity Major;)"; }
{ f "ET EXPLOIT Prova grave" /grave 2900001 High; f "ET SCAN Prova dubbia" /dubbia 2900002 Low; } > "\$o/suricata.rules"
echo 'config classification: trojan-activity,A Network Trojan was detected,1' > "\$o/classification.config"
A
avviso() { echo "{\"timestamp\":\"$(date -d "$1 minutes ago" +%FT%T.000000%z)\",\"event_type\":\"alert\",\"src_ip\":\"$2\",\"dest_ip\":\"10.40.40.10\",\"dest_port\":80,\"proto\":\"TCP\",\"alert\":{\"action\":\"$3\",\"signature_id\":$4,\"signature\":\"$5\",\"category\":\"A Network Trojan was detected\",\"severity\":$6}}"; }
{ avviso 30 203.0.113.7 allowed 2900001 "ET EXPLOIT Prova grave" 1; avviso 20 203.0.113.7 blocked 2900001 "ET EXPLOIT Prova grave" 1; avviso 10 203.0.113.8 allowed 2900002 "ET SCAN <b>Prova</b> dubbia" 2; avviso 5 10.0.0.23 blocked 1100001 "firewallo: niente social [Facebook]" 3; } > "$D/var/log/firewallo/suricata/eve.json"
# Gli strumenti di rete girano con un utente senza privilegi, che in questa rete isolata non esiste: qui si toglie solo quel passaggio
cat > "$D/bin/setpriv" <<'A'
#!/bin/bash
while [[ "$1" = --* ]] ; do shift ; done ; exec "$@"
A
cat > "$D/bin/ssh" <<A
#!/bin/bash
[ ! -e "$D/spento" ] || { echo "ssh: connect to host demo port 22: Connection timed out" >&2; exit 255; }
case " \$* " in *" -O check "*) exit 255 ;; *" -O "*|*" -N "*) exit 0 ;; esac   # connessione condivisa: qui non serve
export SSH_ORIGINAL_COMMAND="\${@: -1}"
[ -s "$D/riga" ] || { (cd "$QUI/.." && .venv/bin/python -c 'import re,sys; from firewebbo.firewall import riga_autorizzazione as r; print(re.search(r"command=\"((?:[^\"\\\\]|\\\\.)*)\"", r(sys.argv[1]))[1].replace("\\\\\"", "\""))' "\$FIREWEBBO_DATI") > "$D/riga.\$\$" && mv "$D/riga.\$\$" "$D/riga"; }
riga=\$(cat "$D/riga")
exec nsenter -t \$(cat "$D/rete.pid") -U -n --preserve-credentials env GEO_MIN=5 FIREWALLO_ETC="$D/sys" PATH="$D/bin:\$PATH:/usr/sbin" unshare -m bash -c "mount -t sysfs sys /sys; \${riga/\/usr\/sbin/$D\/usr\/sbin}"
A
chmod +x "$D"/bin/*
unshare -rn sleep infinity & echo $! > "$D/rete.pid"; sleep 0.3
nsenter -t "$(cat "$D/rete.pid")" -U -n --preserve-credentials env PATH="$PATH:/usr/sbin" bash -c '
for r in ens18:10.0.0.1/24 ens19:198.51.100.2/30 ens20:10.40.40.1/24; do ip link add ${r%%:*} type bridge && ip addr add ${r#*:} dev ${r%%:*} && ip link set ${r%%:*} up; done' 2>/dev/null
sed -i -e 's/^LANIF="[^"]*"/LANIF="ens18"/' -e 's/^WANIF="[^"]*"/WANIF="ens19"/' -e 's/^DMZIF="[^"]*"/DMZIF="ens20"/' -e 's/^VPNIF="[^"]*"/VPNIF="wg0"/' -e 's/^LANRANGE="[^"]*"/LANRANGE="10.0.0.0\/24"/' "$D/etc/firewallo/firewallo.conf"
export FIREWEBBO_DATI=$D/dati PATH="$D/bin:$PATH"
nsenter -t "$(cat "$D/rete.pid")" -U -n --preserve-credentials env PATH="$PATH:/usr/sbin" bash "$D/usr/libexec/firewallo/firewallo.nft" start > "$D/start.log" 2>&1
