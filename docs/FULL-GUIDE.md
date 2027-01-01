# Firewebbo: full guide, from installation to daily use

[Italiano](GUIDA-COMPLETA.md)

This guide follows one example from start to finish: you install Firewebbo on a server, link two firewalls at two sites (one on the same network, one behind
a VPN), write a rule and apply it, link BlueView, create the users, and take care of updates and backups.

The example is the same as in the [BlueView full guide](https://github.com/un1x80/BlueView/blob/main/docs/en/FULL-GUIDE.md): you can follow one after the other.
BlueView is optional. Names and addresses are **made up**: use your own.

## 1. The example

The example customer (**Example Customer**) has two sites, linked by a WireGuard VPN:

| What | Name | Addresses |
|---|---|---|
| London site firewall | `fw-london` | WAN `203.0.113.10` (ens19), LAN `192.168.10.1/24` |
| Leeds site firewall | `fw-leeds` | WAN `198.51.100.20` (PPPoE, ppp0), LAN `192.168.20.1/24` |
| VPN between the sites | WireGuard | `10.99.0.1` (London) ↔ `10.99.0.2` (Leeds) |
| Firewebbo server | `firewebbo` | `192.168.10.6`, in the London LAN |
| BlueView server (optional) | `blueview` | `192.168.10.5`, in the London LAN |
| Administrator's PC | | `192.168.10.50` |

```mermaid
flowchart LR
  INET((Internet))
  subgraph LO["London site · 192.168.10.0/24"]
    PC["Administrator's PC<br/>192.168.10.50"]
    FB["Firewebbo server<br/>192.168.10.6"]
    BV["BlueView server<br/>192.168.10.5"]
    FWLO["fw-london<br/>WAN 203.0.113.10<br/>LAN 192.168.10.1"]
  end
  subgraph LE["Leeds site · 192.168.20.0/24"]
    FWLE["fw-leeds<br/>WAN 198.51.100.20 (PPPoE)<br/>LAN 192.168.20.1"]
  end
  INET --- FWLO
  INET --- FWLE
  PC -->|"HTTPS 8443"| FB
  PC -->|"HTTPS 443<br/>BlueView frame"| BV
  FB -->|"SSH 22<br/>live traffic 9100"| FWLO
  FB -.->|"SSH 22 and 9100<br/>inside the VPN"| FWLE
  FWLO <-.->|"WireGuard VPN<br/>10.99.0.1 ↔ 10.99.0.2"| FWLE
```

**Who opens the connection:** always Firewebbo to the firewalls, never the other way round. The BlueView frame is opened by the administrator's browser:
Firewebbo and BlueView do not talk to each other directly.

| Where | What must pass |
|---|---|
| Firewebbo server | inbound 8443/tcp from the administrators' PCs |
| `fw-london` | chain `lan2fw`: from 192.168.10.6 ports 22 and 9100 |
| `fw-leeds` (Firewebbo is beyond the VPN) | chain `vpns2fw`: from 192.168.10.6 ports 22 and 9100 |
| `fw-london`, for the VPN traffic | chain `lan2vpns`: from 192.168.10.6 to 192.168.20.1 ports 22 and 9100 |

Port 9100 is only needed to see the live traffic of the interfaces (section 5). Everything else uses SSH.

## 2. How Firewebbo works

Firewebbo stays **outside** the firewall. It gets in over SSH with a key of its own, which can run one command only: `firewallo-ctl`. It keeps no copy of the
rules: it reads them from the firewall every time, so the web page and the Firewallo menu always show the same things.

A change goes through three moments: you **write** it, you **apply** it, you **confirm** it. If something goes wrong and you do not confirm, the previous rules
come back.

```mermaid
sequenceDiagram
  actor A as Administrator
  participant F as Firewebbo
  participant W as Firewall
  A->>F: Save the rule
  F->>W: writes it in the file (not active yet)
  A->>F: Apply
  F->>W: loads the rules on trial for 60 seconds
  alt Everything works
    A->>F: Confirm and save
    F->>W: confirms over a new SSH connection
    Note over W: the rules stay, after a reboot too
  else No confirmation, or Firewebbo is locked out
    Note over W: after 60 seconds the previous rules come back
  end
```

## 3. Installing Firewebbo (192.168.10.6)

You need a Linux server with `git` and [Docker Engine](https://docs.docker.com/engine/install/), including the `docker compose` command. **It must not be the
firewall.** It can be the same server as BlueView: the suggested ports are different (8443 and 443).

    git clone https://github.com/un1x80/firewebbo.git
    cd firewebbo
    ./docker.sh

If your user cannot use Docker, run it with `sudo`. In the example the answers are:

| Question | Answer |
|---|---|
| Address or name | `192.168.10.6` |
| https port | `8443` |
| Certificate | `internal` |
| Name and password | the first user, an administrator: at least 15 characters |

From the PC open **https://192.168.10.6:8443**. The browser warns that it does not know the certificate: to remove the warning, import once on every PC the file
`firewebbo-ca.crt`, which the script wrote in the folder. The steps are in [INSTALL.md](INSTALL.md#the-certificate-in-the-browser).

Then open **Administration → Account → Second factor** and link a code app: whoever gets in here controls the firewalls.

## 4. Linking the firewalls

Every firewall needs **Firewallo 27.1 or later**. To check, on the firewall: `firewallo-ctl status`.

### 4.1 fw-london (same network as Firewebbo)

1. In Firewebbo open **Administration → Linked firewalls** and copy the key line with **Copy**.
2. Log in to `fw-london` as root and paste the line at the end of the file, leaving the others alone:

       mkdir -p -m 700 /root/.ssh
       nano /root/.ssh/authorized_keys

3. In **Link a firewall** type name `fw-london`, address `192.168.10.1`, SSH port `22`, and press **Link**.
4. Open the **Control center**: **Active** must appear at the top.

With Firewallo's initial configuration port 22 is already open from the LAN. If you closed it, open it to `192.168.10.6` as in section 4.2, with `lan2fw`
instead of `vpns2fw`.

### 4.2 fw-leeds (beyond the VPN)

Here the connections cross two firewalls, and both must let them through.

**1. On `fw-london`, from Firewebbo.** Open **Rules and NAT → Add rule**:

| Field | Value |
|---|---|
| Name | `Firewebbo to Leeds` |
| Action | Accept |
| Source | zone LAN, address `192.168.10.6` |
| Destination | zone VPN, address `192.168.20.1` |
| Service | TCP, port `22` |

Press **Save**, then **Apply**, check that everything works and press **Confirm and save**.

**2. On `fw-leeds`, as root**, from wherever you already get in today (Firewebbo cannot reach it yet):

    firewallo-ctl add vpns2fw tcp 22 from 192.168.10.6 comment "Firewebbo"
    firewallo-ctl apply 120

Within 120 seconds open a **second** SSH session to the firewall. If you get in, from there:

    firewallo-ctl confirm && firewallo-ctl save

If you do not get in, do nothing: the previous rules come back.

**3. The key and the link.** Repeat the steps of section 4.1 with name `fw-leeds` and address `192.168.20.1`. The key line is the same.

From now on you choose the firewall from the menu with its name, at the top right. Every page is about the chosen one.

### 4.3 If it does not connect

| Message | What to check |
|---|---|
| The firewall refuses the key | the line in `authorized_keys` must be complete and on a single line |
| The firewall does not answer | the VPN, and the two rules of section 4.2 |
| SSH refused | the SSH service is stopped, or the port is another one |
| firewallo-ctl is missing on the firewall | Firewallo is older than 27.1 |
| The SSH fingerprint of the firewall has changed | if you reinstalled the firewall, unlink it and link it again. If you did not, find out why before going on |

## 5. Live traffic

In the **Control center** every interface can show how much traffic goes in and out right now. It needs `prometheus-node-exporter` on the firewall, the same
one BlueView uses: if you followed its guide it is already there, and only the rule is missing.

1. In the Control center open **Want to see live traffic here?**. If the program is missing, copy the commands and paste them on the firewall.
2. Press **Prepare the rule**: it opens already filled in, with port 9100 open to `192.168.10.6` only.
3. Press **Save**, then **Apply** and **Confirm and save**.

For `fw-leeds` there are two differences: in the prepared rule change the source zone from LAN to **VPN**, and on `fw-london` add a rule like the one in
section 4.2 with port `9100`.

## 6. Every day

### 6.1 A rule, from start to finish

The administrator's PC (`192.168.10.50`) must open the devices of the Leeds site over https. The traffic crosses both firewalls, so there are two rules:

| Field | On `fw-london` | On `fw-leeds` |
|---|---|---|
| Name | `Admin to Leeds` | `Admin from London` |
| Action | Accept | Accept |
| Source | LAN, `192.168.10.50` | VPN, `192.168.10.50` |
| Destination | VPN, `192.168.20.0/24` | LAN, `192.168.20.0/24` |
| Service | TCP, `443` | TCP, `443` |

For each firewall:

1. Choose it at the top right and open **Rules and NAT → Add rule**.
2. Fill it in and press **Save**. **Changes written but not active** appears at the top.
3. Press **Apply**. The 60 second countdown starts: try to open a page from the PC.
4. Press **Confirm and save**. If something is wrong, press **Go back** or let the time run out.

In the list of rules the **Traffic** column tells how many connections each rule has accepted. If it stays at zero the traffic is not getting there: look for it
in **Logs and reports → Firewall logs**. Between the same two zones the first rule that matches wins.

### 6.2 Where things are

| Menu | What you do there |
|---|---|
| Control center | firewall status, interfaces, problems found |
| Logs and reports | firewall logs, loaded rules, operations done from Firewebbo and by whom |
| Tools | ping, traceroute, MTR, speed test, DNS, port test, over IPv4 or IPv6, run **from the firewall** |
| BlueView | the BlueView dashboard for the chosen firewall (section 7) |
| Rules and NAT | rules for IPv4, IPv6 or both, published ports, rules by country (GeoIP) |
| Ping and ICMP (in Rules and NAT) | who can ping and which ICMP messages pass, for each zone, over IPv4 and IPv6. From WAN to Firewall, “Always blocked” stops the firewall from answering pings from the internet |
| DoS protection, IPS, Site and app blocking | limits against floods, attacks recognised by Suricata, sites and services to block |
| Network | interfaces and zones, static routes, SD-WAN |
| Files | the Firewallo configuration files |
| Versions and backup | going back to an earlier configuration of the firewall |
| Administration | linked firewalls, users, your account |

If a site does not open from Leeds, for example, choose `fw-leeds`, open **Tools** and try DNS and then ping: you see what the firewall sees. When a program is
missing, the page tells you how to install it.

## 7. BlueView inside Firewebbo

[BlueView](https://github.com/un1x80/BlueView) collects logs, connections and metrics from the firewalls. Once linked you see it inside Firewebbo, without another
password, read-only and for the chosen firewall only.

**First:** BlueView must be installed and already have the two firewalls, as in
[its guide](https://github.com/un1x80/BlueView/blob/main/docs/en/FULL-GUIDE.md). With `BLUEVIEW_TLS=internal` the browser must know BlueView's certificate too,
otherwise the frame stays empty: extract `blueview-ca.crt` as in section 3.5 of its guide, and import it like Firewebbo's.

1. In Firewebbo choose `fw-london` and open **BlueView**.
2. Type `https://192.168.10.5` and press **Link**.
3. BlueView opens: log in as administrator, check that the firewall is `fw-london` and press **Allow**.
4. You are back in Firewebbo, already linked.
5. Repeat with `fw-leeds`: the address is already suggested.

```mermaid
sequenceDiagram
  actor A as Administrator's browser
  participant F as Firewebbo<br/>192.168.10.6:8443
  participant B as BlueView<br/>192.168.10.5
  A->>F: Link
  F-->>A: go and ask BlueView for consent
  A->>B: request for fw-london
  B-->>A: asks for login and consent
  A->>B: Allow
  B-->>A: key for this firewall
  A->>F: hands over the key
  Note over A,B: from now on the frame opens without a password
  A->>B: frame with a signed ticket, valid 60 seconds
```

**Blocking from BlueView.** From the frame you can propose a block, for example of an address knocking on the firewall. BlueView writes no rules: Firewebbo opens
the rule already filled in, you check it, save it and apply it like the others.

**Unlinking:** in Firewebbo **BlueView → Settings → Unlink**; in BlueView **Management → Linked applications**.

The permission is tied to the address you open Firewebbo with. If you change it, link again.

## 8. Users

In **Administration → Users** create one user per person. Firewebbo shows a temporary password once only, to be changed at the first sign-in.

| Role | For whom | What they can do |
|---|---|---|
| Read only | people who only need to look | see everything, except files and backups |
| Operator | people who manage the rules | change rules, NAT, protections and SD-WAN, and apply them |
| Administrator | people who manage everything | also network, files, backups, linked firewalls, users and stopping the firewall |

The role can apply to all the firewalls, or only to some. For example, for the person who looks after the Leeds site:

1. In **Role** choose **Only some firewalls…**.
2. For `fw-leeds` choose **Operator**, for `fw-london` leave **Cannot see it**.
3. Press **Create user**.

That person sees `fw-leeds` only: for them the other firewall does not exist. Someone who is administrator of some firewalls only can do everything there, but
cannot add firewalls or manage users. A firewall linked later must be assigned by hand.

On the same page you can make the second factor mandatory. Who did what is in **Logs and reports → Operations**.

## 9. Updates and backups

On the server, in the `firewebbo` folder:

| Command | What it does |
|---|---|
| `./docker.sh update` | takes a backup, downloads the new version and restarts |
| `./docker.sh backup` | saves users, linked firewalls and key in `firewebbo-<date>.tar.gz` |
| `./docker.sh restore <file>` | restores a backup |
| `./docker.sh user` | a new password for someone locked out, or another administrator |

**The backup holds the SSH key: whoever has it controls the firewalls.** Keep it on another computer, in a safe place.

This backup is about Firewebbo. The configuration of the firewalls is separate: it is saved and restored from **Versions and backup**, for each firewall.

Going back to the previous version, changing address or port, solving problems: [INSTALL.md](INSTALL.md).

## Summary of the example's addresses

| Address | What it is | Where it appears |
|---|---|---|
| `192.168.10.6` | Firewebbo server | browser, rules on both firewalls |
| `192.168.10.5` | BlueView server | BlueView page of Firewebbo |
| `192.168.10.1` | fw-london, LAN | Linked firewalls |
| `192.168.20.1` | fw-leeds, LAN | Linked firewalls, rule on fw-london |
| `192.168.10.50` | administrator's PC | opens https://192.168.10.6:8443; rule in section 6.1 |
| `10.99.0.1` / `10.99.0.2` | ends of the VPN | only in the drawing |
| `203.0.113.10`, `198.51.100.20` | WAN of the two sites | only in the drawing: Firewebbo does not use them |
