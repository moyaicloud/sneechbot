# Setting up sneechbot on a fresh server

This guide takes you from a brand-new Linux server to a running sneechbot. No previous experience is assumed: every command is explained, and where servers differ (how SSH is logged, which firewall you have) you check your own server and follow the matching branch.

By the end you will have:
- a firewall that blocks everything you don't use;
- fail2ban banning SSH brute-forcers;
- sneechbot watching SSH, fail2ban, the firewall and its own decoy ports, and reporting attackers to AbuseIPDB;
- the sneechbot dashboard, opened safely from your own computer.

It takes about 30–45 minutes.

**Contents**

- [How to read this guide](#how-to-read-this-guide)
- [1. What you need](#1-what-you-need)
- [2. Log in and prepare the server](#2-log-in-and-prepare-the-server)
- [3. Find out how your server logs SSH](#3-find-out-how-your-server-logs-ssh)
- [4. Get an AbuseIPDB API key](#4-get-an-abuseipdb-api-key)
- [5. Set up the firewall](#5-set-up-the-firewall)
- [6. Install fail2ban](#6-install-fail2ban)
- [7. Build and install sneechbot](#7-build-and-install-sneechbot)
- [8. Configure sneechbot](#8-configure-sneechbot)
- [9. Start it and check it](#9-start-it-and-check-it)
- [10. Open the dashboard](#10-open-the-dashboard)
- [11. Get alerts on your phone](#11-get-alerts-on-your-phone)
- [12. Dry run first, then go live](#12-dry-run-first-then-go-live)
- [13. Everyday tasks](#13-everyday-tasks)
- [Appendix A: Docker instead of systemd](#appendix-a-docker-instead-of-systemd)
- [Appendix B: Other Linux distributions](#appendix-b-other-linux-distributions)

---

## How to read this guide

- **Run commands on the server** (in your SSH session) unless the guide says "on your own computer". Copy one command block at a time.
- **Replace anything in `<angle brackets>`** with your own value, without the brackets. For example, `<your-server-ip>` becomes `203.0.113.10`.
- **`sudo`** runs a command as the administrator (root) and may ask for your password. If you are logged in as `root`, you can leave `sudo` out. On Debian, `sudo` may not be installed at all if you log in as root: either leave it out, or install it with `apt install -y sudo`.
- **Editing files:** the guide uses `nano`, a simple text editor. Inside it, use the arrow keys to move, then save with **Ctrl+O** followed by **Enter**, and quit with **Ctrl+X**.
- **Keep notes.** Several steps ask you to check something and write down the answer. Later steps refer back to it. A small checklist:

  | Question | Your answer |
  |---|---|
  | Distribution and version (step 2) | |
  | SSH port (step 2) | |
  | `/var/log/auth.log` exists? (step 3) | |
  | Firewall type: UFW, nftables/iptables, or none (step 5) | |
  | `/var/log/ufw.log` exists? (step 5) | |

---

## 1. What you need

- **A Linux server** (a VPS or a machine at home), running **Ubuntu 22.04 or 24.04**, or **Debian 12 or 13**. Other distributions are covered briefly in [Appendix B](#appendix-b-other-linux-distributions). 1 GB of RAM is plenty: sneechbot uses about 20–40 MB.
- **SSH access** to it, as `root` or as a user that can use `sudo`.
- **An AbuseIPDB account.** Step 4 creates one if you don't have it.
- **Optional:** a domain on Cloudflare, only if you later want to open the dashboard through a Cloudflare Tunnel.

---

## 2. Log in and prepare the server

**On your own computer**, open a terminal (on Windows: PowerShell) and connect:

```bash
ssh <user>@<your-server-ip>
```

Use `root` as the user if your provider gave you root access, otherwise the user name they gave you.

**Check which system you have.** This prints the name and version, for example `Ubuntu 24.04.1 LTS` or `Debian GNU/Linux 12 (bookworm)`. Write it down.

```bash
grep PRETTY_NAME /etc/os-release
```

**Update the system and install the basic tools.** These are `git` (downloads the code), `make` (builds it), `curl` (downloads files) and `nano` (edits files):

```bash
sudo apt update && sudo apt upgrade -y
```

```bash
sudo apt install -y git make curl ca-certificates nano
```

**Find out which port SSH uses,** and what else listens on the network. You need this so the firewall doesn't lock you out, and so sneechbot's decoy ports don't clash with a real service.

```bash
sudo ss -tlnp
```

Look at the `Local Address:Port` column:
- The line whose process is `sshd` (or `systemd` on Ubuntu 24.04, where SSH is socket-activated) shows your SSH port, usually **22**. Write it down.
- Note any other ports you see on `0.0.0.0` or `*`, such as 80 and 443 for a website. You will keep those open in the firewall.
- sneechbot's decoys use ports **23, 1433, 2222, 2323, 3389, 5555 and 8088** by default. If one of them is already in use (some people move SSH to 2222, a desktop reached by remote desktop uses 3389, and some apps use 8088), write it down: you leave out that decoy in steps 5 and 8.

---

## 3. Find out how your server logs SSH

sneechbot learns about failed SSH logins from the system log. Servers store it in one of two ways:

```bash
ls -l /var/log/auth.log
```

- **The file exists** (usual on Ubuntu): your SSH log is a **file**. Write down "auth.log: yes".
- **`No such file or directory`** (usual on Debian 12 and newer, and on minimal images): the log lives only in the **systemd journal**. Write down "auth.log: no". sneechbot reads the journal directly, so nothing needs installing; you'll set one option in step 8.

---

## 4. Get an AbuseIPDB API key

1. Go to [abuseipdb.com](https://www.abuseipdb.com/), sign up for a free account, and confirm your email address.
2. Open your account's API page, [abuseipdb.com/account/api](https://www.abuseipdb.com/account/api), and create a new API key. Name it something like `sneechbot`.
3. Copy the key and keep it somewhere safe for step 8. **Treat it like a password:** anyone with it can report addresses in your name.

A free account can make **1,000 reports and 1,000 lookups a day**. sneechbot stays under 950 of each by default. AbuseIPDB lists higher limits for other account types (for example 3,000 a day for webmasters); once sneechbot is installed, `sudo sneechbot verify report` shows your account's real limits.

---

## 5. Set up the firewall

A firewall blocks every connection you haven't explicitly allowed. In this step you also open sneechbot's decoy ports in it, because sneechbot can only catch port scanners that reach a decoy. What the firewall blocks shows up on sneechbot's dashboard, but is never reported: AbuseIPDB accepts only completed connections.

> **Don't lock yourself out.** Always allow your SSH port **before** turning a firewall on. Once it's on, open a **second** SSH session to check you can still log in, before you close the first.

### 5.1 Find out which firewall you have

Run these three checks:

```bash
sudo ufw status
```

```bash
sudo nft list ruleset
```

```bash
sudo iptables -S
```

Then pick your branch:

| What you see | Your situation | Follow |
|---|---|---|
| `ufw status` says **Status: active** | UFW is already on | [5.2](#52-ufw-recommended). Skip the "enable" step, but check the rest. |
| `ufw status` says **inactive**, or `ufw: command not found`, and the other two commands show no rules of their own (only lines like `-P INPUT ACCEPT`, or nothing) | No firewall yet | [5.2](#52-ufw-recommended): install and enable UFW |
| No UFW, but `nft` or `iptables` print real rules (lines with `accept`, `drop`, `REJECT`, `-A INPUT …`) | A plain nftables/iptables firewall, set up by you or by your provider's image | [5.3](#53-plain-nftables-or-iptables) |
| You don't want a firewall | Not recommended | [5.4](#54-no-firewall) |

> **Oracle Cloud users:** Oracle says *"Do not use Uncomplicated Firewall (UFW) to edit firewall rules on an Ubuntu image. Using UFW to edit rules might cause an instance not to boot."* Its images come with firewall rules that allow only SSH. Follow [5.3](#53-plain-nftables-or-iptables).

> **Cloud firewalls:** many providers also have a firewall in their web panel, such as AWS security groups, Oracle security lists, or the Hetzner and DigitalOcean cloud firewalls. If yours has one, open the decoy ports there too, or no attacker will ever reach them.

### 5.2 UFW (recommended)

**Install UFW** if `ufw status` said `command not found`. It's usually preinstalled on Ubuntu.

```bash
sudo apt install -y ufw
```

**Allow SSH.** Use your SSH port from step 2:

```bash
sudo ufw allow <ssh-port>/tcp
```

**Allow every other real service** you found in step 2, for example a website:

```bash
sudo ufw allow 80/tcp
```

```bash
sudo ufw allow 443/tcp
```

**Allow sneechbot's decoy ports**, so attackers can reach the honeypot. Leave out every port that a real service on your server uses (step 2):

```bash
sudo ufw allow 23,1433,2222,2323,3389,5555,8088/tcp comment 'sneechbot decoys'
```

> **Port 23 may bring you a warning from your hosting company.** [Shadowserver](https://shadowserver.org/hp-rewrite/0feb5406cedd9a8459768229924af060) looks for open telnet ports on the whole internet every day and tells network owners. It's only the decoy: nobody can log in there. If you'd rather not get such mails, leave out 23 here and in step 8.

**Turn on logging** so sneechbot can see what UFW blocks. `low` is enough:

```bash
sudo ufw logging low
```

**Turn the firewall on.** Answer `y` when it warns about SSH connections, since you already allowed SSH:

```bash
sudo ufw enable
```

**Check it.** You should see `Status: active`, `Logging: on (low)`, `Default: deny (incoming)`, and your allowed ports:

```bash
sudo ufw status verbose
```

Now **open a second SSH session** from your computer and make sure you can still log in.

**Check where UFW's log goes.** Ubuntu writes it to `/var/log/ufw.log` (through `rsyslog`), but the file only appears once something has been blocked. Wait a few minutes (the internet scans every server constantly), then:

```bash
ls -l /var/log/ufw.log
```

- **The file exists:** write down "ufw.log: yes".
- **It doesn't, and you had no `auth.log` in step 3 either:** your server has no `rsyslog`, so UFW's messages go to the journal. Write down "ufw.log: no". You'll set sneechbot to read the journal in step 8.

### 5.3 Plain nftables or iptables

Use this if your server already has its own nftables or iptables rules and you'd rather keep them. Two things are needed:
1. **The decoy ports must be allowed.**
2. **Dropped connection attempts must be logged** with a label of your choice. This guide uses `FW-DROP: `. The kernel then writes lines in the same format UFW uses, and sneechbot reads them.

This needs some care, because a mistake in firewall rules can lock you out. Keep a second SSH session open while you work.

**nftables.** Edit your rules file, usually `/etc/nftables.conf`. In the `input` chain, add the decoy ports to the accepted ports, and add the log rule as the **last** rule, just before the chain's drop policy takes effect:

```
tcp dport { 23, 1433, 2222, 2323, 3389, 5555, 8088 } accept
tcp flags & (syn | ack) == syn limit rate 30/minute log prefix "FW-DROP: "
```

Then load the file and check it:

```bash
sudo nft -c -f /etc/nftables.conf && sudo systemctl reload nftables
```

```bash
sudo nft list ruleset
```

**iptables.** Rules are checked from top to bottom, so both new rules must come **before** the final `REJECT` or `DROP`. Show the rules with their numbers:

```bash
sudo iptables -L INPUT --line-numbers
```

Say the final `REJECT` is rule number `<n>`. Insert the log rule at `<n>`, then the decoy ports above it:

```bash
sudo iptables -I INPUT <n> -p tcp --syn -m limit --limit 30/min -j LOG --log-prefix "FW-DROP: "
```

```bash
sudo iptables -I INPUT <n> -p tcp -m multiport --dports 23,1433,2222,2323,3389,5555,8088 -j ACCEPT
```

Save them so they survive a reboot. This needs the `iptables-persistent` package, which Oracle Cloud's Ubuntu images already have:

```bash
sudo apt install -y iptables-persistent
```

```bash
sudo netfilter-persistent save
```

**Check that blocked attempts are logged.** Wait a few minutes, then:

```bash
sudo journalctl -k --since "10 min ago" | grep FW-DROP | head
```

**Write down where kernel messages go.** If `/var/log/kern.log` exists (`ls -l /var/log/kern.log`), sneechbot can read that file. If it doesn't, sneechbot reads the journal. You'll set this in step 8.

### 5.4 No firewall

If you run no firewall, sneechbot's firewall source has nothing to read, so you'll switch it off in step 8. The SSH, fail2ban and honeypot sources still work, and the decoy ports are reachable without any extra step. A firewall is still strongly recommended.

---

## 6. Install fail2ban

fail2ban watches your SSH log and temporarily bans addresses that fail to log in too often, by adding a firewall rule. sneechbot then reads fail2ban's own log and includes the bans in its reports.

**Install it:**

```bash
sudo apt install -y fail2ban
```

**See what your distribution set up.** Debian and Ubuntu enable the SSH jail out of the box. On Ubuntu 24.04 and Debian 13, this file switches the `sshd` jail on, reads the systemd journal, and bans with nftables:

```bash
cat /etc/fail2ban/jail.d/defaults-debian.conf
```

**Write your own settings** in `jail.local`. Never edit `jail.conf`, which updates overwrite.

```bash
sudo nano /etc/fail2ban/jail.local
```

Paste this, then adjust the lines marked `<-`:

```ini
[DEFAULT]
# A ban lasts 1 hour; 5 failures within 10 minutes trigger it.
bantime  = 1h
findtime = 10m
maxretry = 5
# Never ban these. Add your home IP so you can't lock yourself out.  <-
ignoreip = 127.0.0.1/8 ::1 <your-home-ip>
# How bans are applied. Pick the line for your firewall from step 5:  <-
banaction = ufw
#banaction = nftables
#banaction = iptables-multiport

[sshd]
enabled = true
# Your SSH port from step 2. Leave "ssh" if it is 22.  <-
port = ssh
```

How to fill it in:
- **`<your-home-ip>`:** search "what is my IP" in a browser on your home computer. Remove the placeholder if you don't want to add one.
- **`banaction`:** use `ufw` if you followed 5.2, so bans show in `sudo ufw status`. Use `nftables` for nftables, and `iptables-multiport` for iptables. Without a firewall, keep `nftables`: fail2ban creates its own nftables table.
- **`port`:** set your SSH port number if it isn't 22, for example `port = 2200`.

**Don't** also enable fail2ban's own `abuseipdb` action. sneechbot already reports fail2ban's bans, and both would report the same addresses.

**Restart and check it.** `status` should list the `sshd` jail:

```bash
sudo systemctl restart fail2ban
```

```bash
sudo fail2ban-client status
```

```bash
sudo fail2ban-client status sshd
```

**If fail2ban won't start:** run `sudo journalctl -u fail2ban -n 30`. If it says it *can't find any log file for the sshd jail*, your server has no `auth.log` (step 3) and fail2ban isn't reading the journal. Add these two lines under `[sshd]` in `jail.local`, then restart fail2ban:

```ini
backend = systemd
journalmatch = _SYSTEMD_UNIT=ssh.service + _SYSTEMD_UNIT=sshd.service + _COMM=sshd + _COMM=sshd-session
```

fail2ban writes its own log to **`/var/log/fail2ban.log`**, which is where sneechbot reads the bans. Check it exists:

```bash
ls -l /var/log/fail2ban.log
```

---

## 7. Build and install sneechbot

### 7.1 Install Go

sneechbot is written in Go and needs **Go 1.26 or newer** to build. Distribution packages are usually older (Ubuntu 24.04 ships 1.22), so install the official release from go.dev. These commands pick the newest version and your server's processor type automatically:

```bash
GOVER=$(curl -fsSL 'https://go.dev/VERSION?m=text' | head -1)
```

```bash
ARCH=$(dpkg --print-architecture)
```

```bash
curl -fsSLO "https://go.dev/dl/${GOVER}.linux-${ARCH}.tar.gz"
```

```bash
sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf "${GOVER}.linux-${ARCH}.tar.gz"
```

Add Go to your command path, then check it. `go version` should print `go1.26` or newer:

```bash
echo 'export PATH=$PATH:/usr/local/go/bin' >> ~/.profile && . ~/.profile
```

```bash
go version
```

### 7.2 Download the code

```bash
git clone https://github.com/moyaicloud/sneechbot.git ~/sneechbot
```

```bash
cd ~/sneechbot
```

### 7.3 Build and install

**Build it as your normal user, not with `sudo`**, because `sudo` doesn't see Go:

```bash
make build
```

If Docker is installed and you'd rather not install Go, `make binary-via-docker` builds the same program inside Docker instead.

**Install it.** This copies the program to `/usr/local/bin/sneechbot`, creates a `sneechbot` system user, installs the systemd service, and creates `/etc/sneechbot/config.yml` and `/etc/sneechbot/sneechbot.env`:

```bash
sudo make install
```

The service runs as the unprivileged `sneechbot` user, inside a locked-down sandbox, limited to 256 MB of memory and half a CPU. It can read the logs through the `adm` group, and the journal through the `systemd-journal` group.

---

## 8. Configure sneechbot

Two files hold the settings:
- **`/etc/sneechbot/sneechbot.env`:** secrets (the API key, a dashboard password). Only root can read it.
- **`/etc/sneechbot/config.yml`:** everything else. Every option is explained in its comments and in [configuration.md](configuration.md).

### 8.1 The API key

```bash
sudo nano /etc/sneechbot/sneechbot.env
```

Put your key from step 4 after the `=`, with no spaces or quotes, then save and quit:

```
ABUSEIPDB_API_KEY=<your-api-key>
```

### 8.2 The settings

```bash
sudo nano /etc/sneechbot/config.yml
```

> **YAML rules:** indentation matters and must use **spaces, never tabs**. Keep each line at the same indentation as the line it replaces.

Go through these, using your notes:

**a) Keep `dry_run: true` for now.** In a dry run, sneechbot detects and records everything but sends nothing; you'll switch it off in step 12.

**b) Never report yourself.** sneechbot already trusts every address that logs in successfully over SSH (or to your mail server), so mistyping your own password a few times never gets you reported. Still, under `ignore`, add your home IP, office or VPN ranges, and any monitoring service that connects to your server:

```yaml
ignore:
  - <your-home-ip>
```

**c) Keep private names out of reports.** sneechbot already hides your server's hostname and its network addresses. If `ip -br addr` doesn't show the public IP you use to reach the server (as on AWS, Google Cloud, Azure and Oracle, which put servers behind NAT), add the public IP, plus any domain names, under `abuseipdb.redact`:

```yaml
  redact:
    - <your-public-ip>
    - example.com
```

**d) SSH: file or journal,** from step 3:
- **auth.log: yes:** leave it as it is (`mode: file`).
- **auth.log: no:** under `sources:` → `ssh:`, change `mode: file` to `mode: journald`.

**e) Firewall,** from step 5. These settings are under `sources:` → `ufw:`:

| Your setup | What to set under `ufw:` |
|---|---|
| UFW, and `ufw.log: yes` | Nothing: the defaults read `/var/log/ufw.log`. |
| UFW, and `ufw.log: no` | `mode: journald` |
| nftables/iptables, and `/var/log/kern.log` exists | `path: /var/log/kern.log`, and `log_prefixes: ["[UFW BLOCK]", "FW-DROP:"]` |
| nftables/iptables, no `kern.log` | `mode: journald`, and `log_prefixes: ["[UFW BLOCK]", "FW-DROP:"]` |
| No firewall | `enabled: false` |

**f) fail2ban:** if you installed it in step 6, leave `fail2ban:` as it is. Otherwise set `enabled: false` under it.

**g) Decoy ports:** if a real service on your server uses one of the decoy ports (step 2), delete that entry under `honeypot:` → `ports:`. An entry starts at its `- port:` line and ends before the next one. Otherwise the decoy can take the port before the real service starts.

**h) Your website,** if the server runs nginx or Apache. Skip this if it doesn't. sneechbot then reports exploit attempts (such as Log4Shell or injected commands) and bots probing for files like `/.env` or `/.git/config`. Ordinary 404s, old links and odd searches don't count. Find your access logs:

```bash
ls -l /var/log/nginx/ /var/log/apache2/
```

Under `sources:` → `webserver:`, set `enabled: true`, and set `paths` to your access logs:

| Your web server | `paths:` |
|---|---|
| nginx, one `access.log` | `[/var/log/nginx/access.log]` (the default) |
| Apache, one `access.log` | `[/var/log/apache2/access.log]` |
| One log per site, such as `example.com.access.log` | a pattern: `[/var/log/nginx/*access.log]` |

With a pattern, sneechbot also picks up the log of a site you add later, within a minute. It reads the default log format of both servers (`combined`). A custom `log_format` must start the same way: address, two fields, `[time]`, `"request"`, status.

- **If the site is behind Cloudflare** (an orange cloud in Cloudflare's DNS settings, or a Cloudflare Tunnel), the log shows Cloudflare's addresses or `127.0.0.1` instead of your visitors'. sneechbot skips those requests and says so on the dashboard. Make your web server log the real addresses with nginx's `real_ip` or Apache's `mod_remoteip`, as in Cloudflare's guide [Restoring original visitor IPs](https://developers.cloudflare.com/support/troubleshooting/restoring-visitor-ips/restoring-original-visitor-ips/). Through a Cloudflare Tunnel, trust `127.0.0.1` instead of Cloudflare's ranges.
- **If your site uses a path sneechbot considers sensitive**, such as `/wp-login.php` on WordPress or `/phpmyadmin`, and your visitors can get errors there, add it under `ignore_paths:`, for example `ignore_paths: [/wp-login.php]`.

**i) Your mail server,** if the server runs Postfix or Dovecot to receive mail. Skip this if it doesn't. sneechbot then reports password guessing on SMTP, IMAP and POP3, and trusts addresses whose users log in. Check where the mail log is:

```bash
ls -l /var/log/mail.log
```

Under `sources:` → `mail:`, set `enabled: true`. If the file doesn't exist, also change `mode: file` to `mode: journald`.

Save and quit.

### 8.3 Check the configuration

`verify` checks the settings and that your API key works. It uses one lookup. With `report` added, it also checks that the key may report. It does that by sending one report for `127.0.0.2`, the test address AbuseIPDB provides; AbuseIPDB answers with a simulated limit, so nothing is published. It also prints your account's real daily limits.

```bash
sudo sneechbot verify report
```

You should see `config: OK`, `api: key accepted`, `report: OK, the key can report…` and your quotas. If `config` shows an error, it names the setting and the problem: fix it with `nano` and run `verify` again.

---

## 9. Start it and check it

**Start sneechbot,** and have it start again after every reboot:

```bash
sudo systemctl enable --now sneechbot
```

**Check it's running.** Look for `active (running)`:

```bash
systemctl status sneechbot
```

**Read its log.** Press **Ctrl+C** to stop following:

```bash
sudo journalctl -u sneechbot -f
```

A healthy start looks like this:
- `honeypot listening` once for each decoy port;
- `sneechbot started` with `mode="dry run (nothing is sent to AbuseIPDB)"`;
- `dashboard listening` with `addr=http://127.0.0.1:8080`.

An `ERROR` or `WARN` line says what's wrong. [troubleshooting.md](troubleshooting.md) lists the usual ones.

---

## 10. Open the dashboard

The dashboard listens only on the server itself (`127.0.0.1:8080`), so nobody on the internet can open it. To view it from your own computer, use an **SSH tunnel**. It forwards a port on your computer to the server, through your SSH login.

**On your own computer**, in a new terminal (on Windows: PowerShell):

```bash
ssh -L 8080:127.0.0.1:8080 <user>@<your-server-ip>
```

Keep that window open, then open **http://127.0.0.1:8080** in your browser.

**Check the Sources panel** on the overview page. Every source should be **OK**:
- `ssh`, `fail2ban`, `ufw`;
- `web` and `mail`, if you turned them on;
- the honeypot, plus each decoy port, such as `honeypot:2222` and `honeypot:8088`.

If one is **Down**, its message says why. The most common one is *"the firewall blocks this port"*: open that decoy port in your firewall (step 5).

Events arrive within minutes to hours, depending on how busy your server is.

**Check Recent successful logins** on the overview. It lists every address that logged in over SSH or to your mail server, and that sneechbot therefore trusts. Your own address should be there, from the SSH session you're using. **An address you don't recognise means someone else logged in.**

**A red "Possible break-in" warning** means an address logged in with a password right after it behaved like an attacker. Press **That was me** if it was you. If not, press **Not me** and follow the steps on the address's page, which are also in [troubleshooting.md](troubleshooting.md#someone-broke-in).

**The dashboard has buttons for fixing things** without editing the config:
- on an address's page, **Never report this address** (with an optional note) ignores it from then on, and **Stop ignoring this address** undoes that;
- in the queue, **Send now** reports an address without waiting for it to go quiet, and **Cancel** drops its report;
- the **Allowlist** page lists the trusted and ignored addresses, each with a **Remove** button, and can add an address by hand.

These buttons are turned off when the dashboard is reachable from the internet without a login.

**To open the dashboard from anywhere,** without an SSH tunnel, publish it through a Cloudflare Tunnel behind a login: see [cloudflare-tunnel.md](cloudflare-tunnel.md).

---

## 11. Get alerts on your phone

This step is optional, but worth it: sneechbot then writes to you when an attacker may have got in, when something stops working, and once a day with a short summary. Without it, you only find out when you open the dashboard.

Pick **one** of these. ntfy is the quickest if you use neither Discord nor Telegram.

<details>
<summary><b>Discord</b></summary>

1. On your computer, open Discord and choose a channel that only you can read. (A server of your own is free: the **+** on the left.)
2. Point at the channel, click its **gear** (*Edit Channel*), then **Integrations** → **Webhooks** → **New Webhook**.
3. Click the new webhook, then **Copy Webhook URL**.
4. On the server, open the env file:

   ```bash
   sudo nano /etc/sneechbot/sneechbot.env
   ```

   Add this line at the end, with the address you copied. Then save and quit:

   ```
   SNEECHBOT_DISCORD_WEBHOOK=<the-copied-url>
   ```

</details>

<details>
<summary><b>Telegram</b></summary>

1. In Telegram, search for **@BotFather** (with the blue check mark) and open a chat with it. Send `/newbot`, then answer its two questions: any name, and a username that ends in `bot`.
2. BotFather answers with a **token** such as `123456789:AAF…`. On the server, open the env file:

   ```bash
   sudo nano /etc/sneechbot/sneechbot.env
   ```

   Add this line at the end, with your token. Then save and quit:

   ```
   SNEECHBOT_TELEGRAM_TOKEN=<your-token>
   ```

3. In Telegram, open your new bot (BotFather's message links to it) and press **Start**. A bot can't write to you before that.
4. Find your chat ID. This lists everyone who wrote to your bot:

   ```bash
   sudo sneechbot verify notify
   ```

5. Open the env file again and add your chat ID as well:

   ```
   SNEECHBOT_TELEGRAM_CHAT=<your-chat-id>
   ```

To get the messages in a group, add the bot to it and write `/start@<your-bot>` there. Step 4 then lists the group too. Its ID starts with a minus sign, which belongs to it.

</details>

<details>
<summary><b>ntfy</b> (an app for Android and iPhone, no account needed)</summary>

1. Install the **ntfy** app from the [Play Store](https://play.google.com/store/apps/details?id=io.heckel.ntfy) or the [App Store](https://apps.apple.com/us/app/ntfy/id1625396347).
2. Messages go to a *topic*. **Anyone who knows its name can read your alerts,** so it has to be impossible to guess. This makes one up:

   ```bash
   echo "sneechbot-$(tr -dc a-z0-9 </dev/urandom | head -c 20)"
   ```

3. In the app, tap **+**, enter that name, and subscribe.
4. On the server, open the env file:

   ```bash
   sudo nano /etc/sneechbot/sneechbot.env
   ```

   Add this line at the end, with the name of your topic. Then save and quit:

   ```
   SNEECHBOT_NTFY_URL=https://ntfy.sh/<your-topic>
   ```

If you run an ntfy server of your own, use its address instead of `https://ntfy.sh`. If the topic needs a login, create an access token and add it as `SNEECHBOT_NTFY_TOKEN=<your-token>`.

</details>

**Send yourself a test message:**

```bash
sudo sneechbot verify notify
```

If nothing arrives, it says why; [troubleshooting.md](troubleshooting.md#alerts-dont-arrive) has the fixes. Once it works, restart sneechbot so that it uses the new settings:

```bash
sudo systemctl restart sneechbot
```

The daily summary comes at 08:00 in your server's time zone, which is often UTC. `verify notify` shows the server's time. To choose another time, or other messages, change the `notify:` section of `/etc/sneechbot/config.yml` (if it has none, add one), and restart sneechbot. For example:

```yaml
notify:
  summary_time: "19:30"
  new_login: true        # also tell me when a new address logs in
```

[Configuration](configuration.md#alerts) lists all settings.

---

## 12. Dry run first, then go live

**Leave it in dry run for a day or two,** and look at what it would report:
- **The overview's queue** shows addresses waiting to be reported. A report waits until the address has been quiet for 6 hours, or at most 24 hours from its first activity.
- **Reported IPs** lists finished dry-run reports. Click one to see the **exact comment** that would be sent to AbuseIPDB.
- **Check the reports look right:** nothing of yours is in them, no address you know, no private names. An address that shouldn't be reported: open its page and click **Never report this address**. Private names in a report: add them under `redact`, then run `sudo systemctl restart sneechbot`.

**Go live** when you're happy. Open the config:

```bash
sudo nano /etc/sneechbot/config.yml
```

Change `dry_run: true` to `dry_run: false` under `abuseipdb:`, then restart:

```bash
sudo systemctl restart sneechbot
```

The dashboard's "Dry run" label disappears, and reports start going to AbuseIPDB. Each one links to the address's AbuseIPDB page.

**If your account allows more than 1,000 reports a day** (shown by `sudo sneechbot verify report`), you can raise `max_reports_per_day` and `max_checks_per_day` in the config. sneechbot never goes past your account's real limit either way.

---

## 13. Everyday tasks

**See what it's doing:**

```bash
sudo journalctl -u sneechbot -n 50
```

**Restart it** after changing the config:

```bash
sudo systemctl restart sneechbot
```

**Look up any address on AbuseIPDB.** This uses one lookup:

```bash
sudo sneechbot check <ip-address>
```

**Update to a newer version.** `make install` keeps your config, your env file and the database, and restarts the running bot:

```bash
cd ~/sneechbot && git pull
```

```bash
make build
```

```bash
sudo make install
```

**Back up the database.** It holds the event and report history. Stop the bot, copy the file, then start it again:

```bash
sudo systemctl stop sneechbot && sudo cp /var/lib/sneechbot/sneechbot.db ~/sneechbot-backup.db && sudo systemctl start sneechbot
```

**Uninstall:**

```bash
sudo systemctl disable --now sneechbot
```

```bash
sudo rm -f /usr/local/bin/sneechbot /etc/systemd/system/sneechbot.service && sudo systemctl daemon-reload
```

To also delete its settings and history, remove `/etc/sneechbot` and `/var/lib/sneechbot`:

```bash
sudo rm -rf /etc/sneechbot /var/lib/sneechbot
```

```bash
sudo userdel sneechbot
```

---

## Appendix A: Docker instead of systemd

If Docker is already on your server, you can run sneechbot in a container instead of steps 7–9.

**The differences:**
- **No Go or `make install` needed:** Docker builds the program.
- **The container can only read log files,** not the systemd journal. It needs `/var/log/auth.log` (and `/var/log/ufw.log` or `kern.log` for the firewall). If step 3 or 5 found no such files, install `rsyslog`, which creates them:
  ```bash
  sudo apt install -y rsyslog
  ```
- **The container uses host networking.** The honeypot then sees attackers' real addresses, UFW's rules apply as normal, and the dashboard is on the server's `127.0.0.1:8080`. Don't change it to published ports (`ports:`): Docker's own firewall rules bypass UFW for those.
- **`/var/log` is mounted read-only, as a whole folder.** Mounting single files would break when logs are rotated.
- **`/etc/localtime` is mounted too,** so that sneechbot reads the times in your logs in your server's time zone.

**Install Docker** using Docker's official instructions for [Ubuntu](https://docs.docker.com/engine/install/ubuntu/) or [Debian](https://docs.docker.com/engine/install/debian/), including the Compose plugin.

**Set it up:**

```bash
git clone https://github.com/moyaicloud/sneechbot.git ~/sneechbot && cd ~/sneechbot
```

```bash
cp config.example.yml config.yml && cp .env.example .env
```

1. Put your key in `.env` (`nano .env`).
2. Make the step 8.2 changes in `config.yml` (`nano config.yml`), except `mode: journald`, which a container can't use.

**Start it and check it:**

```bash
docker compose up -d --build
```

```bash
docker compose logs -f
```

```bash
docker compose exec sneechbot sneechbot verify report
```

**Two more notes:**
- **Reading logs:** the container reads logs through group 4 (`adm`). That's right on Debian and Ubuntu; check with `stat -c '%g %n' /var/log/auth.log`.
- **Updating:** run `git pull` and then `docker compose up -d --build`. Your `config.yml`, `.env` and data are kept.

---

## Appendix B: Other Linux distributions

The guide was written for Ubuntu and Debian. On Rocky Linux, AlmaLinux, RHEL or Fedora, the main differences are below. These haven't been tested.

| Topic | Difference |
|---|---|
| Packages | `sudo dnf install -y git make curl`. fail2ban comes from EPEL (`sudo dnf install -y epel-release && sudo dnf install -y fail2ban`). |
| Go | Set `ARCH` by hand: `amd64` for `x86_64`, `arm64` for `aarch64` (see `uname -m`). |
| SSH log | `/var/log/secure`, readable only by root. Use `mode: journald` under `ssh:`. |
| Firewall | These systems use `firewalld`, not UFW. It can log denied packets (`sudo firewall-cmd --set-log-denied=all`). Find the prefix it writes with `sudo journalctl -k \| grep -i reject \| tail`, add it to `log_prefixes`, and use `mode: journald`. |
| `make install` | It uses `useradd` and systemd and works the same way. The unit's `adm` group may not exist: if the service fails with a group error, remove `adm` from `SupplementaryGroups=` in `/etc/systemd/system/sneechbot.service`, then run `sudo systemctl daemon-reload`. |

---

**Something not working?** See [troubleshooting.md](troubleshooting.md). For what every setting does, see [configuration.md](configuration.md); for what sneechbot does internally, see [how-it-works.md](how-it-works.md).
