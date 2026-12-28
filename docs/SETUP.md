# Setting up sneechbot on a fresh server

This guide takes you from a brand-new Linux server to a running sneechbot. No previous experience is assumed: every command is explained, and where servers differ, you check your own and follow the matching part.

By the end you will have:
- a firewall that blocks everything you don't use;
- fail2ban banning SSH brute-forcers;
- sneechbot watching your server, reporting attackers to AbuseIPDB, and writing to you when something needs you;
- its dashboard, opened safely from your own computer.

It takes about 20–30 minutes.

> **Is your server set up already,** with a firewall and fail2ban? Then [get a key](#3-get-an-abuseipdb-api-key) and go straight to [step 6](#6-install-sneechbot), where one command does the rest.
>
> **Do you have an older sneechbot?** See [Updating an older install](#updating-an-older-install).

**Contents**

- [How to read this guide](#how-to-read-this-guide)
- [1. What you need](#1-what-you-need)
- [2. Log in and prepare the server](#2-log-in-and-prepare-the-server)
- [3. Get an AbuseIPDB API key](#3-get-an-abuseipdb-api-key)
- [4. Set up the firewall](#4-set-up-the-firewall)
- [5. Install fail2ban](#5-install-fail2ban)
- [6. Install sneechbot](#6-install-sneechbot)
- [7. Open the dashboard](#7-open-the-dashboard)
- [8. Dry run first, then go live](#8-dry-run-first-then-go-live)
- [9. Everyday tasks](#9-everyday-tasks)
- [Updating an older install](#updating-an-older-install)
- [Appendix A: Docker instead of systemd](#appendix-a-docker-instead-of-systemd)
- [Appendix B: Other Linux distributions](#appendix-b-other-linux-distributions)
- [Appendix C: Build it from source](#appendix-c-build-it-from-source)
- [Appendix D: Change settings by hand](#appendix-d-change-settings-by-hand)

---

## How to read this guide

- **Run commands on the server** (in your SSH session) unless the guide says "on your own computer". Copy one command block at a time.
- **Replace anything in `<angle brackets>`** with your own value, without the brackets. For example, `<your-server-ip>` becomes `203.0.113.10`.
- **`sudo`** runs a command as the administrator (root) and may ask for your password. If you are logged in as `root`, you can leave `sudo` out. On Debian, `sudo` may not be installed at all if you log in as root: either leave it out, or install it with `apt install -y sudo`.
- **Editing files:** the guide uses `nano`, a simple text editor. Inside it, use the arrow keys to move, then save with **Ctrl+O** followed by **Enter**, and quit with **Ctrl+X**.
- **Write down two things** as you go: your SSH port (step 2) and which firewall you have (step 4). Step 5 needs both.

---

## 1. What you need

- **A Linux server** (a VPS or a machine at home), running **Ubuntu 22.04, 24.04 or 26.04**, or **Debian 12 or 13**. Other distributions are covered briefly in [Appendix B](#appendix-b-other-linux-distributions). 1 GB of RAM is plenty: sneechbot uses about 20–40 MB.
- **SSH access** to it, as `root` or as a user that can use `sudo`.
- **An AbuseIPDB account.** Step 3 creates one if you don't have it.
- **Optional:** a domain on Cloudflare, only if you later want to open the dashboard through a Cloudflare Tunnel.

---

## 2. Log in and prepare the server

**On your own computer**, open a terminal (on Windows: PowerShell) and connect:

```bash
ssh <user>@<your-server-ip>
```

Use `root` as the user if your provider gave you root access, otherwise the user name they gave you.

**Update the system and install the basic tools:** `curl` downloads files, and `nano` edits them.

```bash
sudo apt update && sudo apt upgrade -y
```

```bash
sudo apt install -y curl ca-certificates nano
```

**Find out which port SSH uses,** and what else listens on the network. You need this so that the firewall doesn't lock you out.

```bash
sudo ss -tlnp
```

Look at the `Local Address:Port` column:
- The line whose process is `sshd` (or `systemd` on newer Ubuntu versions, where SSH is socket-activated) shows your SSH port, usually **22**. Write it down.
- Note any other ports you see on `0.0.0.0` or `*`, such as 80 and 443 for a website. You will keep those open in the firewall.

---

## 3. Get an AbuseIPDB API key

1. Go to [abuseipdb.com](https://www.abuseipdb.com/), sign up for a free account, and confirm your email address.
2. Open your account's API page, [abuseipdb.com/account/api](https://www.abuseipdb.com/account/api), and create a new API key. Name it something like `sneechbot`.
3. Copy the key and keep it somewhere safe for step 6. **Treat it like a password:** anyone with it can report addresses in your name.

A free account can make **1,000 reports and 1,000 lookups a day**. sneechbot stays under 950 of each by default. AbuseIPDB lists higher limits for other account types, for example 3,000 a day for webmasters.

---

## 4. Set up the firewall

A firewall blocks every connection you haven't explicitly allowed. What it blocks shows up on sneechbot's dashboard, but is never reported: AbuseIPDB accepts only completed connections.

> **Don't lock yourself out.** Always allow your SSH port **before** turning a firewall on. Once it's on, open a **second** SSH session to check you can still log in, before you close the first.

### 4.1 Find out which firewall you have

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

Then pick your branch, and write down which one it is:

| What you see | Your situation | Follow |
|---|---|---|
| `ufw status` says **Status: active** | UFW is already on | [4.2](#42-ufw-recommended). Skip the "enable" step, but check the rest. |
| `ufw status` says **inactive**, or `ufw: command not found`, and the other two commands show no rules of their own (only lines like `-P INPUT ACCEPT`, or nothing) | No firewall yet | [4.2](#42-ufw-recommended): install and enable UFW |
| No UFW, but `nft` or `iptables` print real rules (lines with `accept`, `drop`, `REJECT`, `-A INPUT …`) | A plain nftables/iptables firewall, set up by you or by your provider's image | [4.3](#43-plain-nftables-or-iptables) |
| You don't want a firewall | Not recommended, but sneechbot works without one | Go on with [step 5](#5-install-fail2ban) |

> **Oracle Cloud users:** Oracle says *"Do not use Uncomplicated Firewall (UFW) to edit firewall rules on an Ubuntu image. Using UFW to edit rules might cause an instance not to boot."* Its images come with firewall rules that allow only SSH. Follow [4.3](#43-plain-nftables-or-iptables).

> **Your hosting company's firewall:** many providers also have a firewall in their web panel, such as AWS security groups, Oracle security lists, or the Hetzner and DigitalOcean cloud firewalls. If yours has one, open sneechbot's decoy ports there: **23, 1433, 2222, 2323, 3389, 5555 and 8088** (TCP). Otherwise no attacker ever reaches them. Leave out a port that a real program on your server uses.

### 4.2 UFW (recommended)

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

**Turn the firewall on.** Answer `y` when it warns about SSH connections, since you already allowed SSH:

```bash
sudo ufw enable
```

**Check it.** You should see `Status: active`, `Default: deny (incoming)`, and your allowed ports:

```bash
sudo ufw status verbose
```

Now **open a second SSH session** from your computer and make sure you can still log in.

sneechbot's decoy ports come later: the installation in step 6 offers to open them.

### 4.3 Plain nftables or iptables

Use this if your server already has its own nftables or iptables rules and you'd rather keep them. Two things are needed:
1. **The decoy ports must be allowed.** Leave out those that a real program on your server uses (step 2).
2. **Dropped connection attempts must be logged** with a label of your choice. This guide uses `FW-DROP: `. The kernel then writes lines in the same format UFW uses. sneechbot's setup finds the label by itself, as long as it contains a word like *drop*, *block*, *deny* or *reject*.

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

---

## 5. Install fail2ban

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
# How bans are applied. Pick the line for your firewall from step 4:  <-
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
- **`banaction`:** use `ufw` if you followed 4.2, so bans show in `sudo ufw status`. Use `nftables` for nftables, and `iptables-multiport` for iptables. Without a firewall, keep `nftables`: fail2ban creates its own nftables table.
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

**If fail2ban won't start:** run `sudo journalctl -u fail2ban -n 30`. If it says it *can't find any log file for the sshd jail*, your server has no `/var/log/auth.log`, and fail2ban isn't reading the journal. Add these two lines under `[sshd]` in `jail.local`, then restart fail2ban:

```ini
backend = systemd
journalmatch = _SYSTEMD_UNIT=ssh.service + _SYSTEMD_UNIT=sshd.service + _COMM=sshd + _COMM=sshd-session
```

fail2ban writes its own log to **`/var/log/fail2ban.log`**, which is where sneechbot reads the bans. Check it exists:

```bash
ls -l /var/log/fail2ban.log
```

---

## 6. Install sneechbot

One command downloads sneechbot, asks you a few questions, and starts it as a service:

```bash
curl -fsSL https://github.com/moyaicloud/sneechbot/releases/latest/download/install.sh | sudo sh
```

<details>
<summary>You'd rather read the script before you run it?</summary>

It's short: it downloads the program for your server, checks that the download is complete and unchanged, and starts the program's own setup. Download it, read it (quit with **q**), then run it:

```bash
curl -fsSLO https://github.com/moyaicloud/sneechbot/releases/latest/download/install.sh
```

```bash
less install.sh
```

```bash
sudo sh install.sh
```

</details>

**First, it shows what it found** on your server. For example:

```
On this server:
  SSH logins    /var/log/auth.log
  fail2ban      /var/log/fail2ban.log
  firewall      UFW, /var/log/ufw.log
  website       /var/log/nginx/*access.log
  mail server   none
  decoy ports   23, 1433, 2222, 2323, 5555, 8088 (not 3389: in use)
  dashboard     port 8080, open only to this server itself
  your address  203.0.113.7, never reported
```

**Decoy ports** look open, but there's nothing behind them. Nobody has a reason to connect to them, so an address that tries several is looking for a way in. Ports that a real program uses are left out.

**Then it asks.** Nothing on your server changes before the last answer, so you can stop with **Ctrl+C** at any time and start over.

| It asks about | What to do |
|---|---|
| **Your AbuseIPDB key** | Paste the key from step 3 and press Enter. It stays invisible while you paste. sneechbot tries it at once. |
| **This server's public address** | You see this only if the server doesn't know its own address, as at AWS, Google Cloud, Azure and Oracle. Enter the address you use with `ssh`. sneechbot keeps it out of its reports. |
| **Dry run** | Press Enter. Nothing is sent to AbuseIPDB until you turn this off in step 8. |
| **Alerts** | Choose how sneechbot writes to you when someone may have broken in, when something stops working, and once a day with a summary. ntfy is the quickest if you use neither Telegram nor Discord. The setup explains every step and sends a test message. |
| **Decoy ports** | Press Enter to open them in UFW. For another firewall, it shows you the commands. |

**At the end, it shows how every part is doing.** Each line should say `OK`:

```
sneechbot is running.
  fail2ban        OK    following /var/log/fail2ban.log
  honeypot        OK
  honeypot:1433   OK    listening on :1433
  …
  ssh             OK    following /var/log/auth.log
  ufw             OK    following /var/log/ufw.log
```

If one says `Down`, its message says why, and [troubleshooting.md](troubleshooting.md#a-source-is-down) has the fixes.

**What is on your server now:**

| Where | What |
|---|---|
| `/usr/local/bin/sneechbot` | The program. |
| `/etc/sneechbot/config.yml` | Your settings. The file is short: whatever isn't in it has its default. |
| `/etc/sneechbot/sneechbot.env` | Your secrets: the API key and the access to your chat service. Only root can read it. |
| `/var/lib/sneechbot/` | The history: events, reports and logins. |
| the service `sneechbot` | Starts sneechbot after every reboot. It runs as a user of its own, which can read logs but can't change anything outside `/var/lib/sneechbot`, and gets at most 256 MB of memory and half a processor. |

**See your account's daily limits:**

```bash
sudo sneechbot verify report
```

This also checks once more that your key may report. It sends one report for `127.0.0.2`, the test address AbuseIPDB provides; AbuseIPDB answers with a simulated limit, so nothing is published.

---

## 7. Open the dashboard

The dashboard is open only to the server itself, so nobody on the internet can see it. To view it on your own computer, use an **SSH tunnel**. It forwards a port on your computer to the server, through your SSH login.

**On your own computer**, open a new terminal (on Windows: PowerShell) and run the command that the installation showed at the end. It looks like this:

```bash
ssh -L 8080:127.0.0.1:8080 <user>@<your-server-ip>
```

Leave that window open, and go to **http://127.0.0.1:8080** in your browser.

**Check the Sources panel** on the overview page. Every source should be **OK**. If one is **Down**, its message says why. The most common one is *"the firewall blocks this port"*: open that decoy port in your firewall, for example with `sudo ufw allow 2222/tcp`.

Events arrive within minutes to hours, depending on how busy your server is.

**Check Recent successful logins** on the overview. It lists every address that logged in over SSH or to your mail server, and that sneechbot therefore trusts. (Addresses under `ignore:` in your settings aren't listed, such as the one you installed sneechbot from.) **An address you don't recognise means someone else logged in.**

**A red "Possible break-in" warning** means an address logged in with a password right after it behaved like an attacker. Press **That was me** if it was you. If not, press **Not me** and follow the steps on the address's page, which are also in [troubleshooting.md](troubleshooting.md#someone-broke-in).

**The dashboard has buttons for fixing things** without editing the config:
- on an address's page, **Never report this address** (with an optional note) ignores it from then on, and **Stop ignoring this address** undoes that;
- in the queue, **Send now** reports an address without waiting for it to go quiet, and **Cancel** drops its report;
- the **Allowlist** page lists the trusted and ignored addresses, each with a **Remove** button, and can add an address by hand.

These buttons are turned off when the dashboard is reachable from the internet without a login.

**To open the dashboard from anywhere,** without an SSH tunnel, publish it through a Cloudflare Tunnel behind a login: see [cloudflare-tunnel.md](cloudflare-tunnel.md).

---

## 8. Dry run first, then go live

**Leave it in dry run for a day or two,** and look at what it would report:
- **The overview's queue** shows addresses waiting to be reported. A report waits until the address has been quiet for 6 hours, or at most 24 hours from its first activity.
- **Reported IPs** lists finished dry-run reports. Click one to see the **exact comment** that would be sent to AbuseIPDB.
- **Check the reports look right:** nothing of yours is in them, no address you know, no private names. An address that shouldn't be reported: open its page and click **Never report this address**. Private names in a report: add them under `redact` ([how](#the-usual-changes)), then run `sudo systemctl restart sneechbot`.

**Go live** when you're happy. Open the config:

```bash
sudo nano /etc/sneechbot/config.yml
```

Change `dry_run: true` to `dry_run: false` under `abuseipdb:`, then restart:

```bash
sudo systemctl restart sneechbot
```

The dashboard's "Dry run" label disappears, and reports start going to AbuseIPDB. Each one links to the address's AbuseIPDB page.

**If your account allows more than 1,000 reports a day** (shown by `sudo sneechbot verify report`), you can raise sneechbot's own limits: add `max_reports_per_day` and `max_checks_per_day` under `abuseipdb:`. sneechbot never goes past your account's real limit either way.

---

## 9. Everyday tasks

**See what it's doing:**

```bash
sudo journalctl -u sneechbot -n 50
```

**Look up any address on AbuseIPDB.** This uses one lookup:

```bash
sudo sneechbot check <ip-address>
```

**Update to a newer version.** Run the [install command](#6-install-sneechbot) again. It keeps your settings and your history, restarts sneechbot, and tells you if your settings keep you from getting something new.

**Add the API key or alerts later.** This asks for whatever is missing:

```bash
sudo sneechbot setup
```

**Change a setting.** Open the file, change it, save, and restart. [Appendix D](#appendix-d-change-settings-by-hand) shows the usual changes, and [configuration.md](configuration.md) explains every setting.

```bash
sudo nano /etc/sneechbot/config.yml
```

```bash
sudo systemctl restart sneechbot
```

**Let the setup look at the server again,** for example after you installed fail2ban, a website or a mail server. This puts your old settings aside and asks everything again. Your API key, your alerts and the history stay. If you're live already, answer `n` when it offers a dry run:

```bash
sudo systemctl stop sneechbot
```

```bash
sudo mv /etc/sneechbot/config.yml ~/sneechbot-config-old.yml
```

```bash
sudo sneechbot setup
```

**Back up the history.** Stop sneechbot, copy the database, then start it again:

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

If you use UFW, close the decoy ports again. The first command shows which ones are open, and the second closes them; use the same list of ports:

```bash
sudo ufw status | grep decoys
```

```bash
sudo ufw delete allow 23,1433,2222,2323,3389,5555,8088/tcp
```

To also delete its settings and history:

```bash
sudo rm -rf /etc/sneechbot /var/lib/sneechbot
```

```bash
sudo userdel sneechbot
```

---

## Updating an older install

**This is for you if you installed sneechbot before there was an install command,** with `make install` or Docker. Everything you have is kept: settings, history and queued reports.

**With systemd,** run the [install command](#6-install-sneechbot). It updates the program, restarts it, and shows notes about the points below. **With Docker,** run this in the project folder, then change `config.yml` as described below:

```bash
git pull && docker compose build --pull && docker compose up -d
```

What to look at:

1. **Do you want to report?** A `config.yml` without a `dry_run` line used to report for real. Now it means a dry run. To report, this has to be in the file:

   ```yaml
   abuseipdb:
     dry_run: false
   ```

2. **Three new decoys:** ports 23 (telnet), 1433 (SQL Server) and 3389 (Windows remote desktop). You don't get them automatically, because your `config.yml` has a list of its own. Under `honeypot:`, delete the line `ports:` and all entries below it, up to the comment `# When to report an address`. From then on, you also get the decoys that later versions add. If a real program uses one of the ports, leave it out with a line in the same place:

   ```yaml
       skip_ports: [3389]
   ```

   Then open the new ports in the firewall. `sudo sneechbot setup` does it for UFW. Or run this, without the ports you left out:

   ```bash
   sudo ufw allow 23,1433,2222,2323,3389,5555,8088/tcp comment 'sneechbot decoys'
   ```

3. **What your firewall blocks isn't reported any more,** because AbuseIPDB accepts only completed connections. The dashboard still shows it. You can delete `min_ports`, `window` and `categories` under `ufw:`; they do nothing now.

4. **Alerts are new.** `sudo sneechbot setup` offers to set them up. For Docker, see [Appendix D](#alerts-on-your-phone).

Restart sneechbot after changing `config.yml`: `sudo systemctl restart sneechbot`, or `docker compose restart` for Docker.

---

## Appendix A: Docker instead of systemd

If Docker is already on your server, you can run sneechbot in a container instead of step 6. The guided setup doesn't cover this, so you fill in the settings yourself.

**The differences:**
- **The container can only read log files,** not the systemd journal. It needs `/var/log/auth.log` (and `/var/log/ufw.log` or `kern.log` for the firewall). If your server doesn't have them, install `rsyslog`, which creates them:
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

1. Put your API key in `.env` (`nano .env`), after `ABUSEIPDB_API_KEY=`, with no spaces or quotes.
2. Go through [Appendix D](#appendix-d-change-settings-by-hand) and change what applies to your server in `config.yml` (`nano config.yml`). If the server has no fail2ban or no UFW, set `enabled: false` there. Don't use `mode: journald`.
3. Open the decoy ports in your firewall. With UFW:

   ```bash
   sudo ufw allow 23,1433,2222,2323,3389,5555,8088/tcp comment 'sneechbot decoys'
   ```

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

**Then go on with [step 7](#7-open-the-dashboard).** Where the guide changes `/etc/sneechbot/config.yml` or `sneechbot.env`, change `config.yml` or `.env` in the project folder instead, then run `docker compose up -d` for `.env` or `docker compose restart` for `config.yml`. Commands such as `sudo sneechbot check` become `docker compose exec sneechbot sneechbot check`.

**Two more notes:**
- **Reading logs:** the container reads logs through group 4 (`adm`). That's right on Debian and Ubuntu; check with `stat -c '%g %n' /var/log/auth.log`.
- **Updating:** run `git pull && docker compose build --pull && docker compose up -d`. Your `config.yml`, `.env` and data are kept.

---

## Appendix B: Other Linux distributions

The guide was written for Ubuntu and Debian. On Rocky Linux, AlmaLinux, RHEL or Fedora, the main differences are below. These haven't been tested.

| Topic | Difference |
|---|---|
| Packages | `sudo dnf install -y curl nano`. fail2ban comes from EPEL (`sudo dnf install -y epel-release && sudo dnf install -y fail2ban`). |
| SSH log | Only root may read `/var/log/secure`, so the setup uses the systemd journal instead. You don't need to do anything. |
| Firewall | These systems use `firewalld`, not UFW. The setup shows the commands that open the decoy ports. If you'd like to see blocked connections on the dashboard, run `sudo firewall-cmd --set-log-denied=all` before the setup. |
| `sudo sneechbot` | It may say `command not found`, because `sudo` doesn't look in `/usr/local/bin` there. Use the whole path: `sudo /usr/local/bin/sneechbot`. |

The install command needs systemd and an Intel/AMD (x86-64) or 64-bit ARM processor.

---

## Appendix C: Build it from source

You need this only if you want to change the program, or if there's no download yet: until the first version is published, the install command stops with `error: 404`.

### Install Go

sneechbot is written in Go and needs **Go 1.26 or newer** to build. Distribution packages are usually older, so install the official release from go.dev. These commands pick the newest version and your server's processor type automatically:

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

(On Rocky, Alma, RHEL and Fedora, set `ARCH` by hand: `ARCH=amd64`, or `ARCH=arm64` if `uname -m` says `aarch64`.)

### Build and install

```bash
sudo apt install -y git make
```

```bash
git clone https://github.com/moyaicloud/sneechbot.git ~/sneechbot && cd ~/sneechbot
```

**Build it as your normal user, not with `sudo`**, because `sudo` doesn't see Go:

```bash
make build
```

If Docker is installed and you'd rather not install Go, `make binary-via-docker` builds the same program inside Docker instead.

**Install it.** This starts the same guided setup as the install command, so go on with [step 6](#6-install-sneechbot) from "First, it shows what it found":

```bash
sudo make install
```

**To update,** do the same again:

```bash
cd ~/sneechbot && git pull && make build && sudo make install
```

---

## Appendix D: Change settings by hand

Two files hold the settings:
- **`/etc/sneechbot/config.yml`:** everything but the secrets. The setup writes only what fits your server; whatever isn't in the file has its default. [configuration.md](configuration.md) explains every setting.
- **`/etc/sneechbot/sneechbot.env`:** the secrets, such as the API key. Only root can read it.

(With Docker, they're `config.yml` and `.env` in the project folder.)

```bash
sudo nano /etc/sneechbot/config.yml
```

> **YAML rules:** indentation matters and must use **spaces, never tabs**. A name such as `sources:` or `ssh:` may appear only once in the same place: if it's there already, change what is below it instead of adding it again.

After a change, check the file. If something is wrong, this names the setting and the problem:

```bash
sudo sneechbot verify
```

Then restart sneechbot, so that it uses the new settings:

```bash
sudo systemctl restart sneechbot
```

### The usual changes

| You want to … | Set this in `config.yml` | More |
|---|---|---|
| send reports, or stop sending them | under `abuseipdb:`, `dry_run: false` or `dry_run: true` | [Step 8](#8-dry-run-first-then-go-live) |
| never report certain addresses, such as your office, your VPN or a monitoring service | under `ignore:`, one line for each: `- 198.51.100.7` | [Never reported](configuration.md#addresses-that-are-never-reported) |
| keep something out of every report: your domains, or the server's public address if `ip -br addr` doesn't show it | under `abuseipdb:`, `redact: [example.com, 203.0.113.10]` | [Reporting](configuration.md#reporting-to-abuseipdb) |
| read SSH logins although there's no `/var/log/auth.log` | under `sources:` → `ssh:`, `mode: journald` | [SSH](configuration.md#ssh) |
| include fail2ban's bans | under `sources:` → `fail2ban:`, `enabled: true` | [fail2ban](configuration.md#fail2ban) |
| see what your firewall blocks | under `sources:` → `ufw:`, `enabled: true`. Without `/var/log/ufw.log`, also `mode: journald`. With the log rule from [4.3](#43-plain-nftables-or-iptables), also `log_prefixes: ["FW-DROP:"]`. | [Firewall](configuration.md#firewall-ufw-iptables-nftables) |
| watch your website | under `sources:` → `webserver:`, `enabled: true` and `paths: [/var/log/nginx/*access.log]` (Apache: `/var/log/apache2/*access.log`) | [Web server](configuration.md#web-server-nginx-apache) |
| watch your mail server (Postfix, Dovecot) | under `sources:` → `mail:`, `enabled: true`. Without `/var/log/mail.log`, also `mode: journald`. | [Mail server](configuration.md#mail-server-postfix-dovecot) |
| leave out decoys whose ports a real program needs | under `sources:` → `honeypot:`, `skip_ports: [2222, 3389]` | [Honeypot](configuration.md#honeypot) |

For example, a website and two decoys less look like this:

```yaml
sources:
  webserver:
    enabled: true
    paths: [/var/log/nginx/*access.log]
  honeypot:
    skip_ports: [2222, 3389]
```

### Alerts on your phone

The easiest way is `sudo sneechbot setup`, which asks for them if they're off. By hand, or with Docker, pick **one** of these:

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

If nothing arrives, it says why; [troubleshooting.md](troubleshooting.md#alerts-dont-arrive) has the fixes. Once it works, restart sneechbot:

```bash
sudo systemctl restart sneechbot
```

The daily summary comes at 08:00 in your server's time zone, which is often UTC. `verify notify` shows the server's time. To choose another time, or other messages, change `config.yml`:

```yaml
notify:
  summary_time: "19:30"
  new_login: true        # also tell me when a new address logs in
```

[Configuration](configuration.md#alerts) lists all settings.

---

**Something not working?** See [troubleshooting.md](troubleshooting.md). For what every setting does, see [configuration.md](configuration.md); for what sneechbot does internally, see [how-it-works.md](how-it-works.md).
