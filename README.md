# sneechbot

**Automatic [AbuseIPDB](https://www.abuseipdb.com/) reporting for your own server, with a built-in dashboard.**

sneechbot watches your server for attacks, such as SSH brute force, port scans, web exploit scanners, mail password guessing and bots probing decoy ports. When an address has clearly misbehaved, it waits until the attack is over and reports it to AbuseIPDB with a detailed, readable summary. A dashboard shows what it caught.

| Contents |
|---|
| [Features](#features) · [What it reports](#what-it-reports) · [Example report](#example-report) · [Getting started](#getting-started) · [Commands](#commands) · [The dashboard](#the-dashboard) · [Documentation](#documentation) · [Updating](#updating) · [Development](#development) |

---

## Features

- **Six sources:**
  - SSH logs (`auth.log` or the systemd journal);
  - fail2ban bans;
  - your firewall's blocked connections (UFW, or plain iptables/nftables), for the dashboard only;
  - your website's access logs (nginx, Apache): exploit attempts, and bots probing for files like `/.env`;
  - your mail server's logins (Postfix, Dovecot);
  - a built-in honeypot on decoy ports, such as telnet, remote desktop and a fake web server.
- **Reports only clear abuse** that [AbuseIPDB's rules](https://www.abuseipdb.com/reporting-policy) accept. Thresholds filter out noise: a single connection to one decoy port is never reported on its own, and connections your firewall blocked never are.
- **One detailed report per attack.** It waits until the address has been quiet for 6 hours (at most 24), then sends the full picture: span, rates, usernames tried, ports, payloads and bans.
- **Never reports you.** An address that logs in successfully over SSH or to your mail server is trusted for 30 days, so mistyping your own password a few times never gets you reported.
- **Notices a break-in.** A password login right after an attack, for example after 10 failed tries, looks like a guessed password. The address stays under suspicion, and every dashboard page warns you and says what to do.
- **Safe by default:**
  - it starts in dry-run mode;
  - it never goes over your daily limits or your AbuseIPDB account's quota;
  - it never includes raw logs, real account names or your own addresses;
  - it never reports private or ignored addresses.
- **Writes to you** on Discord, Telegram or ntfy: about a possible break-in, about anything that stopped working, and once a day with a summary.
- **A dashboard:** charts, source health, the queue, top countries and networks, and every report with its exact comment. Buttons ignore an address, or send or cancel a queued report. It's private by default.
- **Easy to install:** one command finds your logs, asks a few questions and starts it.
- **Light:** a single Go binary using about 20–40 MB of RAM. Runs with systemd or Docker.

## What it reports

| Source | Reported once an address… | AbuseIPDB categories |
|---|---|---|
| **SSH** | fails 5 logins in 10 minutes or 20 in a day, tries 5 different made-up usernames in a day, or makes 3 scanner connections in 10 minutes (no valid handshake) | Brute-Force, SSH (Port Scan for scanners) |
| **fail2ban** | is banned by any jail | per jail, e.g. `sshd` → Brute-Force, SSH |
| **Web server** | sends 1 exploit attempt that no visitor would (Log4Shell, an injected command …), or 3 **different** requests that look like an attack or probe sensitive paths, within 24 hours | Web App Attack; Bad Web Bot for probes |
| **Mail server** | fails 5 logins in 10 minutes (SMTP, IMAP, POP3) | Brute-Force |
| **Honeypot** | hits 2 decoy ports, connects 3 times, types a login at a fake telnet prompt, or sends an exploit to the fake web server, within 24 hours | Port Scan, plus SSH or IoT; Brute-Force for a login; Web App Attack for an exploit |

Ordinary 404s and searches on your website, connections your firewall blocked, and addresses that log in successfully are never reported. Everything an address does goes into one report, sent once it has been quiet for 6 hours (or after 24 hours of activity). [How it works](docs/how-it-works.md) explains the details.

## Example report

What sneechbot sends to AbuseIPDB (one line, wrapped here):

```
Activity 2026-12-02 22:14 to 2026-12-03 13:52 UTC (15h 38m): 2,318 events, active in 11 of
16 hours, peak 604 in one hour. SSH brute-force: 2,291 failed logins over 15h 37m (about 147
an hour); 418 non-existent usernames tried, most often: admin (x212), user (x96), ubuntu
(x81), test (x77), oracle (x54), postgres (x49), git (x40), ftpuser (x38) (+410 more). SSH
scanning: 21 connections without a valid handshake (no SSH identification string). Honeypot:
4 connections to 2 unused ports: 2222/ssh (x3), 2323/telnet, including 1 login attempt at a
fake login prompt; login attempt on 2323/telnet: "root\r\nxc3511\r\n"; sent on 2222/ssh:
"SSH-2.0-Go\r\n". Banned by fail2ban 2 times (jails: sshd, recidive). Automatically reported by sneechbot.
```

## Getting started

You need a free [AbuseIPDB API key](https://www.abuseipdb.com/account/api) and a server with systemd, such as Ubuntu or Debian. This command installs sneechbot:

```bash
curl -fsSL https://github.com/moyaicloud/sneechbot/releases/latest/download/install.sh | sudo sh
```

It shows what it found on your server, asks a few questions, and starts sneechbot as a service. It begins with a dry run: nothing is sent to AbuseIPDB until you turn that off.

- **New to this, or setting up a fresh server?** The **[step-by-step setup guide](docs/SETUP.md)** also covers the firewall, fail2ban, opening the dashboard and going live.
- **Do you have an older sneechbot?** [What to look at when updating](docs/SETUP.md#updating-an-older-install).
- **Would you rather build it yourself?** [Build it from source](docs/SETUP.md#appendix-c-build-it-from-source).

<details>
<summary><b>With Docker Compose instead</b></summary>

```bash
git clone https://github.com/moyaicloud/sneechbot.git && cd sneechbot
```

```bash
cp config.example.yml config.yml && cp .env.example .env
```

Put your key in `.env`, review `config.yml`, then:

```bash
docker compose up -d --build
```

```bash
docker compose exec sneechbot sneechbot verify report
```

The container reads log files only (not the journal), and uses host networking. See [Appendix A of the setup guide](docs/SETUP.md#appendix-a-docker-instead-of-systemd).

</details>

When the reports in the dashboard look right, change `dry_run` to `false` in `/etc/sneechbot/config.yml` and run `sudo systemctl restart sneechbot`.

## Commands

| Command | What it does |
|---|---|
| `sudo sneechbot setup` | Install sneechbot as a service, or update it. It finds the logs by itself and asks for the rest. With `-yes`, it asks nothing. |
| `sneechbot run` | Run the bot (the default; the service does this). |
| `sudo sneechbot verify` | Check the config, and that the API key works (uses 1 lookup). |
| `sudo sneechbot verify report` | Also check that the key may report, by sending a test report for AbuseIPDB's test address `127.0.0.2`. Nothing is published. It prints your account's daily limits. |
| `sudo sneechbot verify notify` | Send a test message to Discord, Telegram or ntfy. It also shows your Telegram chat ID. |
| `sudo sneechbot check <ip>` | Look an address up on AbuseIPDB (uses 1 lookup). |
| `sneechbot healthcheck` | Exit 0 if the dashboard answers (used by Docker). |
| `sneechbot version` | Print the version. |

The default config is `/etc/sneechbot/config.yml`. Use `-config <file>` for another one. Commands run by hand also read the `sneechbot.env` next to the config. In Docker, prefix commands with `docker compose exec sneechbot`.

## The dashboard

The dashboard listens on `127.0.0.1:8080`, so only the server itself can reach it. To open it from your computer, run this there:

```bash
ssh -L 8080:127.0.0.1:8080 <user>@<server>
```

Then browse to http://127.0.0.1:8080. To reach it from anywhere, put it [behind a Cloudflare Tunnel with a login](docs/cloudflare-tunnel.md).

It shows:
- **Overview:**
  - reports today, this week and in total;
  - the queue, with when each report goes out, and buttons to send or cancel each report;
  - reports per day, and events per hour by source;
  - your daily budget and AbuseIPDB quota;
  - source health;
  - top countries, networks, usernames, ports, jails and web paths probed;
  - recent successful logins: an address you don't recognise there means someone else logged in;
  - recent reports.
- **Reported IPs:** filter by address, source, category, country, score or status.
- **One address:** its AbuseIPDB lookup, every report with its exact comment, its raw events, and why it hasn't been reported yet. A button stops it from ever being reported.
- **Allowlist:** the addresses that are never reported: trusted logins, and those you ignored from the dashboard.
- **JSON:** `/api/stats.json` and `/api/reports.json`; `/healthz` for uptime checks.

## Documentation

| Guide | For |
|---|---|
| [Setup guide](docs/SETUP.md) | Installing on a fresh server, step by step, including the firewall and fail2ban. |
| [Configuration](docs/configuration.md) | Every setting, by topic: reporting, sources, firewall, honeypot, dashboard, alerts. |
| [How it works](docs/how-it-works.md) | Thresholds, what reports contain, privacy, AbuseIPDB limits, reliability. |
| [Troubleshooting](docs/troubleshooting.md) | Problems and fixes. |
| [Cloudflare Tunnel](docs/cloudflare-tunnel.md) | Opening the dashboard from anywhere, behind a Cloudflare Access login. |
| [Roadmap](docs/roadmap.md) | Planned: feeds for other tools. |
| [Publishing a version](docs/releasing.md) | For the owner of this repository: how a new version gets to everyone. |

## Updating

Run the [install command](#getting-started) again. It keeps your settings and your history, restarts sneechbot, and tells you if your settings keep you from getting something new.

With Docker:

```bash
git pull && docker compose build --pull && docker compose up -d
```

A setting added in a newer version uses its default until you add it to your `config.yml`; [`config.example.yml`](config.example.yml) lists them all.

## Development

```bash
make test
```

```bash
make build && ./bin/sneechbot -config config.example.yml verify
```

| Path | Contents |
|---|---|
| `cmd/sneechbot` | The command-line program. |
| `internal/sources` | SSH, fail2ban, firewall, web and mail parsers, and the honeypot. |
| `internal/websig` | Web attack signatures, shared by the web source and the honeypot's fake web server. |
| `internal/detect` | Thresholds and windows. |
| `internal/reporter` | Queue, report comments and API handling. |
| `internal/abuseipdb` | The AbuseIPDB API client. |
| `internal/store` | SQLite storage. |
| `internal/notify` | Messages to Discord, Telegram and ntfy. |
| `internal/setup` | The guided setup: finds the logs, asks, installs the service. |
| `install.sh` | Downloads the program from the newest release, checks it, and starts the setup. |
| `deploy` | The systemd service. |
| `internal/web` | The dashboard: server-rendered HTML and SVG charts, with no JavaScript framework and a strict Content-Security-Policy. |

To try changes without an API key, keep `dry_run: true`. For local experiments, `testing.allow_private_ips: true` also reports connections from localhost; it's refused unless `dry_run` is on.
