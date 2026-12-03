# sneechbot

An automatic [AbuseIPDB](https://www.abuseipdb.com/) reporter for your own server, with a built-in web dashboard.

sneechbot watches for attacks, waits until an address has clearly misbehaved, and reports it to AbuseIPDB with a short, readable comment. The dashboard shows what it caught: country, network, abuse score, charts and API quota.

It is a single Go binary. It needs no runtime, makes no outbound calls except to AbuseIPDB, and uses about **20–40 MB of RAM**, so it is comfortable on a small VPS that already runs other apps.

## What it watches

| Source | What counts | Default threshold | AbuseIPDB categories |
|---|---|---|---|
| **SSH logs** (`auth.log` or journald) | Failed logins, non-existent users, abandoned authentication | 5 in 10 min | 18 Brute-Force, 22 SSH |
| | Scanners: no SSH banner, bad protocol, no matching key exchange | 3 in 10 min | 14 Port Scan, 22 SSH |
| **fail2ban** (`fail2ban.log`) | Every `Ban` (not `Restore Ban` or `Unban`) | 1 | Per jail: `sshd` → 18,22; `nginx-botsearch` → 19,21; `postfix*` → 11,18; others → 15 |
| **Firewall (UFW)** (`ufw.log` or the kernel journal) | New connection attempts UFW blocked (TCP SYN, UDP probes). Stray packets of old connections and UDP replies are ignored. | 10 **different** ports in 24 h. Repeated hits on one port are never reported on their own. | 14 Port Scan |
| **Built-in honeypot** | Connections to decoy ports (default 2222, 2323, 5555) | 2 different ports, or 3 connections, in 24 h. A login attempt at the fake telnet prompt counts on its own. One hit on one port is never reported. | 14 Port Scan plus 22 SSH or 23 IoT, per port; 18 Brute-Force for a login attempt |

**Each report waits until the attack is over**, so it can describe all of it. When an address crosses a threshold, its report is queued and held:
- it is sent once the address has been **quiet for 6 hours** (`quiet_period`);
- an address that keeps going is reported once it has been **active for 24 hours** (`max_wait`, counted from its first event).

Everything the address does in the meantime, on any source, goes into that one report. Each address is reported at most once per cooldown (24 h by default).

The comment carries the statistics for the whole episode:
- when it started and ended, the number of events, how many hours it was active in, and its busiest hour;
- SSH failed logins and their rate, and the number of non-existent usernames, with the most-tried ones and their counts;
- scanner handshakes;
- honeypot ports, login attempts and payloads;
- fail2ban bans and jails.

It is never longer than AbuseIPDB's 1,024-character limit. Example (one line; wrapped here):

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

The report's timestamp on AbuseIPDB is the time the activity began, as AbuseIPDB asks.

### Privacy safeguards

- Reports never include raw log lines or the names of **real** accounts. Only usernames that do not exist on your server are listed, and you can turn that off with `include_usernames: none`.
- The machine's hostname and interface addresses, plus anything you list under `abuseipdb.redact`, are replaced with `[redacted]`, including inside attacker-supplied text such as honeypot payloads. On cloud VMs behind NAT (AWS, GCP, Azure) the public IP is not on an interface, so add it to `redact`.
- Private, loopback, link-local, CGNAT and documentation addresses are never reported. Add your own IPs and your uptime monitor to `ignore`.
- Usernames are chosen by the attacker. The parser always takes the IP from the part of the line that sshd writes itself, so a crafted username cannot get an innocent address reported.

## The dashboard

Open `http://127.0.0.1:8080`. It listens on localhost by default; see [Reaching the dashboard](#reaching-the-dashboard). To use another port, see [Changing the dashboard port](#changing-the-dashboard-port).

- **Overview**
  - Reports today, this week and in total; the queue, with each address's last activity and when its report goes out; events in the last 24 h, and how many of those addresses were not reported; average abuse score.
  - Reports per day (30 days) and events per hour by source (24 h). Both charts have hover tooltips and a table view.
  - **Budget and quota**: your daily limits, and AbuseIPDB's own remaining quota and reset time.
  - **Source health**: whether each log file or honeypot port is working, and when it last saw something.
  - Top countries, networks, usage types, usernames tried, honeypot ports and fail2ban jails.
  - Recent reports, with score, country, categories and a link to the address's AbuseIPDB page.
- **Reported IPs**: filter by IP, source, category, country, minimum score or status.
- **One IP**: the AbuseIPDB lookup (score, ISP, usage type, Tor, total reports), every report the bot sent with the **exact comment**, and the raw events. For an address that was not reported, it lists the thresholds that apply.
- **JSON**: `/api/stats.json` and `/api/reports.json` for scripts; `/healthz` for uptime checks (no login needed).

The dashboard is read-only. It adapts to light and dark mode and refreshes itself every 30 s.

## Quick start

You need an AbuseIPDB account and an [API key](https://www.abuseipdb.com/account/api). The free tier allows 1,000 reports and 1,000 lookups a day; the bot stays under 950 of each by default.

> **Start in dry-run mode.** The example config has `dry_run: true`. The bot detects and records everything, and the dashboard shows the exact comment of every report, but nothing is sent. When the reports look right, set `dry_run: false` and restart.

### Option A: Docker Compose

```bash
git clone <this repo> sneechbot && cd sneechbot
```

```bash
cp config.example.yml config.yml
```

```bash
cp .env.example .env
```

Put your key in `.env` (`ABUSEIPDB_API_KEY=...`), review `config.yml`, then:

```bash
docker compose up -d --build
```

```bash
docker compose logs -f
```

Notes:
- The container uses **host networking**. Otherwise the honeypot would see Docker's gateway instead of the attacker, and the dashboard on `127.0.0.1:8080` would not be reachable from the host.
- `/var/log` is mounted read-only as a whole directory, so log rotation keeps working.
- The container runs as a non-root user in group 4 (`adm`), which can read `auth.log` and `fail2ban.log` on Debian and Ubuntu. If your logs use another group, change `group_add`.
- Docker can only read **log files**. On journald-only systems, either install `rsyslog` so `/var/log/auth.log` exists, or rely on the fail2ban source (fail2ban reads the journal itself), or use Option B.

**Updating.** In the project folder, run the two commands below. If you use the Cloudflare Tunnel, add `--profile tunnel` to the second. Your `config.yml`, `.env` and data volume are kept.

```bash
git pull
```

```bash
docker compose up -d --build
```

### Option B: systemd (no Docker)

You need `make` and `git`, which minimal server images often lack:

```bash
sudo apt install -y make git
```

In the project folder, build the binary, either with Go 1.26 or newer:

```bash
make build
```

Run it as your normal user, not with `sudo`. `sudo` does not see `/usr/local/go/bin`; only `sudo make install` below needs root.

<details>
<summary><b>Installing Go</b>, if <code>go version</code> prints nothing or a version older than 1.26</summary>

Distribution packages are usually too old (Ubuntu 24.04 ships 1.22), so install the official release from go.dev. These commands pick the newest version and your machine's architecture (amd64 or arm64):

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

Then add Go to your `PATH` and check it:

```bash
echo 'export PATH=$PATH:/usr/local/go/bin' >> ~/.profile && . ~/.profile
```

```bash
go version
```

</details>

Or build without installing Go, using Docker only to compile:

```bash
make binary-via-docker
```

Install the binary, unit, config and `sneechbot` system user (run as root):

```bash
sudo make install
```

Then put your key in `/etc/sneechbot/sneechbot.env`, review `/etc/sneechbot/config.yml`, and start the service:

```bash
sudo systemctl enable --now sneechbot
```

```bash
journalctl -u sneechbot -f
```

The unit runs as the unprivileged `sneechbot` user with a hardened sandbox, 256 MB memory and half a CPU. It can read `/var/log` through the `adm` group and the journal through `systemd-journal`. On journald-only systems set `sources.ssh.mode: journald`.

**Updating.** In the project folder, pull the new code, build it as your normal user, then install it:

```bash
git pull
```

```bash
make build
```

```bash
sudo make install
```

`make install` never overwrites `/etc/sneechbot/config.yml` or `sneechbot.env`, and the database in `/var/lib/sneechbot` is untouched. If sneechbot is running, it restarts on the new version. Check with `systemctl status sneechbot`.

For both options: because your config is kept, a setting added in a newer version uses its default until you add it to `config.yml`. `config.example.yml` lists every setting.

### Check your setup

`verify` checks the config and that the API key works (uses one lookup):

```bash
sneechbot -config /etc/sneechbot/config.yml verify
```

`verify report` also checks that the key may report. It sends one report for 127.0.0.2, the address AbuseIPDB provides for testing. AbuseIPDB answers with a simulated "once in 15 minutes" limit, so nothing is published; the bot checks that it reads that answer correctly. This uses one report.

```bash
sneechbot -config /etc/sneechbot/config.yml verify report
```

`check` looks up any address (uses one lookup):

```bash
sneechbot -config /etc/sneechbot/config.yml check 203.0.113.7
```

In Docker, prefix these with `docker compose exec sneechbot`, for example `docker compose exec sneechbot sneechbot verify`.

## Configuration

Everything is in [`config.example.yml`](config.example.yml), with every default shown and commented. The settings people usually change:

| Setting | Why |
|---|---|
| `abuseipdb.dry_run` | Start with `true`, switch to `false` when the reports look right. |
| `abuseipdb.max_reports_per_day`, `max_checks_per_day` | The bot's own daily caps (950 each, under the free tier's 1,000). `sneechbot verify report` prints your account's real limits; raise the caps if your account allows more. |
| `abuseipdb.quiet_period`, `max_wait` | How long a report waits: until the address has been quiet this long (default 6h), or at most this long after its activity began (default 24h). Set `quiet_period: 0s` to send as soon as a threshold is crossed. |
| `ignore` | Your own IPs, office or VPN ranges, and anything that probes SSH for monitoring. |
| `abuseipdb.redact` | Your domains, and your public IP if the server is behind cloud NAT. They never appear in a public report. |
| `sources.ssh.path`, `mode` | The log is `/var/log/secure` on RHEL, Fedora and Alma. It is readable only by root there, so use `mode: journald` with the systemd install. |
| `sources.ssh.threshold`, `window` | How many failures make an address worth reporting. |
| `sources.honeypot.min_ports`, `min_connections`, `report_login_attempts`, `window` | When the honeypot reports an address; see [below](#when-the-honeypot-reports). |
| `sources.honeypot.ports` | Decoy ports. Pick ports **no real service uses**; the bot logs an error and marks the port down on the dashboard if one is taken. Ports below 1024 (such as 23) work, because the unit and image grant `CAP_NET_BIND_SERVICE`. |
| `web.listen`, `SNEECHBOT_WEB_PORT` | Where the dashboard listens (default `127.0.0.1:8080`); see [Changing the dashboard port](#changing-the-dashboard-port). |
| `SNEECHBOT_WEB_PASSWORD` | Dashboard login. The bot refuses to start on a non-local address without a password. |

Secrets can stay out of the file: `ABUSEIPDB_API_KEY`, `SNEECHBOT_WEB_PASSWORD` and `SNEECHBOT_WEB_USERNAME` override the config. So do `SNEECHBOT_WEB_PORT` and `SNEECHBOT_WEB_LISTEN`.

### Changing the dashboard port

The dashboard listens on `127.0.0.1:8080` by default. If another app already uses 8080, either:
- in `config.yml` (or `/etc/sneechbot/config.yml`), change the port in `web.listen`, for example `listen: 127.0.0.1:9090`; or
- add `SNEECHBOT_WEB_PORT=9090` to `.env` (Docker) or `/etc/sneechbot/sneechbot.env` (systemd). This replaces only the port and keeps the address. `SNEECHBOT_WEB_LISTEN=127.0.0.1:9090` replaces both.

Then restart the bot (`docker compose up -d` or `sudo systemctl restart sneechbot`). The Docker health check follows the new port automatically.

The bot refuses a port that is not a number from 1 to 65535, or that is also a honeypot port. If the port is already taken, it stops with `dashboard cannot listen on 127.0.0.1:8080: … address already in use`.

### Honeypot and firewall

The honeypot only sees traffic your firewall lets through, and UFW blocks every port by default, decoys included. Open the decoy ports, for example:

```bash
sudo ufw allow 2222/tcp
```

```bash
sudo ufw allow 2323/tcp
```

```bash
sudo ufw allow 5555/tcp
```

### Firewall (UFW)

UFW must log what it blocks. Logging is on at the `low` level once UFW is enabled. Check with `sudo ufw status verbose`, and turn it on with:

```bash
sudo ufw logging low
```

The bot reads `/var/log/ufw.log`, which `rsyslog` writes. Without rsyslog (Debian 12, for example), set `sources.ufw.mode: journald`; that needs the systemd install.

What counts:
- **Only new inbound connection attempts:** a TCP `SYN` without `ACK`, or a UDP packet that is not a reply. Packets of connections UFW has already forgotten (`ACK`, `RST`, `FIN`) are not attacks and are ignored. So are UDP packets from ports below 1024 (DNS, NTP and QUIC replies), broadcast and multicast.
- **Retransmits are one attempt:** a scanner resending to the same port within a minute counts once.
- **When to report:** an address is reported once it hits `min_ports` (10) **different** ports within `window` (24 h). An address that keeps trying one port, such as an old client or a retrying app, is recorded and shown on the dashboard but never reported for that alone. If you closed a service that clients still try, add its port to `ignore_ports`.

**Counts are a sample.** UFW rate-limits its own log: at the default level it writes only a few lines a minute, in short bursts. The bot therefore sees a sample of what is blocked, and reports say "at least N blocked connection attempts". Persistent scanners still pass 10 ports within the day. Higher levels in `man ufw` (LOGGING) log more, but they also log allowed traffic.

Firewall events are kept for 14 days (`retention_days`), because a busy firewall logs far more than the other sources.

**Working with UFW:**
- **Decoy ports must be open.** If you forget `sudo ufw allow` for one, the honeypot never sees a connection on it. The bot notices, because UFW logs the blocks: the port turns **Down** on the dashboard, with the command to fix it. It turns **Up** again once a connection gets through. Attempts that UFW blocked on a decoy port still count as firewall evidence.
- **The dashboard isn't affected.** It listens on `127.0.0.1`, and UFW always allows traffic within the server.
- **Docker is fine too.** The container uses host networking, so UFW's rules apply to the honeypot exactly as they would without Docker. Don't switch it to published ports (`ports:`): Docker's own firewall rules bypass UFW for those.
- **fail2ban works with `banaction = ufw`.** Its bans are read from `fail2ban.log` as usual. Packets from banned addresses are dropped by an explicit UFW rule, which doesn't log, so they don't add firewall events.
- **Outgoing traffic must be allowed.** If you set `ufw default deny outgoing`, allow HTTPS out (`sudo ufw allow out 443/tcp`), or reports can't reach AbuseIPDB.

**Plain iptables or nftables** (no UFW) work too, if your rules log what they drop. The kernel writes the same fields after your rule's log prefix, so add that prefix to `sources.ufw.log_prefixes`. Read `/var/log/kern.log` (`path`), or use `mode: journald`. For example, with an nftables rule ending in `log prefix "FW-DROP: " drop`:

```yaml
sources:
  ufw:
    log_prefixes: ["[UFW BLOCK]", "FW-DROP:"]
    path: /var/log/kern.log
```

### When the honeypot reports

A single connection to one decoy port is recorded and shown on the dashboard, but **never reported on its own**. Research scanners, retries and stray clients do exactly that. An address is reported once, within `window` (24 h), it does any one of these:

| Setting | Default | Meaning |
|---|---|---|
| `min_ports` | 2 | It connected to this many **different** decoy ports. Set it to 0 if you only run one decoy. |
| `min_connections` | 3 | It connected this many times in total, on any decoy ports. |
| `report_login_attempts` | `true` | It typed a username and then a password (blank counts) at a decoy that has `prompts`, such as the telnet one. This counts on its own, and adds 18 Brute-Force. An HTTP request, TLS handshake or SSH client sent to that port is not mistaken for a login. |

Later hits from the same address go into the same report, which waits until the address has been quiet (see `quiet_period`). The counts survive restarts: at startup the bot rebuilds them from the events stored in the last `window`.

Internet-wide research scanners (Censys, Shodan and similar) that probe several decoy ports are still reported as port scans, which is accurate. If you would rather not report them, add their ranges to `ignore`.

### Reaching the dashboard

Keep the dashboard on `127.0.0.1`, then pick one of these:
- **SSH tunnel:** `ssh -L 8080:127.0.0.1:8080 you@server`, then open http://127.0.0.1:8080 (use your port in place of the second 8080 if you changed it).
- **Your own reverse proxy:** put it behind nginx, Caddy or Traefik with TLS and set `SNEECHBOT_WEB_PASSWORD`. The bot asks for HTTP basic auth when a password is set.
- **Cloudflare Tunnel:** publish it behind a Cloudflare Access login, with no open port needed. The step-by-step guide is [docs/cloudflare-tunnel.md](docs/cloudflare-tunnel.md), and `docker compose --profile tunnel up -d` starts the connector for Docker installs.

When the dashboard is opened through Cloudflare and no login protects it (neither Cloudflare Access nor `SNEECHBOT_WEB_PASSWORD`), every page shows an **Open to the internet** warning.

## How it works

```
auth.log / journald ─┐
fail2ban.log ────────┤
ufw.log / kernel ────┼─► events ─► detector ──────────► queue ─► reporter ─► AbuseIPDB /report
honeypot ports ──────┘     │      (threshold within     (waits for (cooldown, daily budget,
                           │       a window, per IP)    6 h quiet,  retries, 429 pauses)
                           │                            max 24 h)
                           ▼                                         │
                        SQLite ◄─────────── lookups (/check) ◄───────┘
                           │
                           ▼
                       dashboard
```

How each part works:
- **Log reading:** files are followed like `tail -F`. The bot survives rotation and truncation, and remembers its position across restarts, so lines are neither skipped nor read twice.
- **Waiting:** a queued report goes out once its address has been quiet for `quiet_period`, or `max_wait` after its activity began. The comment is then built from every event in that span, plus the day before it, but nothing an earlier report already covered. Events are counted as they are read, so even a day of brute force with hundreds of thousands of attempts uses little memory. A report that still cannot be sent `pending_max_age` after `max_wait` (for example because the daily limit is used up) is dropped.
- **Restarts:** the honeypot's counts are rebuilt from the database at startup, so a restart does not reset them. Addresses already reported stay in cooldown.
- **Bursts:** log sources slow down rather than drop events. The honeypot caps concurrent connections at 64 and drops new ones beyond that, to stay safe under floods.
- **AbuseIPDB limits:** before every report, the bot checks two counts and sends nothing if either is used up:
  - its own budget (`max_reports_per_day`, counted in the database so restarts don't reset it);
  - your account's remaining quota, which AbuseIPDB sends with every response. This also covers other tools that use the same key.

  Lookups are checked the same way (`max_checks_per_day` and the account's lookup quota). Both daily counts reset at 00:00 UTC, like AbuseIPDB's.
  - If AbuseIPDB still answers with a daily-limit `429`, sending pauses until its reset time, and queued reports are kept.
  - A "reported in the last 15 minutes" `429` is recorded as *skipped*.
  - Server errors are retried with backoff, up to 5 times.
  - A rejected API key pauses sending for an hour and shows a banner on the dashboard.
- **Lookups:** after a report is sent, the address is looked up once per `enrich_ttl` for the dashboard, within the `max_checks_per_day` budget.
- **Storage:** raw events are kept for 90 days and reports for 365 (`storage.*`). The database is a single SQLite file in WAL mode.

## Troubleshooting

| Symptom | Fix |
|---|---|
| Source shows **Down**: `permission denied` | The bot's user needs read access to the log. Check with `stat /var/log/auth.log`. Docker: set `group_add` to the file's group ID. systemd: `SupplementaryGroups=` in the unit. |
| SSH shows **Down**: `no such file` | No `auth.log`, as on journald-only systems. Use `mode: journald` (systemd install) or install `rsyslog`. |
| Bot exits with `dashboard cannot listen on …: address already in use` | Another app uses the dashboard port. Set `SNEECHBOT_WEB_PORT` or change `web.listen`. |
| UFW shows **Down**: `no such file` | No `/var/log/ufw.log`. Turn logging on (`sudo ufw logging low`), install `rsyslog`, or use `sources.ufw.mode: journald` (systemd install). If you don't use UFW, set `sources.ufw.enabled: false`. |
| UFW shows few events | UFW logs only a sample (a few lines a minute) at its default level. That is expected; see [Firewall (UFW)](#firewall-ufw). |
| Honeypot port **Down**: `address already in use` | Something else uses that port. Pick another in `sources.honeypot.ports`. |
| Banner: **Reporting paused** | The daily budget or AbuseIPDB quota is used up, or the key was rejected. Queued reports go out automatically afterwards. |
| Nothing is reported | Check that the source is **Up** on the dashboard and counting events, then `ignore`, the thresholds and `dry_run`. Addresses below the threshold are stored but not reported: look them up on the IP page (`/ip/<address>`). |

## Development

```bash
make test
```

```bash
make build && ./bin/sneechbot -config config.example.yml verify
```

The layout:
- `cmd/sneechbot`: the CLI.
- `internal/sources`: parsers and the honeypot.
- `internal/detect`: thresholds.
- `internal/reporter`: queue, comments and API handling.
- `internal/abuseipdb`: the API client.
- `internal/store`: SQLite.
- `internal/web`: the dashboard, with server-rendered SVG charts, no JavaScript framework, and a strict Content-Security-Policy.

To try changes without an API key, set `dry_run: true`. For local experiments, `testing.allow_private_ips: true` also reports connections from localhost; it is refused unless `dry_run` is on.
