# Configuration

sneechbot reads one YAML file:
- the systemd install uses `/etc/sneechbot/config.yml`;
- the Docker install uses `config.yml` next to `docker-compose.yml`.

[`config.example.yml`](../config.example.yml) lists every setting with its default and a comment. You only need to keep the settings you change. This page explains them by topic.

**Contents**

- [Secrets and environment variables](#secrets-and-environment-variables)
- [Reporting to AbuseIPDB](#reporting-to-abuseipdb)
- [Addresses that are never reported](#addresses-that-are-never-reported)
- [Sources](#sources)
  - [SSH](#ssh)
  - [fail2ban](#fail2ban)
  - [Firewall: UFW, iptables, nftables](#firewall-ufw-iptables-nftables)
  - [Honeypot](#honeypot)
- [Dashboard](#dashboard)
- [Storage](#storage)
- [Testing](#testing)

After changing the file, restart sneechbot: `sudo systemctl restart sneechbot`, or `docker compose up -d` for Docker. To check a config without starting the bot, run `sudo sneechbot verify`.

---

## Secrets and environment variables

Secrets don't need to be in the config file. sneechbot reads these environment variables, which take priority over the file:

| Variable | Meaning |
|---|---|
| `ABUSEIPDB_API_KEY` | Your AbuseIPDB API v2 key. |
| `SNEECHBOT_WEB_PASSWORD` | Dashboard password. Required if the dashboard listens on anything other than `127.0.0.1`. |
| `SNEECHBOT_WEB_USERNAME` | Dashboard user name (default `admin`). |
| `SNEECHBOT_WEB_PORT` | Dashboard port. Replaces only the port in `web.listen`. |
| `SNEECHBOT_WEB_LISTEN` | Dashboard address and port, for example `127.0.0.1:9090`. |
| `SNEECHBOT_DRY_RUN` | `true` forces a dry run, whatever the file says. |
| `SNEECHBOT_CONFIG` | Path of the config file, if not the default. |
| `CLOUDFLARE_TUNNEL_TOKEN` | Docker only: the token for the optional Cloudflare Tunnel container. |

Where to put them:
- **systemd install:** in `/etc/sneechbot/sneechbot.env`, which only root can read. The service loads it. So do the commands you run by hand (`sudo sneechbot verify`, `sudo sneechbot check`), which read the `sneechbot.env` next to the config file.
- **Docker:** in `.env` next to `docker-compose.yml`.

---

## Reporting to AbuseIPDB

All of these are under `abuseipdb:`.

| Setting | Default | Meaning |
|---|---|---|
| `dry_run` | `true` | Detect and record everything, and show the exact comment of each report, but send nothing. Turn it off once the reports look right. |
| `report_cooldown` | `24h` | Report the same address at most once in this period (minimum `15m`; AbuseIPDB refuses repeats within 15 minutes). |
| `quiet_period` | `6h` | A queued report is sent once its address has been quiet for this long, so the report covers the whole attack. `0s` sends as soon as a threshold is crossed. |
| `max_wait` | `24h` | An address that never goes quiet is reported once it has been active this long, counted from its first event. |
| `pending_max_age` | `24h` | A report still unsent this long after `max_wait` (for example while the daily limit is used up) is dropped. |
| `max_reports_per_day` | `950` | sneechbot's own daily cap. It also never exceeds your account's real limit, which AbuseIPDB reports with every response. |
| `enrich` | `true` | Look reported addresses up (country, ISP, usage type, score) for the dashboard. |
| `enrich_ttl` | `24h` | Look the same address up at most once in this period. |
| `max_checks_per_day` | `950` | Daily cap on lookups. The account's lookup limit applies too. |
| `check_max_age_days` | `90` | How many days of AbuseIPDB reports a lookup considers. |
| `comment_suffix` | `Automatically reported by sneechbot.` | The last sentence of every report comment. |
| `redact` | `[]` | Text that must never appear in a public report; it's replaced with `[redacted]`. The server's hostname and network addresses are added automatically. Add your domains, and your public IP if the server is behind cloud NAT (AWS, Google Cloud, Azure, Oracle). |

The free AbuseIPDB plan allows 1,000 reports and 1,000 lookups a day. `sudo sneechbot verify report` prints your account's real limits next to sneechbot's caps. If your account allows more, raise the caps.

---

## Addresses that are never reported

`ignore:` lists addresses and networks that sneechbot never reports. Their events aren't even stored. Add:
- your own IPs, and your office or VPN ranges;
- any monitoring service that connects to SSH or scans the server.

```yaml
ignore:
  - 198.51.100.7
  - 198.51.100.0/24
  - 2001:db8:1234::/48
```

Private, loopback, link-local, CGNAT (`100.64.0.0/10`) and documentation ranges are always ignored. AbuseIPDB wouldn't accept them anyway.

---

## Sources

Each source has `enabled: true/false`. Its status (**Up** or **Down**, with a reason) shows in the dashboard's **Sources** panel.

### SSH

Under `sources: ssh:`. Reads failed logins from sshd's log.

| Setting | Default | Meaning |
|---|---|---|
| `mode` | `file` | `file` reads `path`. `journald` reads the systemd journal (systemd install only), for servers without `/var/log/auth.log`. |
| `path` | `/var/log/auth.log` | The SSH log file. It's `/var/log/secure` on RHEL, Rocky and Alma, where it's readable only by root, so use `journald` there. |
| `threshold`, `window` | `5`, `10m` | This many failed logins within the window trigger a report. |
| `categories` | `[18, 22]` | Brute-Force, SSH. |
| `scan_threshold` | `3` | Connections that never complete the SSH handshake (scanners), within the window. |
| `scan_categories` | `[14, 22]` | Port Scan, SSH. |
| `include_usernames` | `invalid_only` | List the **non-existent** usernames an attacker tried in the report. `none` lists none. Real account names are never listed. |
| `from_start` | `false` | On first start, also read what's already in the file. |

What counts as a failure:
- `Failed password`, `Invalid user`, an authentication abandoned before login, and "maximum authentication attempts exceeded".
- Scanner signs: no SSH identification string, a bad banner, a bad protocol version, or no matching key exchange.

### fail2ban

Under `sources: fail2ban:`. Reads bans from fail2ban's own log. Every `Ban` counts; `Restore Ban` (after a fail2ban restart) and `Unban` don't.

| Setting | Default | Meaning |
|---|---|---|
| `path` | `/var/log/fail2ban.log` | fail2ban's log file. That's its default on Debian and Ubuntu. |
| `jails` | built-in map | AbuseIPDB categories per jail. Wildcards work and the longest match wins. Built in are `sshd` → 18,22; `sshd-ddos` → 4,22; `recidive` → 15,18; `nginx-http-auth` → 18,21; `nginx-botsearch` → 19,21; `nginx-*` and `apache-*` → 21; `postfix*` → 11,18; `dovecot` → 18; FTP jails → 5,18. Your entries are added to these. |
| `default_categories` | `[15]` | Hacking, for any other jail. |
| `ignore_jails` | `[]` | Jails whose bans are never reported. Wildcards work. |

Don't also turn on fail2ban's own `abuseipdb` action, or both would report the same addresses.

### Firewall: UFW, iptables, nftables

Under `sources: ufw:`. Reads connection attempts the firewall **blocked** and reports **port scanners**: addresses that try many different closed ports.

| Setting | Default | Meaning |
|---|---|---|
| `mode` | `file` | `file` reads `path`. `journald` reads kernel messages from the journal (`journalctl -k`), for servers without `rsyslog`. |
| `path` | `/var/log/ufw.log` | UFW's log, written by `rsyslog`. Plain iptables/nftables messages are in `/var/log/kern.log`. |
| `min_ports` | `10` | Report an address once it hit this many **different** blocked ports within `window`. At least 5. |
| `window` | `24h` | How long blocked attempts count. |
| `categories` | `[14]` | Port Scan. |
| `include_udp` | `true` | Also count UDP probes. UDP replies (from source ports below 1024, and a few known high ones) never count. |
| `ignore_ports` | `[]` | Blocked ports that never count, for example a service you closed but that old clients still try. |
| `retention_days` | `14` | Firewall events are kept for less time than others: a busy firewall logs a lot. |
| `log_prefixes` | `["[UFW BLOCK]"]` | Kernel log prefixes of blocked packets. Add your own iptables `LOG --log-prefix` or nftables `log prefix` to read a plain iptables/nftables firewall. |

What counts:
- **Only new inbound connection attempts:** TCP `SYN` without `ACK`, and UDP probes. Packets of connections the firewall has forgotten (`ACK`, `RST`, `FIN`) aren't attacks and are ignored. So are forwarded and outgoing packets, broadcast and multicast.
- **Retransmits:** a scanner resending to the same port within a minute counts once.
- **Repeats on one port never report an address on their own.** An app retrying, an old client or a monitoring check does that. Those attempts are recorded and shown on the dashboard.

**The counts are a sample.** UFW rate-limits its own log: at its default level it writes only a few lines a minute, in short bursts. Reports therefore say "at least N blocked connection attempts". Persistent scanners still pass 10 ports within the day.

**UFW:** logging must be on (`sudo ufw logging low`, the default once enabled).

**Plain nftables or iptables:** log dropped new connections with a prefix, and add that prefix to `log_prefixes`. nftables, as the last rule of the `input` chain:

```
tcp flags & (syn | ack) == syn limit rate 30/minute log prefix "FW-DROP: "
```

iptables, inserted just before the final `REJECT`/`DROP`:

```
iptables -I INPUT <n> -p tcp --syn -m limit --limit 30/min -j LOG --log-prefix "FW-DROP: "
```

Then in sneechbot's config:

```yaml
sources:
  ufw:
    log_prefixes: ["[UFW BLOCK]", "FW-DROP:"]
    path: /var/log/kern.log   # or: mode: journald
```

**Decoy ports and the firewall:** the honeypot only sees connections the firewall lets through, so the decoy ports must be allowed. If the firewall logs a block on a decoy port, that port turns **Down** on the dashboard with the command to fix it. It turns **Up** again once a connection gets through.

**If outgoing traffic is denied** (`ufw default deny outgoing`), allow HTTPS out (`sudo ufw allow out 443/tcp`), or reports can't reach AbuseIPDB.

### Honeypot

Under `sources: honeypot:`. sneechbot listens on decoy ports that no real service uses. Nobody legitimate connects to them, so connections there are scans.

**Ports.** Each entry under `ports:` has:
- `port`;
- `name`, which appears in reports as in `2323/telnet`;
- `categories`;
- optionally `banner`, text sent on connect, such as a fake SSH greeting;
- optionally `prompts`, which make it a fake login: the decoy answers each line typed with the next prompt.

Pick ports no real service uses. Ports below 1024 (such as 23) work too, because the systemd unit and the Docker image allow them.

**When an address is reported.** A single connection to one port is recorded but **never reported on its own**: research scanners, retries and stray clients do exactly that. Within `window`, any one of these is enough:

| Setting | Default | Meaning |
|---|---|---|
| `min_ports` | `2` | It connected to this many **different** decoy ports. Set `0` if you run only one decoy. |
| `min_connections` | `3` | It connected this many times in total, on any decoy port. At least 2. |
| `report_login_attempts` | `true` | It typed a username and then a password (blank counts) at a decoy with `prompts`. This counts on its own and adds 18 Brute-Force. An HTTP request, TLS handshake, SSH client or Redis command sent to that port isn't mistaken for a login. |
| `window` | `24h` | How long connections count. The counts survive restarts. |

**Other settings:**

| Setting | Default | Meaning |
|---|---|---|
| `listen` | `""` | The address to listen on (`""` = all). |
| `max_conns` | `64` | Concurrent connections handled. Extra ones are recorded and closed, which keeps floods harmless. |
| `read_timeout` | `5s` | How long to wait for the client to send something. |
| `max_payload` | `512` | Bytes of what the client sent that are kept and quoted in reports. |

Internet-wide research scanners (Censys, Shodan and similar) that probe several decoy ports are reported as port scans, which is accurate. To leave them alone, add their ranges to `ignore`.

---

## Dashboard

Under `web:`.

| Setting | Default | Meaning |
|---|---|---|
| `listen` | `127.0.0.1:8080` | Address and port. Keep it on `127.0.0.1`. To use another port, change it here or set `SNEECHBOT_WEB_PORT`. It must not be a decoy port. |
| `username`, `password` | `admin`, none | HTTP basic-auth login. Prefer `SNEECHBOT_WEB_PASSWORD` to putting the password here. The bot refuses to listen on a public address without a password. |
| `refresh_seconds` | `30` | Auto-refresh. `0` turns it off. |

**Reaching the dashboard from your computer:**
- **SSH tunnel** (simplest): run `ssh -L 8080:127.0.0.1:8080 <user>@<server>` on your computer, then open http://127.0.0.1:8080.
- **Your own reverse proxy** (nginx, Caddy, Traefik): with TLS, and set `SNEECHBOT_WEB_PASSWORD`.
- **Cloudflare Tunnel**, behind a Cloudflare Access login: see [cloudflare-tunnel.md](cloudflare-tunnel.md). If the dashboard is ever opened through Cloudflare with no login in front, every page shows an **Open to the internet** warning.

If the port is taken, sneechbot stops with `dashboard cannot listen on …: address already in use`. The Docker health check follows the port automatically.

---

## Storage

Under `storage:`.

| Setting | Default | Meaning |
|---|---|---|
| `path` | `/var/lib/sneechbot/sneechbot.db` | The SQLite database. |
| `retention_days` | `90` | How long raw events are kept. Firewall events use `sources.ufw.retention_days`. |
| `report_retention_days` | `365` | How long finished reports are kept. |

## Testing

`testing.allow_private_ips: true` also reports private and loopback addresses. It's for trying the bot out locally, and it is refused unless `dry_run` is on.

`log_level` (top level) can be `debug`, `info` (default), `warn` or `error`.
