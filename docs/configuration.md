# Configuration

sneechbot reads one YAML file:
- the systemd install uses `/etc/sneechbot/config.yml`;
- the Docker install uses `config.yml` next to `docker-compose.yml`.

`sudo sneechbot setup` writes a short one that fits your server. Everything that isn't in the file has its default. [`config.example.yml`](../config.example.yml) lists every setting with its default and a comment, and this page explains them by topic.

**Contents**

- [Secrets and environment variables](#secrets-and-environment-variables)
- [Reporting to AbuseIPDB](#reporting-to-abuseipdb)
- [Addresses that are never reported](#addresses-that-are-never-reported)
  - [Trusting successful logins](#trusting-successful-logins)
- [Sources](#sources)
  - [SSH](#ssh)
  - [fail2ban](#fail2ban)
  - [Firewall: UFW, iptables, nftables](#firewall-ufw-iptables-nftables)
  - [Web server (nginx, Apache)](#web-server-nginx-apache)
  - [Mail server (Postfix, Dovecot)](#mail-server-postfix-dovecot)
  - [Honeypot](#honeypot)
- [Dashboard](#dashboard)
  - [Dashboard actions](#dashboard-actions)
- [Alerts](#alerts)
- [Storage](#storage)
- [Testing](#testing)

After changing the file, restart sneechbot: `sudo systemctl restart sneechbot`, or `docker compose restart` for Docker. To check a config without starting the bot, run `sudo sneechbot verify`.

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
| `SNEECHBOT_DISCORD_WEBHOOK` | Where [alerts](#alerts) go on Discord: a webhook URL. |
| `SNEECHBOT_TELEGRAM_TOKEN`, `SNEECHBOT_TELEGRAM_CHAT` | Alerts on Telegram: your bot's token, and the ID of the chat. |
| `SNEECHBOT_NTFY_URL`, `SNEECHBOT_NTFY_TOKEN` | Alerts on ntfy: the address of the topic, and an access token if the topic needs one. |
| `SNEECHBOT_DRY_RUN` | `true` forces a dry run, whatever the file says. |
| `SNEECHBOT_CONFIG` | Path of the config file, if not the default. |
| `CLOUDFLARE_TUNNEL_TOKEN` | Docker only: the token for the optional Cloudflare Tunnel container. |

Where to put them:
- **systemd install:** in `/etc/sneechbot/sneechbot.env`, which only root can read. The service loads it. So do the commands you run by hand (`sudo sneechbot verify`, `sudo sneechbot check`), which read the `sneechbot.env` next to the config file.
- **Docker:** in `.env` next to `docker-compose.yml`. After changing it, run `docker compose up -d`: only then does the container get the new values.

---

## Reporting to AbuseIPDB

All of these are under `abuseipdb:`.

| Setting | Default | Meaning |
|---|---|---|
| `dry_run` | `true` | Detect and record everything, and show the exact comment of each report, but send nothing. Turn it off once the reports look right. |
| `report_cooldown` | `24h` | Report the same address at most once in this period (minimum `15m`; AbuseIPDB refuses repeats within 15 minutes). |
| `quiet_period` | `6h` | A queued report is sent once its address has been quiet for this long, so the report covers the whole attack. `0s` sends as soon as a threshold is crossed. If you shorten it, reports that are already waiting keep their planned time. |
| `max_wait` | `24h` | An address that never goes quiet is reported once it has been active this long, counted from its first event. |
| `pending_max_age` | `24h` | A report still unsent this long after `max_wait` (because the daily limit is used up, or AbuseIPDB can't be reached) is dropped. |
| `max_reports_per_day` | `950` | sneechbot's own daily cap. It also never exceeds your account's real limit, which AbuseIPDB reports with every response. |
| `enrich` | `true` | Look reported addresses up (country, ISP, usage type, score) for the dashboard. |
| `enrich_ttl` | `24h` | Look the same address up at most once in this period. |
| `max_checks_per_day` | `950` | Daily cap on lookups. The account's lookup limit applies too. |
| `check_max_age_days` | `90` | How many days of AbuseIPDB reports a lookup considers. |
| `comment_suffix` | `Automatically reported by sneechbot.` | The last sentence of every report comment. |
| `redact` | `[]` | Text that must never appear in a public report; it's replaced with `[redacted]`. The server's hostname and network addresses are added automatically. Add your domains, and their names without the ending too (`example.com` and `example`), because bots try those as usernames. Add your public IP if the server is behind cloud NAT (AWS, Google Cloud, Azure, Oracle). |

The free AbuseIPDB plan allows 1,000 reports and 1,000 lookups a day. `sudo sneechbot verify report` prints your account's real limits next to sneechbot's caps. If your account allows more, raise the caps.

---

## Addresses that are never reported

`ignore:` lists addresses and networks that sneechbot never reports. Their events aren't even stored, and their logins aren't listed. `sneechbot setup` adds the address you're connected from. Add:
- your own IPs, and your office or VPN ranges;
- any monitoring service that connects to SSH or scans the server.

```yaml
ignore:
  - 198.51.100.7
  - 198.51.100.0/24
  - 2001:db8:1234::/48
```

Private, loopback, link-local, CGNAT (`100.64.0.0/10`) and documentation ranges are always ignored. AbuseIPDB wouldn't accept them anyway.

Single addresses can also be ignored from the dashboard, without editing the config: see [Dashboard actions](#dashboard-actions).

### Trusting successful logins

Under `trust:`. An address that **logs in successfully** is never reported, so mistyping your own password a few times never gets your own IP reported. This covers SSH (`Accepted password/publickey …`) and, when the mail source is on, mail logins.

| Setting | Default | Meaning |
|---|---|---|
| `successful_logins` | `true` | Trust addresses that log in successfully. Any queued report for the address is cancelled, its counts are reset, and its later events are ignored. |
| `duration` | `720h` (30 days) | How long the trust lasts after each login. Each new login extends it. Between `1h` and `8760h`. |
| `max_failures` | `10` | A password login after this many failed ones within 24 hours earns no trust; see below. |

The overview shows **Recent successful logins**, and the Allowlist page lists every trusted address. That's also a security signal: an address you don't recognise there means someone else logged in.

**When a login looks like a break-in.** An attacker who guesses a password also logs in successfully. So a login **with a password** earns no trust when its address:
- failed to log in `max_failures` times within the last 24 hours, or
- tried 5 different usernames that don't exist within the last 24 hours, or
- was reported within the last 30 days.

Its report stays queued, and every dashboard page shows a red **Possible break-in** warning until you answer it:
- **That was me** trusts the address and cancels its report.
- **Not me** closes the warning. The address is reported, and never earns trust again. Its page lists [what to do now](troubleshooting.md#someone-broke-in).

If you mistype your own password that often, press **That was me** within a few hours. Otherwise your address can be reported.

Logins with an SSH key are trusted even then, because a key can't be guessed. The exception is an address that already has a warning, or that you answered with **Not me**: attackers often leave a key of their own behind. The warning also works with `successful_logins: false`. It can't catch everything: someone who guesses right within a few tries looks just like you, so check the login list now and then.

---

## Sources

Each source has `enabled: true/false`. Its status (**OK** or **Down**, with a reason) shows in the dashboard's **Sources** panel.

### SSH

Under `sources: ssh:`. Reads failed logins from sshd's log.

| Setting | Default | Meaning |
|---|---|---|
| `mode` | `file` | `file` reads `path`. `journald` reads the systemd journal (systemd install only), for servers without `/var/log/auth.log`. |
| `path` | `/var/log/auth.log` | The SSH log file. It's `/var/log/secure` on RHEL, Rocky and Alma, where it's readable only by root, so use `journald` there. |
| `threshold`, `window` | `5`, `10m` | This many failed logins within the window trigger a report. |
| `daily_threshold` | `20` | Catches attackers who try too slowly for `threshold`: this many failed logins with a password within 24 hours. `0` turns it off. |
| `daily_usernames` | `5` | The same for this many **different** usernames that don't exist on your server. `0` turns it off. |
| `categories` | `[18, 22]` | Brute-Force, SSH. |
| `scan_threshold` | `3` | Connections that never complete the SSH handshake (scanners), within the window. |
| `scan_categories` | `[14, 22]` | Port Scan, SSH. |
| `include_usernames` | `invalid_only` | List the **non-existent** usernames an attacker tried in the report. `none` lists none. Real account names are never listed. |
| `from_start` | `false` | On the first start, also read what's already in the file, up to 7 days back. Later starts always continue where sneechbot stopped. |

What counts as a failed login:
- **Every wrong password, once.** sshd writes up to four lines about one try, and rsyslog can merge several tries into "message repeated 5 times"; sneechbot counts the tries, not the lines. Tries on accounts that exist but may not log in (`AllowUsers`, `DenyUsers`) count as well.
- **A connection that gives up without trying a password,** for example because its key was refused, counts once. It counts toward `threshold`, but not toward `daily_threshold`: a backup job of your own with a broken key looks the same.

What counts as a scan: something other than SSH sent to the port, a bad protocol version, or no matching key exchange. A client that only connects and leaves isn't counted on current OpenSSH versions, since uptime monitors do that too.

### fail2ban

Under `sources: fail2ban:`. Reads bans from fail2ban's own log. Every `Ban` counts; `Restore Ban` (after a fail2ban restart) and `Unban` don't.

| Setting | Default | Meaning |
|---|---|---|
| `path` | `/var/log/fail2ban.log` | fail2ban's log file. That's its default on Debian and Ubuntu. |
| `jails` | built-in map | AbuseIPDB categories per jail. Wildcards work and the longest match wins. Built in are `sshd` → 18,22; `sshd-ddos` → 4,22; `recidive` → 15,18; `nginx-http-auth` → 18,21; `nginx-botsearch` → 19,21; `nginx-*` and `apache-*` → 21; `postfix*` → 11,18; `dovecot` → 18; FTP jails → 5,18. Your entries are added to these. |
| `default_categories` | `[15]` | Hacking, for any other jail. |
| `ignore_jails` | `[]` | More jails whose bans are never reported. Wildcards work. |

**Some jails are left out by themselves,** because AbuseIPDB accepts only completed TCP connections:
- jails that read a firewall's or port-scan detector's log: names containing `ufw`, `iptables`, `nftables`, `firewall` or `portscan`, and `psad`, `portsentry` and `scanlogd`;
- jails for services that mostly use UDP, where the sender's address can be forged: `named`, `bind9`, `nsd`, `asterisk`, `freeswitch`, `kamailio`, `openvpn`, `wireguard` and `counter-strike`.

If such a service only uses TCP on your server, add its jail to `jails`, and its bans count again. If you run one of these jails together with `recidive`, add `recidive` to `ignore_jails`: it also bans addresses that only those jails banned.

Don't also turn on fail2ban's own `abuseipdb` action, or both would report the same addresses.

### Firewall: UFW, iptables, nftables

Under `sources: ufw:`. Reads connection attempts the firewall **blocked** and shows them on the dashboard. **They are never reported:** AbuseIPDB's [reporting policy](https://www.abuseipdb.com/reporting-policy) accepts only completed TCP connections, and a blocked one never completed. To catch port scanners, open the [honeypot](#honeypot)'s decoy ports.

| Setting | Default | Meaning |
|---|---|---|
| `mode` | `file` | `file` reads `path`. `journald` reads kernel messages from the journal (`journalctl -k`), for servers without `rsyslog`. |
| `path` | `/var/log/ufw.log` | UFW's log, written by `rsyslog`. Plain iptables/nftables messages are in `/var/log/kern.log`. |
| `include_udp` | `true` | Also record UDP probes. UDP replies (from source ports below 1024, and a few known high ones) are left out. |
| `ignore_ports` | `[]` | Blocked ports that aren't recorded, for example a service you closed but that old clients still try. |
| `retention_days` | `14` | Firewall events are kept for less time than others: a busy firewall logs a lot. |
| `log_prefixes` | `["[UFW BLOCK]"]` | Kernel log prefixes of blocked packets. Add your own iptables `LOG --log-prefix` or nftables `log prefix` to read a plain iptables/nftables firewall. |

`min_ports`, `window` and `categories` from older versions do nothing any more. You can delete them; `sneechbot verify` tells you if your config still has them.

What is recorded:
- **Only new inbound connection attempts:** TCP `SYN` without `ACK`, and UDP probes. Packets of connections the firewall has forgotten (`ACK`, `RST`, `FIN`) aren't attacks and are ignored. So are forwarded and outgoing packets, broadcast and multicast.
- **Retransmits:** a scanner resending to the same port within a minute counts once.

**The counts are a sample.** UFW rate-limits its own log: at its default level it writes only a few lines a minute, in short bursts.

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

**Decoy ports and the firewall:** the honeypot only sees connections the firewall lets through, so the decoy ports must be allowed. If the firewall logs a block on a decoy port, that port turns **Down** on the dashboard with the command to fix it. It turns **OK** again once a connection gets through.

**If outgoing traffic is denied** (`ufw default deny outgoing`), allow HTTPS out (`sudo ufw allow out 443/tcp`), or reports can't reach AbuseIPDB.

### Web server (nginx, Apache)

Under `sources: webserver:`. Off by default: turn it on if the server runs a website. It reads access logs in the **combined** or **common** format, which are the defaults of nginx and Apache. A format of your own must start the same way: address, two more fields, `[time]`, `"request"`, status.

| Setting | Default | Meaning |
|---|---|---|
| `enabled` | `false` | Turn the source on. |
| `paths` | `[/var/log/nginx/access.log]` | Access logs to read. Apache's is `/var/log/apache2/access.log`. Globs work, for example `/var/log/nginx/*access.log` for one log per site; new files that match are picked up within a minute. |
| `probe_threshold` | `3` | This many **different** suspicious requests or probes within `window` trigger a report. At least 2. |
| `window` | `24h` | How long they count. The counts survive restarts. |
| `categories` | `[21]` | Web App Attack, for exploit attempts and suspicious requests. |
| `probe_categories` | `[19, 21]` | Bad Web Bot and Web App Attack, for probes. |
| `ignore_paths` | `[]` | Path prefixes that are legitimate on your site and never count, for example `[/wp-login.php]` on a WordPress site. |

What counts:
- **An exploit attempt counts on its own.** That is only what no visitor ever sends: a complete Log4Shell payload (in the URL or the User-Agent), Shellshock, injected shell commands, SQL or PHP code, paths that climb out of the website's folder, and exploits for PHPUnit, ThinkPHP and Laravel Ignition. It also covers attack tools that name themselves in the User-Agent, such as sqlmap, nikto, nuclei and wpscan. Research scanners such as zgrab and Censys are not attack tools and aren't counted.
- **Known router and camera exploits** (such as `/boaform/` and `/GponForm/`) count on their own too, but only if your server refused the request.
- **A suspicious request counts together with others.** It carries a payload, but where a visitor could have put it: in a search box, or in a link that someone prepared. All script tags (XSS) are in this group, because the browser that sends one can belong to the victim.
- **A probe for a sensitive path counts together with others,** and only if your server refused it (400, 403, 404, 405, 410 or 444). Sensitive paths include `/.env`, `/.git/`, phpMyAdmin, admin consoles, and backups or database dumps. A path your server served (200), or asked a password for (401), never counts. Several pages of one application are one probe, and so are paths that old links lead to, such as `/wp-login.php` and `/cgi-bin/`.
- **These never count:** ordinary 404s, words such as `union select` or `/etc/passwd` in a search or a page title, and a `../` in an ordinary link.

**Behind Cloudflare** (or another proxy), your web server logs the proxy's address instead of the visitor's. Requests logged with Cloudflare's addresses are skipped, so Cloudflare is never reported, and the source turns **Down** with this explanation until the log shows real addresses. A local reverse proxy (`127.0.0.1`) is already ignored as a private address.

To log the visitors' addresses, set up nginx's `real_ip` module or Apache's `mod_remoteip`, as in Cloudflare's guide [Restoring original visitor IPs](https://developers.cloudflare.com/support/troubleshooting/restoring-visitor-ips/restoring-original-visitor-ips/). If the site comes through a Cloudflare Tunnel, trust `127.0.0.1` there instead of Cloudflare's ranges. Then turn the source on.

### Mail server (Postfix, Dovecot)

Under `sources: mail:`. Off by default: turn it on if the server runs a mail server.

| Setting | Default | Meaning |
|---|---|---|
| `enabled` | `false` | Turn the source on. |
| `mode` | `file` | `file` reads `path`. `journald` reads the journal of the `postfix*` and `dovecot*` units (systemd install only). |
| `path` | `/var/log/mail.log` | The mail log. |
| `threshold`, `window` | `5`, `10m` | This many failed logins within the window trigger a report. |
| `categories` | `[18]` | Brute-Force. |

What counts:
- **Failed logins:** Postfix SMTP AUTH (`SASL … authentication failed`, on port 25 and submission) and Dovecot IMAP, POP3, submission and ManageSieve (`auth failed`). Every wrong password counts, also when one log line stands for several.
- **Successful logins:** Postfix `sasl_username` and Dovecot `Login:` make the address trusted (see [Trusting successful logins](#trusting-successful-logins)).
- **No usernames:** mail usernames are often real email addresses of your users, so they're never stored or reported.

### Honeypot

Under `sources: honeypot:`. sneechbot listens on decoy ports that no real service uses. Nobody legitimate connects to them, so connections there are scans.

| Default decoy | Looks like |
|---|---|
| `23`, `2323` | telnet, with a fake login |
| `1433` | Microsoft SQL Server |
| `2222` | SSH |
| `3389` | Windows remote desktop (RDP) |
| `5555` | Android debugging (ADB) |
| `8088` | a web server |

Three things to know about them:
- **Open them in your firewall,** or attackers never reach them: `sudo ufw allow 23,1433,2222,2323,3389,5555,8088/tcp`.
- **Leave out a decoy whose port you need,** for example with `skip_ports: [2222, 3389]`. If a decoy starts before the real program, the program can't use its port. `sneechbot setup` leaves out the ports that are in use when it first runs.
- **Your hosting company may send you a warning about port 23.** [Shadowserver](https://shadowserver.org/hp-rewrite/0feb5406cedd9a8459768229924af060) looks for open telnet ports on the whole internet every day and tells network owners. It's only the decoy: nobody can log in there. `skip_ports: [23]` turns it off.

**A `ports:` list in your `config.yml` replaces the one above.** You need it only to add or change a decoy. With it, you don't get the decoys that later versions add. Configs from older versions have such a list: to get all default decoys, delete `ports:` and the entries below it, and open the new ports in your firewall.

Each entry under `ports:` has:
- `port`;
- `name`, which appears in reports as in `2323/telnet`;
- `categories`;
- optionally `banner`, text sent on connect, such as a fake SSH greeting;
- optionally `prompts`, which make it a fake login: the decoy answers each line typed with the next prompt;
- optionally `protocol: http`, which makes it a fake **web server**. It answers every request with a plain nginx-style 404, and records the request line and User-Agent. Anything there that looks like an attack counts on its own, even what a real website's visitor could send (see [Web server](#web-server-nginx-apache)), and adds 21 Web App Attack. The default config has an HTTP decoy on port **8088**.

Ports below 1024 (such as 23) work too, because the systemd unit and the Docker image allow them.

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
| `skip_ports` | `[]` | Decoys that stay closed, by port. |
| `listen` | `""` | The address to listen on (`""` = all). |
| `max_conns` | `64` | Concurrent connections handled. Extra ones are recorded and closed, which keeps floods harmless. |
| `read_timeout` | `5s` | How long to wait for the client to send something. |
| `max_payload` | `512` | Bytes of what the client sent that are kept and quoted in reports. The web decoy always reads up to 4 KB, to recognise long exploit requests. |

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

### Dashboard actions

The dashboard can change what the bot does, without editing the config:

| Where | Button | Effect |
|---|---|---|
| An address's page | **Never report this address** (with an optional note) | Adds it to the allowlist until removed, cancels its queued report and resets its counts. |
| An address's page | **Stop ignoring** / **Remove the trust** | Takes it off the allowlist; its next attacks count again. |
| A queued report (address page or overview queue) | **Send now** | Sends it without waiting for the address to go quiet. |
| A queued report | **Cancel** | Cancels it and resets the address's counts, so it's only reported if it attacks again. |
| **Possible break-in** warning | **That was me** | Trusts the address like after any login, and cancels its queued report. |
| **Possible break-in** warning | **Not me** | Closes the warning and queues a report if there is none yet. The address never earns trust. |
| **Allowlist** page | **Add an address**, **Remove** | Manage ignored and trusted addresses. |

The buttons are protected:
- **A form token:** every form carries a token another site can't read, and requests from other sites are refused.
- **Your password:** when one is set, actions need it.
- **Cloudflare without a login:** actions are refused entirely when the dashboard is opened through Cloudflare with no login in front.
- **Logging:** every action is written to sneechbot's log.

Addresses added here are single IPs. For networks, use `ignore` in the config.

---

## Alerts

sneechbot can write to you on **Discord, Telegram or [ntfy](https://ntfy.sh/)**, so you don't have to open the dashboard to know that something needs you. `sudo sneechbot setup` helps you connect one; to do it by hand, or with Docker, see the [setup guide](SETUP.md#alerts-on-your-phone). You can use several at once.

Alerts are off until you put a chat service into the [env file](#secrets-and-environment-variables). Then you get these messages, unless you change them under `notify:`:

| Setting | Default | Message |
|---|---|---|
| `break_in` | `true` | **Possible break-in**, within seconds: an address logged in with a password after it behaved like an attacker. See [When a login looks like a break-in](#trusting-successful-logins). |
| `problems` | `true` | **Problem**, and **Works again** once it's over: a log can't be read, a decoy port doesn't work, or the database can't be written, each for 5 minutes; AbuseIPDB can't be reached for an hour; or AbuseIPDB rejects your API key (at once). |
| `daily_summary` | `true` | **Daily summary**: what doesn't work, reports sent and waiting, events by source, and logins from new addresses. |
| `summary_time` | `"08:00"` | When the summary comes, in the server's time zone. |
| `new_login` | `false` | **Login from a new address**, within seconds: any other address that logs in for the first time, over SSH or to your mail server. Useful if few people log in. |
| `server_name` | none | Added to every title, to tell several servers apart. |
| `dashboard_url` | none | The address you open the dashboard at, such as `https://sneechbot.example.com`. Every message then links to the right page. |

Test it with `sudo sneechbot verify notify` (Docker: `docker compose exec sneechbot sneechbot verify notify`), which sends a message to every service you set up. Then restart sneechbot.

**Good to know:**
- **No summary one morning?** Then something is wrong: a program that isn't running can't write to you. The same goes for a server without internet.
- **Messages don't get lost.** If a chat service is down, its messages wait and are tried again, for up to 7 days (a summary: 24 hours), also after a restart.
- **They don't pile up either.** Break-ins that come close together share one message, and one problem gets at most one message an hour.
- **What's in them:** never passwords, account names or your server's addresses. A login message names the address that logged in. If that was you, it's your own.
- **A source you don't use** counts as a problem if it's on, for example fail2ban when it isn't installed. Turn it off under [Sources](#sources).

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
