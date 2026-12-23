# How it works

This page explains what sneechbot does with what it sees: from a log line to a report on AbuseIPDB.

**Contents**

- [The pipeline](#the-pipeline)
- [When an address is reported](#when-an-address-is-reported)
- [What a report contains](#what-a-report-contains)
- [Privacy safeguards](#privacy-safeguards)
- [AbuseIPDB limits and errors](#abuseipdb-limits-and-errors)
- [Alerts](#alerts)
- [Reliability](#reliability)

---

## The pipeline

```
auth.log / journald ─┐
fail2ban.log ────────┤
ufw.log / kernel ────┤
web access logs ─────┤
mail.log ────────────┼─► events ─► detector ──────────► queue ─► reporter ─► AbuseIPDB /report
honeypot ports ──────┘     │      (threshold within     (waits for (cooldown, daily budget,
                           │       a window, per IP)    6 h quiet,  retries, 429 pauses)
                           │                            max 24 h)
                           ▼                                         │
                        SQLite ◄─────────── lookups (/check) ◄───────┘
                           │
                           ▼
                       dashboard
```

1. **Sources** turn log lines and honeypot connections into *events*, each with an address, a kind and details.
2. Every event is **stored**. The **detector** counts events per address and per rule, within a time window.
3. When an address crosses a threshold, a report is **queued**. It then **waits** while the address is active (see below).
4. The **reporter** sends it to AbuseIPDB, respecting the cooldown and your daily limits. Afterwards the address is **looked up** on AbuseIPDB for the dashboard: country, network, score.

## When an address is reported

| Source | What counts | Threshold (defaults) | Categories |
|---|---|---|---|
| SSH | Failed logins | 5 in 10 min, or 20 in 24 h | 18 Brute-Force, 22 SSH |
| SSH | Different usernames that don't exist | 5 in 24 h | 18 Brute-Force, 22 SSH |
| SSH | Scanners: no valid SSH handshake | 3 in 10 min | 14 Port Scan, 22 SSH |
| fail2ban | Every `Ban` | 1 | per jail, e.g. `sshd` → 18, 22 |
| Firewall | Blocked new connection attempts | never reported, only shown | |
| Web server | Exploit attempts that no visitor would send | 1 | 21 Web App Attack |
| Web server | Requests that look like an attack; probes for sensitive paths your server refused | 3 **different** ones in 24 h | 21 Web App Attack; probes 19 Bad Web Bot + 21 |
| Mail server | Failed Postfix/Dovecot logins | 5 in 10 min | 18 Brute-Force |
| Honeypot | Connections to decoy ports | 2 different ports, 3 connections, a login attempt, or an exploit on the HTTP decoy, in 24 h | 14 plus the port's own (22 SSH, 23 IoT); 18 for a login; 21 for an exploit |

A single connection to one decoy port, or an ordinary 404 on your website, is recorded but never reported on its own. [configuration.md](configuration.md#sources) has the details for each source.

**Every wrong SSH password counts once,** however many lines sshd writes about it, and also when the log only says "message repeated 2 times". Tries on existing accounts that may not log in (`AllowUsers`) count too. A connection that gives up without trying a password, for example because its key was refused, counts once toward the 5 in 10 minutes. It doesn't count toward the 20 a day, because a backup job of your own with a broken key looks the same.

**Counts survive a restart.** The rules that look back 24 hours are filled again from the database. Attacks that were already reported, or whose report you cancelled, don't count again.

**Visitors of your website aren't reported for odd requests.** People search for "union select", and statistics scripts such as Matomo send along page titles like "What is /etc/passwd?". So sneechbot looks at how a payload sits in a request, not at words. Anything a visitor could send too, for example by following a link someone prepared, needs 3 different requests. [configuration.md](configuration.md#web-server-nginx-apache) has the details.

**Connections your firewall blocked never go into a report.** AbuseIPDB's [reporting policy](https://www.abuseipdb.com/reporting-policy) accepts only TCP connections that were completed, and no UDP. A blocked packet never became a connection, and its sender can be forged. sneechbot shows them on the dashboard, and catches port scanners with decoy ports, where connections do complete.

**Addresses that log in successfully are never reported.** A successful SSH or mail login trusts the address for 30 days. Its queued report is cancelled and its counts are reset, so mistyping your own password never gets your own IP reported. The dashboard lists these logins, and an address you can't place there means someone else logged in. The dashboard can also ignore any address by hand.

**A login that looks like a guessed password earns no trust.** If an address logs in with a password after 10 failed logins or 5 different made-up usernames within 24 hours, or within 30 days of being reported, its report stays queued, and every dashboard page shows a **Possible break-in** warning. You answer it with **That was me** or **Not me**; see [configuration.md](configuration.md#trusting-successful-logins).

**Each report waits until the attack is over**, so it can describe all of it:
- it's sent once the address has been **quiet for 6 hours** (`quiet_period`);
- an address that keeps going is reported once it has been **active for 24 hours** (`max_wait`, from its first event).

Everything the address does meanwhile, on any source, goes into that one report. Each address is reported at most once per cooldown (24 h).

## What a report contains

The comment is built from every event in the episode, plus the day before it began, but nothing an earlier report already covered. It includes:
- **The span:** when the activity started and ended, the number of events, how many hours it was active in, and its busiest hour.
- **SSH:** failed logins and their rate, and the number of non-existent usernames, with the most-tried ones and their counts.
- **Scanners:** connections that never completed the SSH handshake, and how they failed.
- **Web:** malicious requests, the sensitive paths probed, the kinds of exploit and attack pattern (for example "Log4Shell (x2), path traversal"), and one example request.
- **Mail:** failed logins, their rate, and how many per protocol (SMTP, IMAP …).
- **Honeypot:** the decoy ports hit, login attempts, exploit attempts on the HTTP decoy, and what the client sent.
- **fail2ban:** bans and jails.

It never exceeds AbuseIPDB's 1,024-character limit, and the closing signature is always kept. Example (one line, wrapped here):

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

The report's timestamp on AbuseIPDB is the time the activity began, which is what AbuseIPDB asks for.

The events are counted as they're read from the database, so even a day of brute force with hundreds of thousands of attempts uses little memory.

## Privacy safeguards

- **Nothing raw:** reports never include raw log lines or the names of **real** accounts. Only SSH usernames that don't exist on your server are listed, and `include_usernames: none` turns even that off. Mail usernames are never stored at all.
- **Your names are redacted:** the server's hostname and network addresses, plus anything under `abuseipdb.redact`, are replaced with `[redacted]`. That includes text the attacker sent, such as honeypot payloads.
- **Unreportable addresses are skipped:** private, loopback, link-local, CGNAT and documentation addresses are never reported, and nor is anything under `ignore`.
- **Usernames can't frame an innocent address.** They're chosen by the attacker, so the SSH parser always takes the IP from the part of the line sshd writes itself, and the Dovecot parser takes the `rip=` that Dovecot writes after the username. A username crafted to contain an address can't get that address reported. The same goes for other text clients choose, such as the HELO name in a mail log: it's never mistaken for a login or a failed login.
- **Cloudflare is never reported.** A website behind Cloudflare logs Cloudflare's addresses unless the web server restores visitors' real ones. Such requests are skipped.
- **The dashboard is private by default:** it listens only on `127.0.0.1`. It refuses a public address without a password, and warns when it's reached through Cloudflare with no login in front.

## AbuseIPDB limits and errors

**Before every report,** sneechbot checks two counts and sends nothing if either is used up:
- **its own daily budget** (`max_reports_per_day`), counted in the database, so restarts don't reset it;
- **your account's remaining quota,** which AbuseIPDB sends with every response. This also covers other tools that use the same key.

Lookups are checked the same way. Both daily counts reset at 00:00 UTC, like AbuseIPDB's.

**How AbuseIPDB's answers are handled:**

| AbuseIPDB's answer | What sneechbot does |
|---|---|
| Daily limit reached (`429`) | Pauses sending until AbuseIPDB's reset time. Queued reports are kept. |
| "You can only report the same IP address once in 15 minutes" (`429`) | Records the report as *skipped*. |
| No answer, or a server error (`5xx`) | Pauses sending and tries again: after 30 seconds, then less and less often, at least once an hour. Queued reports are kept for up to 48 hours (`max_wait` + `pending_max_age`). |
| Key rejected (`401`/`403`) | Pauses for an hour and shows a banner on the dashboard. |

`sneechbot verify report` tests the report path without publishing anything. It reports `127.0.0.2`, which AbuseIPDB provides for testing and which answers with the simulated 15-minute limit.

## Alerts

If you set up Discord, Telegram or ntfy, sneechbot checks every 10 seconds whether there's something to tell you. [Configuration](configuration.md#alerts) lists the messages.

- **Small hiccups stay quiet.** A log or decoy port must fail for 5 minutes before you hear about it, and AbuseIPDB must be away for an hour, since reports wait and nothing is lost. A problem counts as solved after one good minute.
- **A decoy port works again** only once a connection has arrived. That it's open says nothing about the firewall in front of it.
- **Every service has its own queue,** kept in the database. A slow or broken chat service never delays detection, reports or the other services. Failed messages are tried again after 30 seconds, then less often, at least every 10 minutes. A message that arrives late says when it was written.
- **Your secrets stay secret.** A webhook URL, a bot token and a topic name are like passwords, so they never appear in the log, on the dashboard or in an error message.

## Reliability

- **While sneechbot is stopped,** your logs go on. It remembers how far it read every log file and the systemd journal, and catches up at the next start, up to 7 days back. If a log was rotated meanwhile, it finishes the old file first, for example `auth.log.1`. (Compressed files such as `auth.log.2.gz` aren't read.)
- **Lines read late** count at the time written in the log. A few typos spread over two days don't look like one attack.
- **A full disk,** or a database that can't be written for another reason: sneechbot stops reading logs and sending reports until it can store what it does, and then catches up. Without that, it would forget which reports it had sent, and send them again. The honeypot can't catch up: connections that arrive meanwhile are lost once 4,096 of them wait.
- **Rotation and truncation** while it's running are handled like in `tail -F`.
- **Restarts** don't reset counts: they're rebuilt from the database at startup. Addresses already reported stay in their cooldown.
- **Bursts:** log sources slow down rather than drop events. The honeypot handles at most 64 connections at once, and records and closes the rest.
- **Memory:** about 20–40 MB in normal use. The detector tracks up to 100,000 addresses at once. If that fills up, addresses seen only once, more than an hour ago, are forgotten first.
- **Storage** is a single SQLite file. Events are kept 90 days (firewall events 14), and reports 365.
