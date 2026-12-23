# Troubleshooting

Start with the dashboard's **Sources** panel and the log. Every source shows **Up** or **Down**, with the reason.

```bash
sudo journalctl -u sneechbot -n 50
```

For Docker, use `docker compose logs --tail 50` instead.

**Contents**

- [It won't start](#it-wont-start)
- [A source is Down](#a-source-is-down)
- [Nothing is reported](#nothing-is-reported)
- [Reporting is paused](#reporting-is-paused)
- [Dashboard](#dashboard)
- [fail2ban](#fail2ban)
- [Building and installing](#building-and-installing)

---

## It won't start

| Message | Fix |
|---|---|
| `abuseipdb: no API key` | Put `ABUSEIPDB_API_KEY=…` in `/etc/sneechbot/sneechbot.env` (Docker: `.env`), or set `dry_run: true`. |
| `field … not found in type config…` | The config has a setting that doesn't exist, often a typo or wrong indentation. Compare with `config.example.yml`. |
| Any other config error | It names the setting and the problem, for example `sources.mail.threshold must be at least 2`. Run `sudo sneechbot verify` after fixing it. |
| `dashboard cannot listen on 127.0.0.1:8080: … address already in use` | Another program uses the port. Set `SNEECHBOT_WEB_PORT=9090` in the env file, or change `web.listen`. |
| `web.listen … is reachable from the network; set SNEECHBOT_WEB_PASSWORD` | The dashboard listens on a public address without a password. Keep it on `127.0.0.1`, or set a password. |

## A source is Down

| Message | Fix |
|---|---|
| `permission denied` | sneechbot's user can't read the log. Check with `stat -c '%U %G %a %n' /var/log/auth.log`. The systemd unit reads through the `adm` group, and Docker through group 4 (`group_add` in `docker-compose.yml`). If your logs belong to another group, change that. |
| SSH: `no such file` | There's no `/var/log/auth.log` (Debian 12+, minimal images). Set `sources.ssh.mode: journald` (systemd install), or install `rsyslog`. |
| UFW: `no such file` | There's no `/var/log/ufw.log` yet. It appears once UFW has logged a block, which takes minutes on an internet-facing server. Check that UFW is active and logging (`sudo ufw status verbose`). Without `rsyslog`, set `sources.ufw.mode: journald`. If you don't use UFW, set `sources.ufw.enabled: false`. |
| `journalctl exited` | journald mode can't run `journalctl`. The systemd unit gives access through the `systemd-journal` group. In Docker, journald mode isn't available: use log files. |
| Web: `no access log matches …` | A pattern in `sources.webserver.paths` matched no file. Check with `ls -l /var/log/nginx/` (Apache: `/var/log/apache2/`) and fix the pattern. Patterns are matched when sneechbot starts, so restart it after adding a site. |
| Web: `no such file` | The access log doesn't exist yet, or `paths` names the wrong file. nginx: `/var/log/nginx/access.log`; Apache: `/var/log/apache2/access.log`. |
| Web: `… requests skipped: the log shows Cloudflare's addresses` | The website is behind Cloudflare, and the web server logs Cloudflare's addresses instead of your visitors'. Set up nginx's `real_ip` or Apache's `mod_remoteip` as in Cloudflare's guide [Restoring original visitor IPs](https://developers.cloudflare.com/support/troubleshooting/restoring-visitor-ips/restoring-original-visitor-ips/), then restart sneechbot. |
| Mail: `no such file` | There's no `/var/log/mail.log` (Debian 12+, no `rsyslog`). Set `sources.mail.mode: journald` (systemd install). If the server doesn't run a mail server, set `sources.mail.enabled: false`. |
| Honeypot port: `address already in use` | A real service uses that port. Pick another one in `sources.honeypot.ports`, and open it in the firewall. |
| Honeypot port: `the firewall blocks this port` | The firewall logged a block on the decoy port, so attackers never reach it. Open it, for example `sudo ufw allow 2222/tcp`. It turns **Up** with the next connection that gets through. Also check your cloud provider's firewall panel. |

## Nothing is reported

Work through these in order:
1. **Is it still in dry run?** The dashboard shows a "Dry run" label, and reports are listed with status `dry_run`. Set `abuseipdb.dry_run: false`, then restart.
2. **Is it waiting?** A queued report waits until its address has been quiet for 6 hours (at most 24 hours). Check the queue on the overview: it shows when each report will go out.
3. **Are the sources Up and counting events?** See the Sources panel.
4. **Is the address below the threshold?** Look it up at `/ip/<address>` on the dashboard. An address that hasn't been reported shows the thresholds it hasn't reached.
5. **Is it ignored or trusted?** Addresses in `ignore`, private ones, and those on the dashboard's **Allowlist** page are never reported. The allowlist includes every address that logged in successfully over SSH or to your mail server, for 30 days after its last login. An address's page says if it's on the allowlist, and why.
6. **Was it reported recently?** The same address is reported at most once per `report_cooldown` (24 h).

## Reporting is paused

The dashboard shows a **Reporting paused** banner with the reason:
- **Daily budget or account quota used up:** sending resumes after the reset (00:00 UTC). Queued reports are kept. `sudo sneechbot verify report` shows your account's real limits; raise `max_reports_per_day` if it allows more.
- **The API key was rejected:** check the key in the env file, then restart. `sudo sneechbot verify` tests it.

## Dashboard

| Symptom | Fix |
|---|---|
| The browser can't connect to http://127.0.0.1:8080 | Check that the SSH tunnel is open (`ssh -L 8080:127.0.0.1:8080 …` on your computer). If you changed the port, use it on both sides. |
| **Open to the internet** warning | The page came through Cloudflare with no login in front. Add a Cloudflare Access application for the hostname, or set `SNEECHBOT_WEB_PASSWORD`. See [cloudflare-tunnel.md](cloudflare-tunnel.md). |
| *The form has expired or did not come from this dashboard* | The page was loaded before sneechbot last restarted. Reload it and click again. |
| *This request came from another site and was refused* | A button was clicked on a page that isn't the dashboard's own, or a browser extension changed the request. Open the dashboard directly and try again. |
| No buttons on the dashboard | They're turned off when the page came through Cloudflare with no login in front, since anyone could click them. Add a Cloudflare Access application for the hostname; see [cloudflare-tunnel.md](cloudflare-tunnel.md). |
| Country, network and score are empty | Lookups run after a report is made, when an API key is set and `enrich` is on. They also wait for the lookup budget. |
| Few firewall events | Expected: UFW logs only a sample (a few lines a minute). |

## fail2ban

| Symptom | Fix |
|---|---|
| fail2ban won't start: *have not found any log file for sshd jail* | There's no `auth.log`. Under `[sshd]` in `/etc/fail2ban/jail.local`, add `backend = systemd` and `journalmatch = _SYSTEMD_UNIT=ssh.service + _SYSTEMD_UNIT=sshd.service + _COMM=sshd + _COMM=sshd-session`, then restart fail2ban. |
| fail2ban bans nothing | Check `sudo fail2ban-client status sshd`. If SSH runs on another port, set `port = <your port>` under `[sshd]`. |
| Bans don't reach sneechbot | sneechbot reads `/var/log/fail2ban.log`. Check that `logtarget` in `/etc/fail2ban/fail2ban.conf` (or `fail2ban.local`) points there. |
| Addresses reported twice | fail2ban's own `abuseipdb` action is on as well. Turn it off: sneechbot already reports the bans. |

## Building and installing

| Symptom | Fix |
|---|---|
| `make: command not found` | `sudo apt install -y make git` |
| `go: command not found`, or `go.mod requires go >= 1.26` | Install Go from go.dev; see [SETUP.md, step 7.1](SETUP.md#71-install-go). |
| `sudo make build` fails to find Go | Build without `sudo` (`make build`). Only `sudo make install` needs root. |
| `cannot stat 'bin/sneechbot'` during `make install` | Run `make build` first, in the project folder. |
