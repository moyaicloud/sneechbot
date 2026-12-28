# Troubleshooting

Start with the dashboard's **Sources** panel and the log. Every source shows **OK** or **Down**, with the reason.

```bash
sudo journalctl -u sneechbot -n 50
```

For Docker, use `docker compose logs --tail 50` instead.

**Contents**

- [It won't start](#it-wont-start)
- [A source is Down](#a-source-is-down)
- [Nothing is reported](#nothing-is-reported)
- [Reporting is paused](#reporting-is-paused)
- [Someone broke in](#someone-broke-in)
- [Alerts don't arrive](#alerts-dont-arrive)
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
| `journalctl exited: …` | sneechbot can't read the systemd journal. If it says *there is nothing in the journal that sneechbot may read*, its user isn't in the right group: run `sudo sneechbot setup` again, which repairs the service. In Docker, journald mode isn't available: use log files. |
| Web: `no access log matches …` | A pattern in `sources.webserver.paths` matched no file. Check with `ls -l /var/log/nginx/` (Apache: `/var/log/apache2/`) and fix the pattern. New files are picked up within a minute. |
| Web: `no such file` | The access log doesn't exist yet, or `paths` names the wrong file. nginx: `/var/log/nginx/access.log`; Apache: `/var/log/apache2/access.log`. |
| Web: `… requests skipped: the log shows Cloudflare's addresses` | The website is behind Cloudflare, and the web server logs Cloudflare's addresses instead of your visitors'. Set up nginx's `real_ip` or Apache's `mod_remoteip` as in Cloudflare's guide [Restoring original visitor IPs](https://developers.cloudflare.com/support/troubleshooting/restoring-visitor-ips/restoring-original-visitor-ips/), then restart sneechbot. |
| Mail: `no such file` | There's no `/var/log/mail.log` (Debian 12+, no `rsyslog`). Set `sources.mail.mode: journald` (systemd install). If the server doesn't run a mail server, set `sources.mail.enabled: false`. |
| Database: `database or disk is full`, `disk I/O error`, `attempt to write a readonly database` | sneechbot can't store anything. It stops reading and reporting until it can, and then catches up with the logs, so nothing is lost. Check the free space with `df -h /var/lib/sneechbot`, and see [Free some disk space](#free-some-disk-space). |
| Honeypot port: `address already in use` | A real program uses that port. Leave the decoy out with `skip_ports: [<port>]` under `sources:` → `honeypot:`. |
| Honeypot port: `the firewall blocks this port` | The firewall logged a block on the decoy port, so attackers never reach it. Open it, for example `sudo ufw allow 2222/tcp`. It turns **OK** with the next connection that gets through. Also check your cloud provider's firewall panel. |

### Free some disk space

See what takes the most space:

```bash
sudo du -xh / --max-depth=2 2>/dev/null | sort -h | tail -15
```

The usual ones on a small server are old journal files (`sudo journalctl --vacuum-size=200M`), downloaded packages (`sudo apt clean`) and unused Docker images (`docker image prune`). sneechbot's own database is `/var/lib/sneechbot/sneechbot.db`; to make it smaller, lower `storage.retention_days` and `sources.ufw.retention_days`.

## Nothing is reported

Work through these in order:
1. **Is it still in dry run?** The dashboard shows a "Dry run" label, and reports are listed with status `dry_run`. Change `dry_run` to `false` in `config.yml`, then restart.
2. **Is it waiting?** A queued report waits until its address has been quiet for 6 hours (at most 24 hours). Check the queue on the overview: it shows when each report will go out.
3. **Are the sources OK, and counting events?** See the Sources panel.
4. **Is the address below the thresholds?** Look it up at `/ip/<address>` on the dashboard. An address that hasn't been reported shows what it takes to be reported.
5. **Is it ignored or trusted?** Addresses in `ignore`, private ones, and those on the dashboard's **Allowlist** page are never reported. The allowlist includes every address that logged in successfully over SSH or to your mail server, for 30 days after its last login. An address's page says if it's on the allowlist, and why.
6. **Was it reported recently?** The same address is reported at most once per `report_cooldown` (24 h).

## Reporting is paused

The dashboard shows a **Reporting paused** banner with the reason:
- **AbuseIPDB can't be reached:** sneechbot tries again at least once an hour, and queued reports are kept for up to 48 hours. If it lasts, check that your server can reach it: `curl -I https://api.abuseipdb.com`.
- **Daily budget or account quota used up:** sending resumes after the reset (00:00 UTC). Queued reports are kept. `sudo sneechbot verify report` shows your account's real limits; raise `max_reports_per_day` if it allows more.
- **The API key was rejected:** check the key in the env file, then restart. `sudo sneechbot verify` tests it.

## Someone broke in

A red **Possible break-in** warning means an address logged in with a password right after it behaved like an attacker. If it was you, for example after mistyping your password many times, press **That was me**.

If it wasn't you, someone knows a password on your server. Press **Not me**, then work through these steps. The address's page on the dashboard lists them too, with the commands filled in.

1. **Find the account that was used.** sneechbot never stores account names, but the log has it:

   ```bash
   sudo zgrep -h 'Accepted .* from <address> ' /var/log/auth.log*
   ```

   Without `/var/log/auth.log`, ask the journal:

   ```bash
   sudo journalctl -t sshd -t sshd-session | grep 'Accepted .* from <address> '
   ```

2. **Give the account a new password:** `sudo passwd <account>`.
3. **End its open sessions:** `sudo pkill -KILL -u <account>`. If it's the account you're using yourself, this also ends your own session; just log in again.
4. **Look for ways back in:** keys you don't know in the account's `~/.ssh/authorized_keys`, users you don't know in `/etc/passwd`, and jobs you don't know in `sudo crontab -l -u <account>`.
5. **If the account was `root` or may use `sudo`,** an attacker can hide anywhere. The only safe way is a new server: copy your data, reinstall, and change every password and key that was stored on the old one.
6. **Then allow only SSH keys,** so passwords can't be guessed any more. First make sure you can log in with a key yourself. Then run:

   ```bash
   printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\n' | sudo tee /etc/ssh/sshd_config.d/00-keys-only.conf
   ```

   ```bash
   sudo systemctl reload ssh
   ```

   On Fedora and Red Hat the service is called `sshd`. Check the result with `sudo sshd -T | grep -i passwordauthentication`: it must say `no`. Keep your session open until a new login with your key works.

For a **mail login**, give that mailbox a new password, then look for forwarding rules you didn't set up and for mail you didn't send (`mailq`).

## Alerts don't arrive

Send yourself a test message. It says what's wrong with each service:

```bash
sudo sneechbot verify notify
```

With Docker, use `docker compose exec sneechbot sneechbot verify notify`, after `docker compose up -d` if you changed `.env`.

| What it says, or what happens | Fix |
|---|---|
| `no chat service is set up` | The secrets aren't in the env file, or the line still starts with `#`. The file is `/etc/sneechbot/sneechbot.env` (Docker: `.env`). |
| The test arrives, but real messages don't | Restart sneechbot, so that it uses the new settings: `sudo systemctl restart sneechbot`. Also check that the message is turned on under [`notify:`](configuration.md#alerts). |
| `Discord doesn't know the webhook` | The webhook was deleted, or its URL wasn't copied completely. Create a new one. |
| `Telegram doesn't know the bot token` | Copy it again from @BotFather. It's the whole text, such as `123456789:AAF…`. |
| `Telegram: … chat not found`, or `bot can't initiate conversation` | A Telegram bot can only write to you after you wrote to it. Open your bot, press **Start**, and check the chat ID. In a group, add the bot as a member. |
| `verify notify` lists no Telegram chat | Write something to your bot, then try again. In a group, write `/start@<your bot>`: a bot doesn't see other messages there. |
| `ntfy doesn't let sneechbot write to the topic` | The topic is protected. Put an access token of yours into `SNEECHBOT_NTFY_TOKEN`. |
| `ntfy's limit is reached` | ntfy.sh allows 250 messages a day for each address. If the server shares its address with others, use an ntfy account and its token. |
| `no such host`, `connection refused`, `timeout` or `deadline exceeded` | The server can't open connections to the service. Check with `curl -I https://discord.com`, and look for a firewall that limits outgoing connections. |
| Test and real messages show as sent, but the phone stays silent | Check the app's notification settings on the phone, and that the channel or topic isn't muted. |

The dashboard's **Sources** panel lists every service with its last message. A service that failed shows why.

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
| `The requested URL returned error: 404` | A new version was published a moment ago, and its files are still being built: try again in a few minutes. Or no version has been published at all: [build it from source](SETUP.md#appendix-c-build-it-from-source). |
| `couldn't download …` | The server can't reach GitHub. Check with `curl -I https://github.com`. |
| `the download is damaged (its checksum is wrong)` | Nothing was installed. Run the command again. If it happens every time, something between your server and GitHub changes the file, such as a proxy. |
| `there is no download for …` | There are downloads for Intel/AMD (x86-64) and 64-bit ARM processors. For others, [build it from source](SETUP.md#appendix-c-build-it-from-source). |
| `there is no terminal to ask questions in` | The setup asks a few things. Run the command in a normal SSH session, or let it take the recommended answers: end it with `\| sudo sh -s -- -yes` instead of `\| sudo sh`. |
| `sneechbot is running here, but not with /etc/sneechbot/config.yml` | An older or different installation is running. Stop it (`sudo systemctl stop sneechbot`), then run the setup again. If you use a config file somewhere else, move it to `/etc/sneechbot/config.yml` first. |
| `the settings in /etc/sneechbot/config.yml have a problem, so nothing was changed` | The message names the setting. Fix it, check with `sudo sneechbot verify`, and run the setup again. |
| `it was installed, but doesn't answer` | Its last messages are below that line, and [It won't start](#it-wont-start) explains the usual ones. After an update from a much older version, the database may still be converting: look again with `systemctl status sneechbot`. |
| `this server doesn't run systemd` | Use [Docker](SETUP.md#appendix-a-docker-instead-of-systemd). |
| `sneechbot: command not found` with `sudo` (Rocky, Alma, Red Hat) | There, `sudo` doesn't look in `/usr/local/bin`. Write the whole path: `sudo /usr/local/bin/sneechbot verify`. |
| `make: command not found` | `sudo apt install -y make git` |
| `go: command not found`, or `go.mod requires go >= 1.26` | Install Go from go.dev; see [Install Go](SETUP.md#install-go). |
| `sudo make build` fails to find Go | Build without `sudo` (`make build`). Only `sudo make install` needs root. |
| `./bin/sneechbot: No such file or directory` during `make install` | Run `make build` first, in the project folder. |
