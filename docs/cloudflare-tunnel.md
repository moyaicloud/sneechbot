# Reaching the dashboard through a Cloudflare Tunnel

A Cloudflare Tunnel lets you open the sneechbot dashboard at an address like `https://sneechbot.example.com` from anywhere:
- **No open port:** a small program on your server, `cloudflared`, connects *out* to Cloudflare. No inbound port needs opening in UFW, and the dashboard keeps listening only on `127.0.0.1:8080`.
- **HTTPS is automatic:** Cloudflare provides the certificate.

> **Protect it before you publish it.** The tunnel puts the dashboard on the public internet, and sneechbot can't tell: to the bot, the request still comes from `127.0.0.1`. Set up the Cloudflare Access login in [step 3](#3-protect-the-address-with-cloudflare-access) **before** you add the route in step 4.
>
> If the dashboard is ever opened through Cloudflare without a login in front of it, it shows an **Open to the internet** warning at the top of every page.

The steps follow Cloudflare's documentation as of December 2026. Their dashboard menus get renamed from time to time; if a label differs, look for the closest match.

## What you need

- **A domain on Cloudflare:** one whose DNS Cloudflare manages, on the free plan or any other. Named tunnels can only publish under such a domain.
- **A Cloudflare Zero Trust organization:** you choose a *team name* the first time you open **Zero Trust**. The free plan is enough for a few people.
- **sneechbot running** with the dashboard on its default `127.0.0.1:8080`. Keep it on `127.0.0.1`: there's no reason to listen on a public address or open a firewall port.

Below, `sneechbot.example.com` stands for the address you choose.

## 1. Create the tunnel

1. In the Cloudflare dashboard, go to **Networking** → **Tunnels** → **Create a tunnel**.
2. Name it `sneechbot` and select **Create Tunnel**.
3. Choose your server's operating system: Debian, 64-bit. Choose arm64 for ARM servers.
4. The page shows install commands with your **tunnel token** in them, the long string after `--token` or `service install`. Copy the token. It works like a password: anyone who has it can run your tunnel.

## 2. Run `cloudflared` on the server

Use the method that matches how you installed sneechbot.

### Docker Compose install

`docker-compose.yml` already has a `cloudflared` service. It only starts when you ask for the `tunnel` profile.

1. Add the token to `.env`:
   ```
   CLOUDFLARE_TUNNEL_TOKEN=<your token>
   ```
2. Start it:
   ```bash
   docker compose --profile tunnel up -d
   ```
3. Check that it connected:
   ```bash
   docker compose logs -f cloudflared
   ```

Like sneechbot, it uses host networking, so `localhost:8080` reaches the dashboard.

### systemd install

Install `cloudflared` from Cloudflare's package repository. These commands are from [pkg.cloudflare.com](https://pkg.cloudflare.com/) and use the signing key introduced in October 2025:

```bash
sudo mkdir -p --mode=0755 /usr/share/keyrings
```

```bash
curl -fsSL https://pkg.cloudflare.com/cloudflare-main.gpg | sudo tee /usr/share/keyrings/cloudflare-main.gpg >/dev/null
```

```bash
echo 'deb [signed-by=/usr/share/keyrings/cloudflare-main.gpg] https://pkg.cloudflare.com/cloudflared any main' | sudo tee /etc/apt/sources.list.d/cloudflared.list
```

```bash
sudo apt-get update && sudo apt-get install cloudflared
```

Then run it as a service with your token:

```bash
sudo cloudflared service install <your token>
```

```bash
systemctl status cloudflared
```

### Check the tunnel

In either case, after a few seconds the tunnel's status under **Networking** → **Tunnels** should turn **Healthy**.

## 3. Protect the address with Cloudflare Access

Cloudflare Access puts a login page in front of the address. Only the email addresses you list can get past it.

**a. Turn on one-time PIN login.** New organizations don't have it automatically. Skip this if you already use Google, GitHub or another login.
1. Go to **Zero Trust** → **Integrations** → **Identity providers**.
2. Select **Add new identity provider**, then **One-time PIN**.

**b. Create a policy that allows only you.**
1. Go to **Zero Trust** → **Access controls** → **Policies** → **Add a policy**.
2. Set **Policy name** to `sneechbot admins` and **Action** to **Allow**.
3. Under **Rules**, add an **Include** rule with the selector **Emails** and your email address. Add anyone else who should see the dashboard.
4. Select **Save**.

Don't use **Everyone** or **Login Methods: One-time PIN** as the Include rule. Either lets anyone with an email address in.

**c. Create the application.**
1. Go to **Zero Trust** → **Access controls** → **Applications** → **Create new application** → **Self-hosted and private**.
2. Select **Add public hostname**. Enter the subdomain `sneechbot` and pick your domain.
3. Under **Access policies**, add `sneechbot admins`.
4. Under identity providers, allow **One-time PIN** (or the login you use).
5. Select **Create**.

Access applications deny everyone by default, so only your policy lets anyone in.

## 4. Publish the dashboard

1. Go to **Networking** → **Tunnels**, select `sneechbot`, then the **Routes** tab.
2. Select **Add route** → **Published application** and fill in:
   - **Subdomain:** `sneechbot`
   - **Domain:** your domain
   - **Service URL:** `http://localhost:8080`. If you changed the dashboard port (`SNEECHBOT_WEB_PORT` or `web.listen`), use that port.
3. Select **Add route**. Cloudflare creates the DNS record for you.

## 5. Check it

1. Open `https://sneechbot.example.com` in a private browser window.
2. You should see Cloudflare's login page. Enter your email, then the code you're sent.
3. The dashboard opens, **without** the yellow *Open to the internet* warning.

If you see the warning, the Access application doesn't cover that address. Check the hostname in step 3c.

## Optional extra locks

**Let `cloudflared` check the login as well.** `cloudflared` can refuse any request that doesn't carry a valid Access login before it reaches sneechbot. That still protects you if the Access application is later deleted or changed by mistake.
- **Where to set it:** Cloudflare's docs call the setting **Protect with Access**. It is an origin setting of the route: select **Edit route**, then **Additional application settings**.
- **What it needs:** your team name and the application's **Application Audience (AUD) Tag**. Find the tag under **Zero Trust** → **Access controls** → **Applications** → **Edit** → **Additional settings**.

**Add a dashboard password too.** Set `SNEECHBOT_WEB_PASSWORD` in `.env` or `/etc/sneechbot/sneechbot.env`, then restart sneechbot. Your browser then asks for it after the Cloudflare login, so you log in twice.

## Troubleshooting

| Symptom | Fix |
|---|---|
| Cloudflare error page saying the origin can't be reached (Bad gateway, 502) | sneechbot isn't running, or the route's **Service URL** has the wrong port. On the server, `curl -s http://127.0.0.1:8080/healthz` should print `ok`. |
| Tunnel shows **Inactive** or **Down** | `cloudflared` isn't running or the token is wrong. Check `systemctl status cloudflared`, or `docker compose --profile tunnel logs cloudflared`. Copy the token again from the tunnel's page if needed. |
| **Open to the internet** warning on the dashboard | No Access application covers this address. Fix step 3c, or set `SNEECHBOT_WEB_PASSWORD`. |
| The login code never arrives | Your email isn't in the Allow policy. Cloudflare says a code was sent either way, so that it doesn't reveal who is allowed. |

## Don't use quick tunnels for this

`cloudflared tunnel --url http://localhost:8080` (a "TryCloudflare" quick tunnel) needs no account. But it gives you a random public address with **no login at all**, so it isn't suitable for the dashboard.
