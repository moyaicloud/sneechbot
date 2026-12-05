# Roadmap

Features planned for later. Nothing here exists yet.

**Contents**

- [Notifications](#notifications)
- [Feeds for other tools](#feeds-for-other-tools)

---

## Notifications

Messages to a chat or a phone, so you don't have to open the dashboard to know what's going on.

**Where to:** Discord and Slack-style webhooks, Telegram, and ntfy (which can also be self-hosted). One `notify:` section, with any number of targets, each with the events it wants.

**What:**

| Message | When | Contents |
|---|---|---|
| **Daily summary** | Once a day, at a set time | Reports sent, the busiest addresses, events per source, budget and quota used. |
| **A source is Down** | When a source turns **Down** and stays so for a few minutes | The source and the reason, as on the dashboard. A message again when it's **Up**. |
| **The API key was rejected** | When AbuseIPDB answers `401`/`403` | That reporting is paused, and what to check. |
| **Reporting paused** | When the daily budget or quota runs out | When sending resumes. |
| **A new successful login** | When an address you haven't seen before logs in | The address, its country and network, and how (SSH or mail). An unknown address there means someone else logged in. |

**Design notes:**
- Messages must never contain secrets, real account names, or the server's own addresses, the same rules as reports.
- A target that fails is retried with backoff, and never slows down detection or reporting.
- Alerts that repeat (a source going up and down) are grouped, at most one an hour per kind.

## Feeds for other tools

Read-only endpoints on the dashboard, so other software can use what sneechbot learned. They follow the dashboard's own protection (local only by default, or behind a password or Cloudflare Access).

**Blocklist.** `/feeds/blocklist.txt`: the addresses sneechbot reported, one per line, so a firewall or another server can block them.
- Options: how far back (for example the last 7 days), only some sources or categories, and IPv4, IPv6 or both.
- Never lists ignored, trusted or private addresses.
- Formats for the usual consumers: plain text, plus ready-made sets for nftables and `ipset`.

**Prometheus metrics.** `/metrics`, for Grafana and alerting:

| Metric | Meaning |
|---|---|
| `sneechbot_events_total{source,kind}` | Events seen. |
| `sneechbot_reports_total{status}` | Reports by outcome (sent, skipped, failed, dry run, cancelled). |
| `sneechbot_queue_size` | Reports waiting. |
| `sneechbot_source_up{source}` | 1 while a source is **Up**. |
| `sneechbot_budget_remaining{kind}` | Reports and lookups left today, from sneechbot's budget and the account's quota. |
| `sneechbot_trusted_addresses` | Addresses on the allowlist. |
