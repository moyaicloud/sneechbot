# Roadmap

Features planned for later. Nothing here exists yet.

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
| `sneechbot_source_up{source}` | 1 while a source is **OK**. |
| `sneechbot_budget_remaining{kind}` | Reports and lookups left today, from sneechbot's budget and the account's quota. |
| `sneechbot_trusted_addresses` | Addresses on the allowlist. |
