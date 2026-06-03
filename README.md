# harden.sh

A single, idempotent script that hardens a fresh **Ubuntu/Debian** box (including Docker hosts) and — more importantly — **wires up alerts that actually reach you.**

> Built after a self-managed box got a cryptominer. The lesson wasn't "buy a fancy dashboard." It was: a couple of boring controls + **alerts to your phone** would have stopped it or caught it in minutes.

## Philosophy: alerts > dashboards

You won't open a dashboard. You *will* see a Slack ping or a phone notification. So the heart of this script is a `notify` pipeline, and the few tripwires that actually catch a breach route into it:

| Tripwire | Why it matters |
|---|---|
| **SSH login** | You know the **instant** anyone gets a shell — your earliest warning. |
| **Sustained CPU** | The cryptominer tell. Miners peg every core; they can't hide it. Alerts with the top processes. |
| **Changed system binaries** | Rootkit / tamper. File-integrity (AIDE) + rootkit scan (rkhunter), daily, **alert only on change**. |
| **Reboot required** | An unpatched kernel sitting there after auto-updates. |

Alerts go to **Slack**, **[ntfy.sh](https://ntfy.sh)** (free phone push, no account), and/or **email** — whichever you configure.

## Quick start

```bash
# get a Slack incoming-webhook URL (or an ntfy topic) first
curl -fsSLO https://raw.githubusercontent.com/<you>/harden/main/harden.sh
sudo ALERT_SLACK_WEBHOOK="https://hooks.slack.com/services/XXX/YYY/ZZZ" \
     ADMIN_USER=myles \
     SSH_PUBKEY="ssh-ed25519 AAAA... you@laptop" \
     bash harden.sh
```

It sends a **test alert** at the start — if it doesn't arrive, fix the destination before trusting it. **Keep your SSH session open and confirm a new one works before logging out.**

## What it does

**Alerting (the point)**
- Installs `/usr/local/bin/notify` (Slack + ntfy + email fan-out; config in `/etc/harden/alert.env`).
- SSH-login alerts via PAM. Sustained-CPU tripwire via a 5-min systemd timer. Reboot-required + daily file-integrity/rootkit alerts.

**Hardening (safe-by-default, idempotent)**
- Non-root sudo user + your SSH key.
- **SSH:** key-only, no root password login, fewer auth tries — *only* disabled once a key is confirmed present (no lockout).
- **ufw** firewall (deny inbound; allow SSH + 80/443).
- `unattended-upgrades` (auto security patches).
- Kernel/network `sysctl` hardening (Docker-safe — leaves `ip_forward` alone).
- **Docker daemon** hardening (`no-new-privileges`, `live-restore`, log caps).
- **CrowdSec** (behavioral IPS + auto-ban + community blocklists) — or fail2ban if you prefer.
- Optional: **Falco** (eBPF runtime IDS → alerts), `auditd`, **Lynis** audit (prints your hardening score).

## ⚠️ The Docker gotcha (read this)

**Docker bypasses ufw.** A `ports: ["8000:8000"]` in compose is reachable from the internet even though `ufw` says deny — Docker writes its own iptables rules underneath. This is how most Docker boxes get popped. Two fixes, use both:

1. **Bind container ports to localhost:** `ports: ["127.0.0.1:8000:8000"]`, and let only a reverse proxy (Caddy/nginx) face the net.
2. **Use your provider's firewall** (Hetzner Cloud Firewall, etc.) — it runs *outside* the VM where Docker can't reach.

## Config (env vars)

| Var | Default | |
|---|---|---|
| `ALERT_SLACK_WEBHOOK` | — | Slack incoming-webhook URL |
| `ALERT_NTFY_URL` | — | ntfy.sh topic URL (phone push) |
| `ALERT_EMAIL` | — | needs an MTA (msmtp/postfix) |
| `ADMIN_USER` / `SSH_PUBKEY` | — | sudo user + its key (required to safely disable password SSH) |
| `SSH_PORT` | `22` | |
| `ALLOW_PORTS` | `80,443` | extra inbound TCP, comma-sep |
| `CPU_ALERT_PCT` / `CPU_ALERT_STREAK` | `90` / `3` | miner alarm threshold (% for N×5min) |
| `ENABLE_CROWDSEC` | `1` | else fail2ban |
| `ENABLE_AUDIT_TOOLS` | `1` | auditd + rkhunter + AIDE |
| `ENABLE_FALCO` | `0` | eBPF runtime IDS |

Re-run any time — it's idempotent. After install, `sudo aideinit` once to build the file-integrity baseline.

## Roadmap

- Ansible version (enforce drift across a fleet, not just bootstrap one box).
- Optional Wazuh-on-its-own-node profile (single pane, ingests Falco/CrowdSec/auditd) — for when you *do* want a dashboard.
- More notifiers (Telegram, Discord, PagerDuty).

## License

MIT
