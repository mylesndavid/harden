#!/usr/bin/env bash
#
# harden.sh — opinionated, idempotent baseline hardening + ALERTING for a
# fresh Ubuntu/Debian cloud box (incl. Docker hosts). Safe to re-run.
#
# Philosophy: alerts that reach your phone/Slack beat a dashboard you won't
# read. So the core is a `notify` pipeline, and the few tripwires that actually
# catch a breach route into it:
#     • SSH login         → you know the instant anyone gets a shell
#     • sustained CPU      → the cryptominer tell (they can't hide pegged cores)
#     • changed binaries   → rootkit / tamper (file-integrity)
#     • reboot-required    → unpatched kernel sitting there
#
# Safety: SSH password/root login are only disabled once a working key is in
# place, so you can't lock yourself out.
#
# Quick start:
#   sudo ALERT_SLACK_WEBHOOK="https://hooks.slack.com/services/XXX" \
#        ADMIN_USER=myles SSH_PUBKEY="ssh-ed25519 AAAA... you@laptop" \
#        ./harden.sh
#
set -euo pipefail

# ── config (override via env) ────────────────────────────────────────────────
ADMIN_USER="${ADMIN_USER:-}"                 # sudo user to create + key
SSH_PUBKEY="${SSH_PUBKEY:-}"                  # public key for ADMIN_USER
SSH_PORT="${SSH_PORT:-22}"
ALLOW_PORTS="${ALLOW_PORTS:-80,443}"         # extra inbound TCP (comma-sep)
DISABLE_PASSWORD_SSH="${DISABLE_PASSWORD_SSH:-1}"

# where alerts go (set at least one)
ALERT_SLACK_WEBHOOK="${ALERT_SLACK_WEBHOOK:-}"   # Slack incoming-webhook URL
ALERT_NTFY_URL="${ALERT_NTFY_URL:-}"             # ntfy.sh topic URL (phone push)
ALERT_EMAIL="${ALERT_EMAIL:-}"                   # needs an MTA (msmtp/postfix)

# tripwire tuning
CPU_ALERT_PCT="${CPU_ALERT_PCT:-90}"         # sustained CPU% that trips the miner alarm
CPU_ALERT_STREAK="${CPU_ALERT_STREAK:-3}"    # consecutive 5-min samples above threshold

# opt-in extras
HARDEN_DOCKER="${HARDEN_DOCKER:-auto}"       # auto|1|0
ENABLE_CROWDSEC="${ENABLE_CROWDSEC:-1}"      # else falls back to fail2ban
ENABLE_AUDIT_TOOLS="${ENABLE_AUDIT_TOOLS:-1}" # auditd + rkhunter + AIDE (+FIM alert)
ENABLE_FALCO="${ENABLE_FALCO:-0}"            # eBPF runtime IDS → alerts
RUN_LYNIS="${RUN_LYNIS:-1}"

# ── helpers ──────────────────────────────────────────────────────────────────
g=$'\e[32m'; y=$'\e[33m'; r=$'\e[31m'; x=$'\e[0m'
log(){ echo "${g}[+]${x} $*"; }
warn(){ echo "${y}[!]${x} $*" >&2; }
die(){ echo "${r}[x]${x} $*" >&2; exit 1; }
APPLIED=(); applied(){ APPLIED+=("$1"); log "$1"; }

[ "$(id -u)" -eq 0 ] || die "run as root (sudo)."
command -v apt-get >/dev/null || die "this targets Debian/Ubuntu (apt)."
export DEBIAN_FRONTEND=noninteractive
mkdir -p /etc/harden

# ── 1. alert pipeline (the whole point) ──────────────────────────────────────
install_alerts(){
  apt-get install -y -q curl jq >/dev/null 2>&1 || true

  cat > /etc/harden/alert.env <<EOF
# Filled by harden.sh — edit + re-source to change destinations.
ALERT_SLACK_WEBHOOK="${ALERT_SLACK_WEBHOOK}"
ALERT_NTFY_URL="${ALERT_NTFY_URL}"
ALERT_EMAIL="${ALERT_EMAIL}"
EOF
  chmod 600 /etc/harden/alert.env

  # notify <title> <message> [priority]  — fan out to every configured channel
  cat > /usr/local/bin/notify <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[ -f /etc/harden/alert.env ] && . /etc/harden/alert.env
host="$(hostname)"; title="${1:-alert}"; msg="${2:-}"; prio="${3:-default}"
full="[$host] ${title}"
if [ -n "${ALERT_SLACK_WEBHOOK:-}" ]; then
  jq -nc --arg t ":rotating_light: *${full}*"$'\n'"${msg}" '{text:$t}' \
    | curl -fsS -m 10 -X POST -H 'Content-type: application/json' --data @- "$ALERT_SLACK_WEBHOOK" >/dev/null || true
fi
if [ -n "${ALERT_NTFY_URL:-}" ]; then
  curl -fsS -m 10 -H "Title: ${full}" -H "Priority: ${prio}" -d "${msg}" "$ALERT_NTFY_URL" >/dev/null || true
fi
if [ -n "${ALERT_EMAIL:-}" ] && command -v mail >/dev/null 2>&1; then
  printf '%s\n' "$msg" | mail -s "$full" "$ALERT_EMAIL" || true
fi
EOF
  chmod 755 /usr/local/bin/notify

  if [ -n "$ALERT_SLACK_WEBHOOK$ALERT_NTFY_URL$ALERT_EMAIL" ]; then
    /usr/local/bin/notify "harden.sh" "Alerting is live on this host. You'll get pinged on SSH logins, sustained CPU, file tampering, and pending reboots." high || true
    applied "alert pipeline (Slack/ntfy/email) — sent a test alert; check it arrived"
  else
    warn "no ALERT_* destination set — alerts are wired but go nowhere. Set ALERT_SLACK_WEBHOOK or ALERT_NTFY_URL."
    applied "alert pipeline installed (no destination configured yet — edit /etc/harden/alert.env)"
  fi
}

# ── 2. SSH login alert (highest-signal tripwire) ─────────────────────────────
install_ssh_login_alert(){
  cat > /usr/local/bin/ssh-login-alert <<'EOF'
#!/usr/bin/env bash
[ "${PAM_TYPE:-}" = "open_session" ] || exit 0
/usr/local/bin/notify "SSH login" "user=${PAM_USER:-?} from=${PAM_RHOST:-?} service=${PAM_SERVICE:-?}" high
exit 0
EOF
  chmod 755 /usr/local/bin/ssh-login-alert
  local line="session optional pam_exec.so seteuid /usr/local/bin/ssh-login-alert"
  grep -qF "ssh-login-alert" /etc/pam.d/sshd || echo "$line" >> /etc/pam.d/sshd
  applied "SSH-login alerts (PAM) — every shell login pings you"
}

# ── 3. sustained-CPU tripwire (the cryptominer alarm) ────────────────────────
install_cpu_watch(){
  cat > /usr/local/bin/cpu-watch <<EOF
#!/usr/bin/env bash
set -euo pipefail
THRESH=${CPU_ALERT_PCT}; STREAK_MAX=${CPU_ALERT_STREAK}
STATE=/run/harden-cpu.streak; COOL=/run/harden-cpu.cooldown
read -r _ a b c d e f g h _ < <(grep '^cpu ' /proc/stat); i1=\$((d+e)); t1=\$((a+b+c+d+e+f+g+h)); sleep 3
read -r _ a b c d e f g h _ < <(grep '^cpu ' /proc/stat); i2=\$((d+e)); t2=\$((a+b+c+d+e+f+g+h))
dt=\$((t2-t1)); [ "\$dt" -gt 0 ] || exit 0
use=\$(( 100*( dt - (i2-i1) ) / dt ))
streak=\$(cat "\$STATE" 2>/dev/null || echo 0)
if [ "\$use" -ge "\$THRESH" ]; then streak=\$((streak+1)); else streak=0; fi
echo "\$streak" > "\$STATE"
if [ "\$streak" -ge "\$STREAK_MAX" ] && [ ! -f "\$COOL" ]; then
  top=\$(ps -eo pid,user,pcpu,comm --sort=-pcpu | head -6)
  /usr/local/bin/notify "HIGH CPU \${use}% sustained" "Possible cryptominer. Top procs:"\$'\n'"\$top" urgent
  touch "\$COOL"; ( sleep 21600; rm -f "\$COOL" ) &   # 6h cooldown
fi
EOF
  chmod 755 /usr/local/bin/cpu-watch
  cat > /etc/systemd/system/harden-cpu.service <<'EOF'
[Unit]
Description=harden.sh sustained-CPU tripwire
[Service]
Type=oneshot
ExecStart=/usr/local/bin/cpu-watch
EOF
  cat > /etc/systemd/system/harden-cpu.timer <<'EOF'
[Unit]
Description=run harden-cpu every 5 minutes
[Timer]
OnBootSec=5min
OnUnitActiveSec=5min
[Install]
WantedBy=timers.target
EOF
  systemctl daemon-reload
  systemctl enable --now harden-cpu.timer >/dev/null 2>&1 || true
  applied "CPU tripwire (>${CPU_ALERT_PCT}% for ${CPU_ALERT_STREAK}x5min → urgent alert + top procs)"
}

# ── 4. reboot-required alert ─────────────────────────────────────────────────
install_reboot_alert(){
  cat > /etc/cron.daily/harden-reboot-alert <<'EOF'
#!/usr/bin/env bash
[ -f /var/run/reboot-required ] || exit 0
pkgs="$(cat /var/run/reboot-required.pkgs 2>/dev/null || true)"
/usr/local/bin/notify "Reboot required (security patches)" "$pkgs" default
EOF
  chmod 755 /etc/cron.daily/harden-reboot-alert
  applied "reboot-required daily alert"
}

# ── 5. core hardening ────────────────────────────────────────────────────────
create_admin_user(){
  [ -n "$ADMIN_USER" ] || { warn "ADMIN_USER unset — skipping user/key setup"; return; }
  id -u "$ADMIN_USER" >/dev/null 2>&1 || adduser --disabled-password --gecos "" "$ADMIN_USER"
  usermod -aG sudo "$ADMIN_USER"
  if [ -n "$SSH_PUBKEY" ]; then
    local home ak; home="$(eval echo "~$ADMIN_USER")"; ak="$home/.ssh/authorized_keys"
    install -d -m700 -o "$ADMIN_USER" -g "$ADMIN_USER" "$home/.ssh"
    touch "$ak"; chmod 600 "$ak"; chown "$ADMIN_USER:$ADMIN_USER" "$ak"
    grep -qxF "$SSH_PUBKEY" "$ak" || echo "$SSH_PUBKEY" >> "$ak"
  fi
  applied "sudo user '$ADMIN_USER'${SSH_PUBKEY:+ + ssh key}"
}

setup_firewall(){
  apt-get install -y -q ufw >/dev/null
  ufw default deny incoming >/dev/null
  ufw default allow outgoing >/dev/null
  ufw allow "${SSH_PORT}/tcp" >/dev/null
  IFS=',' read -ra ps <<< "$ALLOW_PORTS"
  for p in "${ps[@]}"; do [ -n "$p" ] && ufw allow "${p}/tcp" >/dev/null; done
  ufw --force enable >/dev/null
  applied "ufw firewall (deny-in; allow ${SSH_PORT},${ALLOW_PORTS})"
}

harden_ssh(){
  local have_key=0
  [ -n "$ADMIN_USER" ] && [ -s "$(eval echo ~$ADMIN_USER)/.ssh/authorized_keys" ] && have_key=1
  [ -s /root/.ssh/authorized_keys ] && have_key=1
  local conf=/etc/ssh/sshd_config.d/99-harden.conf
  {
    echo "# managed by harden.sh"
    echo "Port ${SSH_PORT}"
    echo "X11Forwarding no"; echo "AllowAgentForwarding no"
    echo "MaxAuthTries 3"; echo "PermitEmptyPasswords no"
    echo "ClientAliveInterval 300"; echo "ClientAliveCountMax 2"
    echo "LoginGraceTime 30"
    if [ "$DISABLE_PASSWORD_SSH" = "1" ] && [ "$have_key" = "1" ]; then
      echo "PasswordAuthentication no"; echo "KbdInteractiveAuthentication no"
      echo "PermitRootLogin prohibit-password"
    else
      [ "$DISABLE_PASSWORD_SSH" = "1" ] && warn "no SSH key found — keeping password auth ON (set ADMIN_USER + SSH_PUBKEY, then re-run)"
      echo "PermitRootLogin prohibit-password"
    fi
  } > "$conf"
  sshd -t && { systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true; }
  applied "SSH hardening (key-only=$([ "$have_key" = 1 ] && echo yes || echo NO), port $SSH_PORT)"
}

unattended_upgrades(){
  apt-get install -y -q unattended-upgrades >/dev/null
  cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF
  applied "unattended-upgrades (auto security patches)"
}

sysctl_hardening(){
  # NOTE: ip_forward is intentionally left alone — Docker needs it.
  cat > /etc/sysctl.d/99-harden.conf <<'EOF'
net.ipv4.conf.all.rp_filter=1
net.ipv4.conf.default.rp_filter=1
net.ipv4.tcp_syncookies=1
net.ipv4.conf.all.accept_redirects=0
net.ipv4.conf.default.accept_redirects=0
net.ipv4.conf.all.send_redirects=0
net.ipv4.conf.all.accept_source_route=0
net.ipv4.conf.all.log_martians=1
net.ipv6.conf.all.accept_redirects=0
kernel.randomize_va_space=2
kernel.kptr_restrict=2
fs.protected_hardlinks=1
fs.protected_symlinks=1
EOF
  sysctl --system >/dev/null 2>&1 || true
  applied "kernel/network sysctl hardening (Docker-safe)"
}

harden_docker(){
  local has=0; command -v docker >/dev/null && has=1
  [ "$HARDEN_DOCKER" = "1" ] && has=1; [ "$HARDEN_DOCKER" = "0" ] && has=0
  [ "$has" = "1" ] || return
  install -d /etc/docker
  local dj=/etc/docker/daemon.json tmp; tmp="$(mktemp)"
  cat > "$tmp" <<'EOF'
{
  "no-new-privileges": true,
  "live-restore": true,
  "userland-proxy": false,
  "log-driver": "json-file",
  "log-opts": { "max-size": "10m", "max-file": "3" }
}
EOF
  if ! cmp -s "$tmp" "$dj" 2>/dev/null; then
    [ -f "$dj" ] && cp "$dj" "${dj}.bak.$(date +%s)"
    mv "$tmp" "$dj"
    systemctl restart docker 2>/dev/null || warn "restart docker manually to apply daemon hardening"
  else rm -f "$tmp"; fi
  applied "docker daemon hardening (no-new-privileges, live-restore, log caps)"
}

install_ban_layer(){
  if [ "$ENABLE_CROWDSEC" = "1" ]; then
    if ! command -v cscli >/dev/null; then
      curl -s https://install.crowdsec.net | bash >/dev/null 2>&1 || warn "crowdsec repo setup failed"
      apt-get install -y -q crowdsec crowdsec-firewall-bouncer-iptables >/dev/null 2>&1 || warn "crowdsec install failed"
    fi
    systemctl enable --now crowdsec >/dev/null 2>&1 || true
    applied "CrowdSec (behavioral IPS + auto-ban + community blocklists). Free web console: 'sudo cscli console enroll <key>'"
  else
    apt-get install -y -q fail2ban >/dev/null
    cat > /etc/fail2ban/jail.d/sshd.local <<EOF
[sshd]
enabled = true
port    = ${SSH_PORT}
maxretry = 4
findtime = 10m
bantime  = 1h
EOF
    systemctl enable --now fail2ban >/dev/null 2>&1 || true
    applied "fail2ban (SSH brute-force auto-ban)"
  fi
}

install_audit_tools(){
  [ "$ENABLE_AUDIT_TOOLS" = "1" ] || return
  apt-get install -y -q auditd rkhunter aide >/dev/null 2>&1 || warn "some audit tools failed"
  systemctl enable --now auditd >/dev/null 2>&1 || true
  # daily file-integrity + rootkit check that ALERTS only when something changed
  cat > /etc/cron.daily/harden-fim-alert <<'EOF'
#!/usr/bin/env bash
out=""
if command -v aide >/dev/null && [ -f /var/lib/aide/aide.db ]; then
  d="$(aide --check 2>/dev/null || true)"; echo "$d" | grep -qiE 'changed|added|removed' && out+="AIDE: file changes detected"$'\n'"$(echo "$d" | grep -iE 'changed|added|removed' | head -20)"$'\n'
fi
if command -v rkhunter >/dev/null; then
  w="$(rkhunter --check --sk --rwo 2>/dev/null || true)"; [ -n "$w" ] && out+="rkhunter warnings:"$'\n'"$w"$'\n'
fi
[ -n "$out" ] && /usr/local/bin/notify "File-integrity / rootkit ALERT" "$out" urgent
exit 0
EOF
  chmod 755 /etc/cron.daily/harden-fim-alert
  applied "auditd + rkhunter + AIDE — daily FIM/rootkit check ALERTS on change (run 'sudo aideinit' once to build the baseline)"
}

install_falco(){
  [ "$ENABLE_FALCO" = "1" ] || return
  if ! command -v falco >/dev/null; then
    curl -fsSL https://falco.org/repo/falcosecurity-packages.asc | gpg --dearmor -o /usr/share/keyrings/falco.gpg 2>/dev/null || true
    echo "deb [signed-by=/usr/share/keyrings/falco.gpg] https://download.falco.org/packages/deb stable main" > /etc/apt/sources.list.d/falco.list
    apt-get update -q >/dev/null 2>&1 || true
    apt-get install -y -q falco >/dev/null 2>&1 || warn "falco install failed (needs kernel headers / eBPF)"
  fi
  # route Falco critical events into notify
  if [ -f /etc/falco/falco.yaml ]; then
    grep -q 'harden program_output' /etc/falco/falco.yaml || cat >> /etc/falco/falco.yaml <<'EOF'

# harden program_output: pipe alerts to notify
program_output:
  enabled: true
  keep_alive: false
  program: "xargs -I{} /usr/local/bin/notify 'Falco' '{}' urgent"
EOF
    systemctl restart falco >/dev/null 2>&1 || true
  fi
  applied "Falco runtime IDS → alerts (shell-in-container, reverse shells, miner syscalls)"
}

run_lynis(){
  [ "$RUN_LYNIS" = "1" ] || return
  apt-get install -y -q lynis >/dev/null 2>&1 || return
  log "running Lynis audit (your hardening score) …"
  lynis audit system --quick --no-colors 2>/dev/null | grep -E "Hardening index|Warning|Suggestion" | head -20 || true
  applied "Lynis audit (full log: /var/log/lynis.log)"
}

summary(){
  echo; echo "${g}── done ──${x}"
  for a in "${APPLIED[@]}"; do echo "  ${g}+${x} $a"; done
  echo
  if command -v docker >/dev/null; then
    echo "${y}IMPORTANT — Docker bypasses ufw.${x} A 'ports: 8000:8000' in compose is PUBLIC even"
    echo "  though ufw says deny. Fixes: (1) bind to localhost  ports: \"127.0.0.1:8000:8000\""
    echo "  and let only your reverse proxy face the net, AND (2) use your provider's firewall"
    echo "  (Hetzner Cloud Firewall etc.) — it sits outside the box where Docker can't punch through."
  fi
  echo "${y}NEXT:${x} keep this session open, open a NEW one to confirm SSH still works before logging out."
  [ -n "$ALERT_SLACK_WEBHOOK$ALERT_NTFY_URL$ALERT_EMAIL" ] || echo "${y}Set an ALERT_* destination${x} — alerts are wired but currently go nowhere."
}

main(){
  log "harden.sh on $(hostname) — $(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-unknown}")"
  apt-get update -q >/dev/null 2>&1 || warn "apt update failed"
  install_alerts
  create_admin_user
  setup_firewall
  harden_ssh
  unattended_upgrades
  sysctl_hardening
  harden_docker
  install_ssh_login_alert
  install_cpu_watch
  install_reboot_alert
  install_ban_layer
  install_audit_tools
  install_falco
  run_lynis
  summary
}
main "$@"
