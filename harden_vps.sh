#!/usr/bin/env bash
#
# harden_vps.sh — interactive VPS hardening (Ubuntu/Debian)
#
# Usage:
#   sudo bash harden_vps.sh                Show an interactive menu to choose a mode
#   sudo bash harden_vps.sh --dry-run      Show what would happen, change nothing
#   sudo bash harden_vps.sh --guided       Walk through it manually: shows each command, you run it yourself
#   sudo bash harden_vps.sh --rollback     Restore sshd_config from the last backup
#   sudo bash harden_vps.sh --rollback-pam Restore /etc/pam.d/common-auth from the last backup
#   sudo bash harden_vps.sh --help         Show this help
#
# Based on the VPS hardening guide: sudo user + SSH key setup, sshd
# hardening, fail2ban, UFW, unattended upgrades, NTP sync, sysctl
# network hardening, a login banner, idle session timeout, and PAM
# lockout policy. Docker steps and manual "test in a new terminal"
# pauses from the original guide are intentionally omitted.

set -euo pipefail

# ---------- colors ----------
c_green() { echo -e "\033[32m$*\033[0m"; }
c_yellow() { echo -e "\033[33m$*\033[0m"; }
c_red() { echo -e "\033[31m$*\033[0m"; }
c_cyan() { echo -e "\033[36m$*\033[0m"; }
c_bold() { echo -e "\033[1m$*\033[0m"; }

ask() { # ask "prompt" default -> echoes answer
  local prompt="$1" default="${2:-}"
  local ans
  if [ -n "$default" ]; then
    read -rp "$prompt [$default]: " ans
    echo "${ans:-$default}"
  else
    read -rp "$prompt: " ans
    echo "$ans"
  fi
}

confirm() { # confirm "prompt" -> returns 0 if yes
  local prompt="$1" ans
  read -rp "$prompt [y/N]: " ans
  [[ "$ans" =~ ^[Yy]$ ]]
}

pause_guided() { # pause_guided "what to do" -> waits for Enter
  echo
  read -rp "  ↳ Press Enter once you've run this yourself... " _
}

DRY_RUN=0
GUIDED=0
SELECTIVE=0
MODE="apply"
SELECTED_STEPS=""

step_enabled() { # step_enabled "tag" -> true if this step should run
  [ "$SELECTIVE" -eq 0 ] && return 0
  case ",$SELECTED_STEPS," in
    *",$1,"*) return 0 ;;
    *) return 1 ;;
  esac
}

show_banner() {
  c_cyan "  ╔══════════════════════════════════════╗"
  c_cyan "  ║        VPS Hardening Script           ║"
  c_cyan "  ╚══════════════════════════════════════╝"
}

show_step_picker() {
  echo
  c_bold "  Which parts do you want to run?"
  echo
  echo "    1) Create sudo user"
  echo "    2) SSH key setup"
  echo "    3) SSH daemon hardening (port, root login, password auth, banner)"
  echo "    4) fail2ban"
  echo "    5) UFW firewall"
  echo "    6) Unattended security upgrades"
  echo "    7) NTP time sync"
  echo "    8) Sysctl network hardening"
  echo "    9) Idle session timeout"
  echo "   10) PAM lockout policy"
  echo
  local raw
  read -rp "  Enter numbers, comma-separated (e.g. 1,3,5), or 'all': " raw
  if [ "$raw" = "all" ]; then
    SELECTED_STEPS="user,key,sshd,fail2ban,ufw,upgrades,ntp,sysctl,tmout,pam"
    return
  fi
  local tags=("user" "key" "sshd" "fail2ban" "ufw" "upgrades" "ntp" "sysctl" "tmout" "pam")
  local IFS=','
  local n picked=""
  for n in $raw; do
    n=$(echo "$n" | tr -d '[:space:]')
    if [[ "$n" =~ ^([1-9]|10)$ ]]; then
      picked="${picked}${tags[$((n-1))]},"
    fi
  done
  SELECTED_STEPS="$picked"
  if [ -z "$SELECTED_STEPS" ]; then
    c_red "  No valid steps selected."
    show_step_picker
  fi
}

show_menu() {
  show_banner
  echo
  c_bold "  How do you want to run this?"
  echo
  echo "    1) Apply hardening now      — makes real changes"
  echo "    2) Dry run                  — preview only, changes nothing"
  echo "    3) Rollback SSH config      — restore sshd_config from backup"
  echo "    4) Rollback PAM config      — restore common-auth from backup"
  echo "    5) Help"
  echo "    6) Exit"
  echo "    7) Run only selected parts  — pick which steps to run"
  echo "    8) Guided walkthrough       — script shows each command, you run it yourself"
  echo
  local choice
  read -rp "  Choose [1-8]: " choice
  case "$choice" in
    1) DRY_RUN=0; GUIDED=0; SELECTIVE=0; MODE="apply" ;;
    2) DRY_RUN=1; GUIDED=0; SELECTIVE=0; MODE="apply" ;;
    3) MODE="rollback-ssh" ;;
    4) MODE="rollback-pam" ;;
    5) echo; sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    6) echo "  Exiting."; exit 0 ;;
    7)
      show_step_picker
      echo
      c_bold "  Dry run or real?"
      echo
      echo "    1) Dry run   — preview only, changes nothing"
      echo "    2) Real      — makes actual changes"
      echo
      local run_choice
      read -rp "  Choose [1-2]: " run_choice
      case "$run_choice" in
        1) DRY_RUN=1 ;;
        2) DRY_RUN=0 ;;
        *) c_red "  Not a valid choice, defaulting to dry run."; DRY_RUN=1 ;;
      esac
      GUIDED=0; SELECTIVE=1; MODE="apply"
      ;;
    8) DRY_RUN=1; GUIDED=1; SELECTIVE=0; MODE="apply" ;;
    *) echo; c_red "  Not a valid choice."; echo; show_menu ;;
  esac
}

if [ $# -eq 0 ]; then
  show_menu
else
  for arg in "$@"; do
    case "$arg" in
      --dry-run) DRY_RUN=1 ;;
      --guided) DRY_RUN=1; GUIDED=1 ;;
      --rollback) MODE="rollback-ssh" ;;
      --rollback-pam) MODE="rollback-pam" ;;
      -h|--help)
        sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'
        exit 0
        ;;
      *)
        echo "Unknown option: $arg (use --dry-run, --guided, --rollback, --rollback-pam, or --help)"
        exit 1
        ;;
    esac
  done
fi

# ---------- helpers ----------
# run "description" cmd args...
# In guided mode: shows the exact command and waits for you to run it yourself.
# In dry-run mode: prints what would happen and does not execute.
# Otherwise: runs the command for real.
run() {
  local desc="$1"; shift
  if [ "$GUIDED" -eq 1 ]; then
    c_cyan "  → $desc"
    echo "    Run this yourself:"
    echo "        $*"
    pause_guided
  elif [ "$DRY_RUN" -eq 1 ]; then
    echo -e "  \033[36m[DRY-RUN]\033[0m $desc"
    echo "            would run: $*"
  else
    "$@"
  fi
}

# write_file "description" "path" <<< "content"
# In guided mode: shows the content and waits for you to create the file yourself.
# In dry-run mode: prints the content instead of writing it.
write_file() {
  local desc="$1" path="$2" content
  content="$(cat -)"
  if [ "$GUIDED" -eq 1 ]; then
    c_cyan "  → $desc"
    echo "    Create/edit $path yourself with this content:"
    echo "    ----------------------------------------"
    echo "$content" | sed 's/^/    /'
    echo "    ----------------------------------------"
    pause_guided
  elif [ "$DRY_RUN" -eq 1 ]; then
    echo -e "  \033[36m[DRY-RUN]\033[0m $desc"
    echo "            would write to: $path"
    echo "----------------------------------------"
    echo "$content"
    echo "----------------------------------------"
  else
    echo "$content" > "$path"
  fi
}

require_root() {
  if [ "$EUID" -ne 0 ]; then
    c_red "This script must be run as root (sudo bash harden_vps.sh)."
    exit 1
  fi
}

require_root

# ---------- detect hostname / public IP ----------
SYS_HOSTNAME=$(hostname -f 2>/dev/null || hostname 2>/dev/null || echo "")
if [ -n "$SYS_HOSTNAME" ]; then
  SSH_TARGET="$SYS_HOSTNAME"
else
  SSH_TARGET="<server-ip>"
fi
KEYGEN_LABEL="${SYS_HOSTNAME:-vps}"

# ---------- detect Docker (affects sysctl ip_forward decision) ----------
DOCKER_PRESENT=0
if command -v docker &>/dev/null || systemctl is-active --quiet docker 2>/dev/null; then
  DOCKER_PRESENT=1
fi

# ---------- recap tracking ----------
RECAP=()
record() { RECAP+=("$1 $2"); }  # record "✓|✗|•" "message"

SSHD_CONFIG="/etc/ssh/sshd_config"

# ---------- rollback mode ----------
rollback_file() { # rollback_file "/path/to/file" "restart_cmd (or empty)"
  local target="$1" restart_cmd="$2"
  mapfile -t backups < <(ls -1t ${target}.bak.* 2>/dev/null || true)
  if [ "${#backups[@]}" -eq 0 ]; then
    c_red "No backups found matching ${target}.bak.*"
    exit 1
  fi
  echo "Available backups (newest first):"
  select_i=1
  for b in "${backups[@]}"; do
    ts="${b##*.bak.}"
    echo "  $select_i) $b  ($(date -d "@$ts" 2>/dev/null || echo "unknown time"))"
    select_i=$((select_i+1))
  done
  local latest="${backups[0]}"
  echo
  echo "Diff between current file and most recent backup ($latest):"
  diff "$latest" "$target" || true
  echo
  if confirm "Restore $target from $latest?"; then
    if [ "$DRY_RUN" -eq 1 ]; then
      c_yellow "[DRY-RUN] would copy $latest -> $target"
      [ -n "$restart_cmd" ] && c_yellow "[DRY-RUN] would run: $restart_cmd"
    else
      cp "$latest" "$target"
      if [ "$target" = "$SSHD_CONFIG" ]; then
        sshd -t && c_green "sshd config syntax OK." || { c_red "Restored config has a syntax error — not restarting SSH. Check manually."; exit 1; }
      fi
      if [ -n "$restart_cmd" ]; then
        eval "$restart_cmd"
      fi
      c_green "Restored $target from $latest."
      [ -n "$restart_cmd" ] && c_green "Ran: $restart_cmd"
    fi
  else
    echo "Rollback cancelled."
  fi
  return 0
}

if [ "$MODE" = "rollback-ssh" ]; then
  show_banner
  c_yellow "  SSH config rollback"
  rollback_file "$SSHD_CONFIG" "systemctl restart ssh"
  exit 0
fi

if [ "$MODE" = "rollback-pam" ]; then
  show_banner
  c_yellow "  PAM config rollback"
  echo "  Note: PAM changes take effect immediately for new auth attempts —"
  echo "  no service restart needed. Test 'sudo -v' in a new session after this."
  rollback_file "/etc/pam.d/common-auth" ""
  exit 0
fi

# ---------- apply mode ----------
show_banner
if [ "$GUIDED" -eq 1 ]; then
  c_yellow "  Running in GUIDED mode: you'll be shown each command and run it yourself."
elif [ "$DRY_RUN" -eq 1 ]; then
  c_yellow "  Running in --dry-run mode: no changes will be made, only shown."
else
  c_yellow "  Running in APPLY mode: real changes will be made."
fi
echo "This automates: sudo user creation, SSH key setup, sshd hardening,"
echo "fail2ban, and UFW firewall rules. Docker hardening and manual"
echo "session-testing pauses from the original guide are skipped."
echo
c_red "IMPORTANT: Before disabling password auth or root login, make sure"
c_red "you have your VPS provider's web console/VNC access available as a"
c_red "fallback in case something is misconfigured. This script cannot"
c_red "verify a new SSH session actually works for you."
if [ "$DRY_RUN" -eq 0 ]; then
  c_yellow "Tip: re-run with --rollback if sshd_config changes break something."
fi
echo
confirm "Continue?" || exit 0

# ---------- safe defaults so skipped steps don't break later references ----------
USERNAME=""
USER_HOME=""
SSH_PORT="22"
KEY_PRESENT=0

# ---------- 1. sudo user ----------
if step_enabled "user"; then
c_yellow "\n--- Step 1: Create sudo user ---"
if confirm "Create a new non-root sudo user?"; then
  USERNAME=$(ask "Username" "adminuser")
  if id "$USERNAME" &>/dev/null; then
    c_yellow "User $USERNAME already exists, skipping creation."
  else
    run "Create user $USERNAME" adduser "$USERNAME"
    run "Add $USERNAME to sudo group" usermod -aG sudo "$USERNAME"
    c_green "Created $USERNAME and added to sudo group."
    record "✓" "Sudo user '$USERNAME' created"
  fi
else
  USERNAME=$(ask "Existing sudo username to configure SSH for")
  if ! id "$USERNAME" &>/dev/null && [ "$DRY_RUN" -eq 0 ]; then
    c_red "User $USERNAME does not exist. Exiting."
    exit 1
  fi
  record "✓" "Sudo user '$USERNAME' (existing)"
fi

if id "$USERNAME" &>/dev/null; then
  USER_HOME=$(eval echo "~$USERNAME")
else
  USER_HOME="/home/$USERNAME"
fi
else
  record "•" "Sudo user step not selected"
fi

# ---------- 2. SSH key ----------
if step_enabled "key"; then
c_yellow "\n--- Step 2: SSH key authentication ---"
if [ -z "$USERNAME" ]; then
  USERNAME=$(ask "Which sudo username is this key for" "adminuser")
  if id "$USERNAME" &>/dev/null; then
    USER_HOME=$(eval echo "~$USERNAME")
  else
    USER_HOME="/home/$USERNAME"
  fi
fi
run "Create $USER_HOME/.ssh" mkdir -p "$USER_HOME/.ssh"
run "chmod 700 $USER_HOME/.ssh" chmod 700 "$USER_HOME/.ssh"
run "Ensure authorized_keys exists" touch "$USER_HOME/.ssh/authorized_keys"
run "chmod 600 authorized_keys" chmod 600 "$USER_HOME/.ssh/authorized_keys"

if ! confirm "Do you already have an SSH key pair on your local machine?"; then
  echo
  c_yellow "Run this on your LOCAL machine (not this server), in a separate terminal:"
  echo
  echo "    ssh-keygen -t ed25519 -C \"$USERNAME@$KEYGEN_LABEL\""
  echo
  echo "Press enter to accept the default file location, and set a passphrase"
  echo "if you want one. Then print the public key with:"
  echo
  echo "    cat ~/.ssh/id_ed25519.pub"
  echo
  echo "Copy that output and paste it below."
  echo
fi

echo "Paste the PUBLIC key (e.g. contents of ~/.ssh/id_ed25519.pub from your"
echo "local machine) to authorize for $USERNAME. Leave blank to skip if"
echo "already configured."
PUBKEY=$(ask "Public key" "")
KEY_PRESENT=0
if [ -n "$PUBKEY" ]; then
  if [ "$DRY_RUN" -eq 0 ] && grep -qF "$PUBKEY" "$USER_HOME/.ssh/authorized_keys" 2>/dev/null; then
    c_yellow "Key already present, skipping."
    KEY_PRESENT=1
  else
    if [ "$GUIDED" -eq 1 ]; then
      c_cyan "  → Add this key to $USER_HOME/.ssh/authorized_keys yourself:"
      echo "        echo '$PUBKEY' >> $USER_HOME/.ssh/authorized_keys"
      pause_guided
    elif [ "$DRY_RUN" -eq 1 ]; then
      echo -e "  \033[36m[DRY-RUN]\033[0m would append key to $USER_HOME/.ssh/authorized_keys"
    else
      echo "$PUBKEY" >> "$USER_HOME/.ssh/authorized_keys"
      c_green "Key added to $USER_HOME/.ssh/authorized_keys."
    fi
    KEY_PRESENT=1
    record "✓" "SSH key added for '$USERNAME'"
  fi
else
  record "•" "No SSH key added this run"
fi
run "chown $USERNAME .ssh dir" chown -R "$USERNAME:$USERNAME" "$USER_HOME/.ssh"

if [ "$DRY_RUN" -eq 0 ] && [ ! -s "$USER_HOME/.ssh/authorized_keys" ]; then
  c_red "WARNING: authorized_keys is empty. If you disable password auth"
  c_red "below without a working key, you will lock yourself out."
  confirm "Continue anyway?" || exit 0
fi
else
  record "•" "SSH key step not selected"
fi

# ---------- 3/4. sshd hardening ----------
if step_enabled "sshd"; then
c_yellow "\n--- Step 3-4: SSH daemon hardening ---"
SSH_PORT=$(ask "SSH port" "22")

if [ "$DRY_RUN" -eq 1 ]; then
  if [ "$GUIDED" -eq 1 ]; then
    c_cyan "  → Back up sshd_config yourself before editing it:"
    echo "        sudo cp $SSHD_CONFIG ${SSHD_CONFIG}.bak.\$(date +%s)"
    pause_guided
  else
    echo -e "  \033[36m[DRY-RUN]\033[0m would back up $SSHD_CONFIG to ${SSHD_CONFIG}.bak.\$(date +%s)"
  fi
  # work on a scratch copy so dry-run/guided sed calls don't touch the real file
  WORK_CONFIG=$(mktemp)
  cp "$SSHD_CONFIG" "$WORK_CONFIG"
else
  cp "$SSHD_CONFIG" "${SSHD_CONFIG}.bak.$(date +%s)"
  WORK_CONFIG="$SSHD_CONFIG"
fi

set_sshd_option() {
  local key="$1" value="$2"
  if [ "$DRY_RUN" -eq 1 ]; then
    local current
    current=$(grep -E "^\s*#?\s*${key}\s+" "$WORK_CONFIG" | tail -n1 || true)
    if [ "$GUIDED" -eq 0 ]; then
      echo -e "  \033[36m[DRY-RUN]\033[0m would set: $key $value  (currently: ${current:-not set})"
    fi
  fi
  if grep -qE "^\s*#?\s*${key}\s+" "$WORK_CONFIG"; then
    sed -i -E "s|^\s*#?\s*${key}\s+.*|${key} ${value}|" "$WORK_CONFIG"
  else
    echo "${key} ${value}" >> "$WORK_CONFIG"
  fi
}

mkdir -p /run/sshd  # sshd -t fails with "missing privilege separation directory" without this on some minimal systems

set_sshd_option "Port" "$SSH_PORT"
set_sshd_option "PubkeyAuthentication" "yes"
set_sshd_option "PermitEmptyPasswords" "no"
set_sshd_option "X11Forwarding" "no"
set_sshd_option "MaxAuthTries" "3"
set_sshd_option "ClientAliveInterval" "300"
set_sshd_option "ClientAliveCountMax" "2"

record "✓" "SSH port: $SSH_PORT"

if confirm "Disable root SSH login now (PermitRootLogin no)?"; then
  set_sshd_option "PermitRootLogin" "no"
  record "✓" "Root SSH login disabled"
else
  record "•" "Root SSH login left enabled"
fi

if [ "$KEY_PRESENT" -eq 1 ] || [ "$DRY_RUN" -eq 1 ]; then
  if confirm "Disable SSH password authentication now? (make sure your key works first)"; then
    set_sshd_option "PasswordAuthentication" "no"
    set_sshd_option "AuthenticationMethods" "publickey"
    record "✓" "Password auth disabled (key-only)"
  else
    set_sshd_option "PasswordAuthentication" "yes"
    c_yellow "Leaving password authentication ON."
    record "•" "Password auth left ON"
  fi
else
  set_sshd_option "PasswordAuthentication" "yes"
  c_yellow "No key on file — leaving password authentication ON."
  record "•" "Password auth left ON (no key on file)"
fi

if confirm "Add a pre-login warning banner shown before SSH authentication?"; then
  write_file "pre-auth banner" "/etc/issue.net" <<'EOF'
***************************************************************
  NOTICE: This system is for authorized use only. All activity
  may be monitored and logged. Unauthorized access is prohibited
  and may be subject to legal action.
***************************************************************
EOF
  set_sshd_option "Banner" "/etc/issue.net"
  record "✓" "Pre-login SSH banner configured"
else
  record "•" "Login banner skipped"
fi

if [ "$DRY_RUN" -eq 1 ]; then
  if [ "$GUIDED" -eq 1 ]; then
    c_cyan "  → Apply these SSH config changes yourself:"
    echo "    Edit $SSHD_CONFIG (e.g. sudo nano $SSHD_CONFIG) so it matches:"
    echo "    ----------------------------------------"
    diff "$SSHD_CONFIG" "$WORK_CONFIG" | sed 's/^/    /' || true
    echo "    ----------------------------------------"
    echo "    Then test and restart:"
    echo "        sudo sshd -t && sudo systemctl restart ssh"
    pause_guided
  else
    echo "  [DRY-RUN] checking syntax of proposed config (not applied)..."
    sshd -t -f "$WORK_CONFIG" && c_green "  Proposed config syntax OK." || c_red "  Proposed config has a syntax error."
    echo "  [DRY-RUN] would restart ssh"
  fi
  rm -f "$WORK_CONFIG"
else
  sshd -t && c_green "sshd config syntax OK." || { c_red "sshd config has a syntax error — not restarting SSH."; exit 1; }
  systemctl restart ssh
  c_green "SSH daemon restarted on port $SSH_PORT."
fi
else
  record "•" "SSH daemon hardening step not selected"
fi

# ---------- 5. fail2ban ----------
if step_enabled "fail2ban"; then
if [ -z "$SSH_PORT" ]; then SSH_PORT="22"; fi
c_yellow "\n--- Step 5: Fail2ban ---"
if confirm "Install and configure fail2ban?"; then
  run "apt update" apt update -y
  run "apt install fail2ban" apt install -y fail2ban
  write_file "fail2ban jail.local" "/etc/fail2ban/jail.local" <<EOF
[DEFAULT]
bantime  = 1h
findtime = 10m
maxretry = 5
backend  = systemd

[sshd]
enabled  = true
port     = $SSH_PORT
logpath  = %(sshd_log)s
backend  = %(sshd_backend)s
EOF
  run "enable fail2ban" systemctl enable fail2ban
  run "restart fail2ban" systemctl restart fail2ban
  [ "$DRY_RUN" -eq 0 ] && c_green "fail2ban installed and running."
  record "✓" "fail2ban installed and enabled"
else
  record "•" "fail2ban skipped"
fi
else
  record "•" "fail2ban step not selected"
fi

# ---------- 6-9. UFW ----------
if step_enabled "ufw"; then
if [ -z "$SSH_PORT" ]; then SSH_PORT="22"; fi
c_yellow "\n--- Step 6-9: Firewall (UFW) ---"
if confirm "Configure UFW firewall?"; then
  run "apt install ufw" apt install -y ufw
  run "ufw default deny incoming" ufw default deny incoming
  run "ufw default allow outgoing" ufw default allow outgoing

  MY_IP=$(ask "Your public IP (leave blank to allow SSH from anywhere)" "")
  if [ -n "$MY_IP" ]; then
    run "restrict SSH to $MY_IP" ufw allow from "$MY_IP" to any port "$SSH_PORT" proto tcp comment 'SSH - my IP only'
    record "✓" "UFW: SSH restricted to $MY_IP"
  else
    run "open SSH to anywhere" ufw allow "${SSH_PORT}/tcp" comment 'SSH'
    record "•" "UFW: SSH open to anywhere"
  fi

  if confirm "Allow public HTTP/HTTPS (80/443)?"; then
    run "allow HTTP" ufw allow 80/tcp comment 'HTTP'
    run "allow HTTPS" ufw allow 443/tcp comment 'HTTPS'
    record "✓" "UFW: 80/443 opened to public"
  fi

  if confirm "Restrict admin panel port(s) to your IP?"; then
    ADMIN_PORTS_RAW=$(ask "Admin panel port(s), comma-separated" "8080")
    ADMIN_IP=$(ask "Your public IP for admin access" "$MY_IP")
    IFS=',' read -ra ADMIN_PORT_LIST <<< "$ADMIN_PORTS_RAW"
    for RAW_PORT in "${ADMIN_PORT_LIST[@]}"; do
      ADMIN_PORT=$(echo "$RAW_PORT" | tr -d '[:space:]')
      [ -z "$ADMIN_PORT" ] && continue
      if [ -z "$ADMIN_IP" ]; then
        c_red "No IP given — refusing to open admin port $ADMIN_PORT to everyone. Skipping."
        record "✓" "UFW: admin port $ADMIN_PORT not opened (no IP given)"
      else
        run "restrict admin port $ADMIN_PORT to $ADMIN_IP" ufw allow from "$ADMIN_IP" to any port "$ADMIN_PORT" proto tcp comment 'Admin panel - my IP only'
        record "✓" "UFW: admin port $ADMIN_PORT restricted to $ADMIN_IP"
      fi
    done
  fi

  run "enable ufw" ufw --force enable
  if [ "$DRY_RUN" -eq 0 ]; then
    c_green "UFW enabled."
    ufw status verbose
  fi
  record "✓" "UFW enabled (default deny incoming)"
else
  record "✗" "UFW skipped (no firewall active)"
fi
else
  record "•" "UFW step not selected"
fi

# ---------- 10. Unattended upgrades ----------
if step_enabled "upgrades"; then
c_yellow "\n--- Step 10: Unattended security upgrades ---"
if confirm "Install and enable automatic security updates?"; then
  run "apt update" apt update -y
  run "apt install unattended-upgrades" apt install -y unattended-upgrades
  write_file "auto-upgrades config" "/etc/apt/apt.conf.d/20auto-upgrades" <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF
  run "enable unattended-upgrades" systemctl enable unattended-upgrades
  run "restart unattended-upgrades" systemctl restart unattended-upgrades
  record "✓" "Unattended security upgrades enabled"
else
  record "•" "Unattended upgrades skipped"
fi
else
  record "•" "Unattended upgrades step not selected"
fi

# ---------- 11. NTP time sync ----------
if step_enabled "ntp"; then
c_yellow "\n--- Step 11: NTP time sync ---"
if confirm "Install and enable chrony for accurate time sync?"; then
  run "apt install chrony" apt install -y chrony
  run "enable chrony" systemctl enable chrony
  run "restart chrony" systemctl restart chrony
  record "✓" "chrony (NTP) enabled"
else
  record "•" "NTP sync skipped"
fi
else
  record "•" "NTP sync step not selected"
fi

# ---------- 12. Sysctl network hardening ----------
if step_enabled "sysctl"; then
c_yellow "\n--- Step 12: Sysctl network hardening ---"
if confirm "Apply sysctl network hardening (ICMP redirects, source routing, SYN cookies, rp_filter)?"; then
  IP_FORWARD_LINE="net.ipv4.ip_forward = 0"
  if [ "$DOCKER_PRESENT" -eq 1 ]; then
    IP_FORWARD_LINE="# net.ipv4.ip_forward intentionally left untouched — Docker is installed and needs it"
    c_yellow "Docker detected — leaving net.ipv4.ip_forward untouched so container networking keeps working."
  fi
  write_file "sysctl hardening" "/etc/sysctl.d/99-hardening.conf" <<EOF
# VPS hardening — network stack settings
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
$IP_FORWARD_LINE
EOF
  run "apply sysctl settings" sysctl --system
  record "✓" "Sysctl network hardening applied"
else
  record "•" "Sysctl hardening skipped"
fi
else
  record "•" "Sysctl hardening step not selected"
fi

# ---------- 13. Idle session timeout ----------
if step_enabled "tmout"; then
c_yellow "\n--- Step 13: Idle session timeout ---"
if confirm "Auto-logout idle interactive shell sessions?"; then
  TMOUT_MINUTES=$(ask "Idle timeout in minutes" "15")
  TMOUT_SECONDS=$((TMOUT_MINUTES * 60))
  write_file "shell idle timeout" "/etc/profile.d/99-tmout.sh" <<EOF
# Auto-logout idle interactive shells after ${TMOUT_MINUTES} minutes
TMOUT=${TMOUT_SECONDS}
readonly TMOUT
export TMOUT
EOF
  record "✓" "Idle session timeout: ${TMOUT_MINUTES}m"
else
  record "•" "Idle session timeout skipped"
fi
else
  record "•" "Idle session timeout step not selected"
fi

# ---------- 14. PAM lockout policy ----------
if step_enabled "pam"; then
c_yellow "\n--- Step 14: PAM lockout policy ---"
if confirm "Lock accounts out after repeated failed password attempts (pam_faillock)?"; then
  c_red "This edits /etc/pam.d/common-auth, which sudo also relies on. A backup"
  c_red "is made first, and it can be undone with: sudo bash $0 --rollback-pam"
  c_red "Test 'sudo -v' in a NEW terminal after this run, before closing this session."

  PAM_FILE="/etc/pam.d/common-auth"
  DENY_COUNT=$(ask "Lock account after this many failed attempts" "5")
  UNLOCK_MIN=$(ask "Auto-unlock after this many minutes" "15")
  UNLOCK_SEC=$((UNLOCK_MIN * 60))

  if [ "$GUIDED" -eq 1 ]; then
    c_cyan "  → Back up and configure PAM lockout yourself:"
    echo "        sudo cp $PAM_FILE ${PAM_FILE}.bak.\$(date +%s)"
    echo "        sudo tee /etc/security/faillock.conf > /dev/null <<'FAILEOF'"
    echo "deny = ${DENY_COUNT}"
    echo "unlock_time = ${UNLOCK_SEC}"
    echo "FAILEOF"
    if grep -q pam_faillock "$PAM_FILE" 2>/dev/null; then
      echo "    pam_faillock already appears to be configured in $PAM_FILE — check before editing further."
    else
      echo "    Then edit $PAM_FILE and add these three lines around the pam_unix.so auth line:"
      echo "        auth        required                        pam_faillock.so preauth"
      echo "        auth        [success=1 default=ignore]       pam_unix.so nullok   (your existing line)"
      echo "        auth        [default=die]                   pam_faillock.so authfail"
      echo "        auth        sufficient                      pam_faillock.so authsucc"
    fi
    record "•" "PAM lockout: deny=${DENY_COUNT}, unlock=${UNLOCK_MIN}m (guided, apply yourself)"
    pause_guided
  elif [ "$DRY_RUN" -eq 1 ]; then
    echo -e "  \033[36m[DRY-RUN]\033[0m would back up $PAM_FILE to ${PAM_FILE}.bak.\$(date +%s)"
    echo -e "  \033[36m[DRY-RUN]\033[0m would write /etc/security/faillock.conf: deny=${DENY_COUNT}, unlock_time=${UNLOCK_SEC}"
    if grep -q pam_faillock "$PAM_FILE" 2>/dev/null; then
      echo -e "  \033[36m[DRY-RUN]\033[0m pam_faillock already present in $PAM_FILE — no change needed"
    else
      echo -e "  \033[36m[DRY-RUN]\033[0m would insert pam_faillock preauth/authfail/authsucc lines into $PAM_FILE"
      echo -e "  \033[36m[DRY-RUN]\033[0m (if the expected pam_unix.so line can't be found, the edit is skipped automatically)"
    fi
    record "•" "PAM lockout: deny=${DENY_COUNT}, unlock=${UNLOCK_MIN}m (dry-run, not applied)"
  else
    cp "$PAM_FILE" "${PAM_FILE}.bak.$(date +%s)"
    write_file "faillock thresholds" "/etc/security/faillock.conf" <<EOF
deny = ${DENY_COUNT}
unlock_time = ${UNLOCK_SEC}
EOF
    if grep -q pam_faillock "$PAM_FILE" 2>/dev/null; then
      c_yellow "pam_faillock already configured in $PAM_FILE — leaving as-is."
      record "✓" "PAM lockout: deny=${DENY_COUNT}, unlock=${UNLOCK_MIN}m (already configured)"
    else
      TMP_PAM=$(mktemp)
      awk '
        BEGIN { pre=0; post=0 }
        pre==0 && /^auth[ \t]/ && /pam_unix\.so/ {
          print "auth        required                        pam_faillock.so preauth"
          pre=1
        }
        { print }
        pre==1 && post==0 && /^auth[ \t]/ && /pam_unix\.so/ {
          print "auth        [default=die]                   pam_faillock.so authfail"
          print "auth        sufficient                      pam_faillock.so authsucc"
          post=1
        }
      ' "$PAM_FILE" > "$TMP_PAM"

      if grep -q "pam_faillock.so preauth" "$TMP_PAM" && \
         grep -q "pam_faillock.so authfail" "$TMP_PAM" && \
         grep -q "pam_faillock.so authsucc" "$TMP_PAM"; then
        mv "$TMP_PAM" "$PAM_FILE"
        c_green "pam_faillock lines inserted into $PAM_FILE."
        record "✓" "PAM lockout: deny=${DENY_COUNT}, unlock=${UNLOCK_MIN}m"
      else
        rm -f "$TMP_PAM"
        c_red "Could not safely locate the expected pam_unix.so line in $PAM_FILE —"
        c_red "skipping the PAM edit rather than risk a broken auth stack."
        c_red "faillock.conf thresholds were written but have no effect without this."
        record "✗" "PAM lockout NOT applied (pam_unix.so line not found)"
      fi
    fi
  fi
else
  record "•" "PAM lockout skipped"
fi
else
  record "•" "PAM lockout step not selected"
fi

# ---------- automated verification ----------
DRY_NOTE=""
[ "$DRY_RUN" -eq 1 ] && DRY_NOTE=" (baseline — dry-run made no changes)"

SSHD_T_OUT=$(sshd -T 2>/dev/null || true)
if echo "$SSHD_T_OUT" | grep -qi '^permitrootlogin no'; then
  record "✓" "Verify: root login blocked$DRY_NOTE"
else
  record "✗" "Verify: root login still allowed$DRY_NOTE"
fi

if echo "$SSHD_T_OUT" | grep -qi '^passwordauthentication no'; then
  record "✓" "Verify: password auth blocked$DRY_NOTE"
else
  record "✗" "Verify: password auth still allowed$DRY_NOTE"
fi

if [ -n "$USER_HOME" ]; then
  if [ -s "$USER_HOME/.ssh/authorized_keys" ]; then
    record "✓" "Verify: authorized_keys has a key"
  else
    record "✗" "Verify: authorized_keys is empty"
  fi
fi

if systemctl is-active --quiet fail2ban 2>/dev/null; then
  record "✓" "Verify: fail2ban is running"
else
  record "✗" "Verify: fail2ban is not running"
fi

if command -v ufw &>/dev/null && ufw status 2>/dev/null | grep -qi '^Status: active'; then
  record "✓" "Verify: UFW is active"
else
  record "✗" "Verify: UFW is not active"
fi

# Docker ports bypass UFW — flag anything docker-proxy exposes publicly besides SSH
DOCKER_EXPOSED=$(ss -tulpn 2>/dev/null | grep 'docker-proxy' | grep -Ev "0\.0\.0\.0:${SSH_PORT}\b|\[::\]:${SSH_PORT}\b" | awk '{print $5}' | sed -E 's/.*:([0-9]+)$/\1/' | sort -u | tr '\n' ' ') || true
if [ -n "$DOCKER_EXPOSED" ]; then
  record "✗" "Docker exposes ports $DOCKER_EXPOSED directly (bypasses UFW) — check: sudo iptables -L DOCKER-USER -n"
fi

if systemctl is-active --quiet unattended-upgrades 2>/dev/null; then
  record "✓" "Verify: unattended-upgrades is running"
fi

if systemctl is-active --quiet chrony 2>/dev/null; then
  record "✓" "Verify: chrony (NTP) is running"
fi

if [ -f /etc/sysctl.d/99-hardening.conf ] && [ "$DRY_RUN" -eq 0 ]; then
  CURRENT_SYNCOOKIES=$(sysctl -n net.ipv4.tcp_syncookies 2>/dev/null || echo "")
  if [ "$CURRENT_SYNCOOKIES" = "1" ]; then
    record "✓" "Verify: sysctl hardening is live"
  else
    record "✗" "Verify: sysctl hardening file exists but isn't applied — run 'sysctl --system'"
  fi
fi

# ---------- recap ----------
c_green "\n=== Recap ==="
if [ "$SELECTIVE" -eq 1 ]; then
  c_yellow "(only selected parts were run: $SELECTED_STEPS)"
fi
if [ "$GUIDED" -eq 1 ]; then
  c_yellow "(guided walkthrough — these are the commands you were shown, not verified changes)"
elif [ "$DRY_RUN" -eq 1 ]; then
  c_yellow "(dry run — nothing below was actually applied)"
fi
if [ "${#RECAP[@]}" -eq 0 ]; then
  echo "  (nothing to report)"
else
  for item in "${RECAP[@]}"; do
    case "$item" in
      "✓"*) c_green "  $item" ;;
      "✗"*) c_red "  $item" ;;
      *) echo "  $item" ;;
    esac
  done
fi

echo
echo "Open ports (publicly reachable):"
ss -tulpn 2>/dev/null | awk 'NR>1' | while read -r line; do
  addr=$(echo "$line" | awk '{print $5}')
  case "$addr" in
    0.0.0.0:*|\*:*|\[::\]:*)
      port="${addr##*:}"
      proto=$(echo "$line" | awk '{print $1}')
      proc=$(echo "$line" | grep -oP 'users:\(\("\K[^"]+' || true)
      if [ -n "$proc" ]; then
        echo "$port/$proto ($proc)"
      else
        echo "$port/$proto"
      fi
      ;;
  esac
done | sort -t/ -k1 -n -u | sed 's/^/  /'

echo
if [ -n "$USERNAME" ]; then
  c_yellow "Test from a NEW terminal (leave this session open):"
  echo "    ssh -p $SSH_PORT $USERNAME@$SSH_TARGET"
  echo
fi
if [ "$GUIDED" -eq 1 ]; then
  echo "Guided walkthrough finished. Nothing was applied automatically — the"
  echo "recap above reflects what you were shown, not verified changes."
  echo "Run '--dry-run' or the menu's option 2 afterward to verify what actually took effect."
elif [ "$DRY_RUN" -eq 1 ]; then
  echo "Re-run without --dry-run to apply."
else
  echo "Rollback SSH changes:  sudo bash $0 --rollback"
  echo "Rollback PAM changes:  sudo bash $0 --rollback-pam"
fi
