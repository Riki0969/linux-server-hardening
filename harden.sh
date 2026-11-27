#!/usr/bin/env bash
#
# harden.sh - Baseline security hardening for fresh Ubuntu/Debian servers.
#
# What it does (each step is idempotent and can be skipped):
#   1. Creates a non-root sudo user and installs SSH public keys for it
#   2. Hardens OpenSSH: no root login, no password auth, optional custom port
#   3. Configures UFW (deny incoming by default, rate-limited SSH)
#   4. Installs and configures fail2ban for SSH brute-force protection
#   5. Enables unattended security upgrades
#
# Safe by design:
#   * --dry-run prints every change without touching the system
#   * Refuses to disable password login if the new user has no SSH key
#   * Validates sshd config (sshd -t) before reloading and rolls back on error
#   * Backs up every file it modifies (<file>.bak.<timestamp>)
#
# License: MIT

set -Eeuo pipefail

readonly SCRIPT_NAME="${0##*/}"
readonly SCRIPT_VERSION="1.0.0"
TIMESTAMP="$(date +%Y%m%d-%H%M%S)"
readonly TIMESTAMP

# ----------------------------------------------------------------------------
# Defaults (override with flags or a config file, see --help)
# ----------------------------------------------------------------------------
NEW_USER=""
SSH_KEY=""
SSH_KEY_FILE=""
SSH_PORT="22"
EXTRA_PORTS=()
SUDO_NOPASSWD="false"
AUTO_REBOOT_TIME=""
DRY_RUN="false"
ASSUME_YES="false"
FORCE="false"
SKIP_USER="false"
SKIP_SSH="false"
SKIP_UFW="false"
SKIP_FAIL2BAN="false"
SKIP_UPDATES="false"
LOG_FILE="/var/log/server-hardening.log"
CONFIG_FILE=""

F2B_BANTIME="1h"
F2B_FINDTIME="10m"
F2B_MAXRETRY="5"

SSHD_DROPIN="/etc/ssh/sshd_config.d/00-hardening.conf"
F2B_JAIL="/etc/fail2ban/jail.d/sshd-hardening.local"
APT_AUTO="/etc/apt/apt.conf.d/20auto-upgrades"
APT_UU_LOCAL="/etc/apt/apt.conf.d/52unattended-upgrades-local"

# Step results for the final summary: "step|status|detail"
SUMMARY=()

# ----------------------------------------------------------------------------
# Output and logging
# ----------------------------------------------------------------------------
if [[ -t 1 ]]; then
    C_RESET=$'\e[0m'; C_RED=$'\e[31m'; C_GREEN=$'\e[32m'
    C_YELLOW=$'\e[33m'; C_BLUE=$'\e[34m'; C_BOLD=$'\e[1m'
else
    C_RESET=""; C_RED=""; C_GREEN=""; C_YELLOW=""; C_BLUE=""; C_BOLD=""
fi

_log() {
    local level="$1" color="$2"
    shift 2
    local line
    line="$(date '+%Y-%m-%d %H:%M:%S') [${level}] $*"
    printf '%s%s%s\n' "$color" "$line" "$C_RESET"
    printf '%s\n' "$line" >>"$LOG_FILE" 2>/dev/null || true
}
info()  { _log "INFO " "$C_BLUE" "$@"; }
ok()    { _log " OK  " "$C_GREEN" "$@"; }
warn()  { _log "WARN " "$C_YELLOW" "$@"; }
error() { _log "ERROR" "$C_RED" "$@" >&2; }
die()   { error "$@"; exit 1; }

section() {
    printf '\n%s==> %s%s\n' "$C_BOLD" "$*" "$C_RESET"
    printf '\n==> %s\n' "$*" >>"$LOG_FILE" 2>/dev/null || true
}

record() { SUMMARY+=("$1|$2|$3"); }

on_error() {
    local exit_code=$? line=$1
    error "Unexpected failure at line ${line} (exit code ${exit_code}). See ${LOG_FILE}."
    exit "$exit_code"
}
trap 'on_error $LINENO' ERR

# ----------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------

# Run a command, or just print it in dry-run mode.
run() {
    if [[ "$DRY_RUN" == "true" ]]; then
        printf '%s[dry-run]%s %s\n' "$C_YELLOW" "$C_RESET" "$*"
        printf '[dry-run] %s\n' "$*" >>"$LOG_FILE" 2>/dev/null || true
        return 0
    fi
    printf '+ %s\n' "$*" >>"$LOG_FILE" 2>/dev/null || true
    "$@" >>"$LOG_FILE" 2>&1
}

# Write content (from stdin) to a file only if it differs. Backs up the old file.
# Returns 0 if the file changed, 1 if it was already up to date.
write_file() {
    local path="$1" mode="${2:-0644}" content
    content="$(cat)"

    if [[ -f "$path" ]] && [[ "$(cat "$path")" == "$content" ]]; then
        return 1
    fi

    if [[ "$DRY_RUN" == "true" ]]; then
        printf '%s[dry-run]%s would write %s:\n' "$C_YELLOW" "$C_RESET" "$path"
        printf '%s\n' "$content" | sed 's/^/    | /'
        return 0
    fi

    if [[ -f "$path" ]]; then
        cp -p "$path" "${path}.bak.${TIMESTAMP}"
        info "Backed up ${path} -> ${path}.bak.${TIMESTAMP}"
    fi
    mkdir -p "$(dirname "$path")"
    printf '%s\n' "$content" >"$path"
    chmod "$mode" "$path"
    return 0
}

pkg_installed() {
    dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q "install ok installed"
}

APT_UPDATED="false"
ensure_packages() {
    local missing=() pkg
    for pkg in "$@"; do
        pkg_installed "$pkg" || missing+=("$pkg")
    done
    if ((${#missing[@]} == 0)); then
        return 0
    fi
    if [[ "$APT_UPDATED" == "false" ]]; then
        info "Refreshing package index"
        run env DEBIAN_FRONTEND=noninteractive apt-get update -q
        APT_UPDATED="true"
    fi
    info "Installing: ${missing[*]}"
    run env DEBIAN_FRONTEND=noninteractive apt-get install -y -q "${missing[@]}"
}

confirm() {
    [[ "$ASSUME_YES" == "true" || "$DRY_RUN" == "true" ]] && return 0
    local reply
    read -r -p "$1 [y/N] " reply
    [[ "$reply" =~ ^[Yy]$ ]]
}

usage() {
    cat <<EOF
${SCRIPT_NAME} v${SCRIPT_VERSION} - baseline hardening for Ubuntu/Debian servers

Usage: sudo ./${SCRIPT_NAME} --user NAME [options]

Required:
  -u, --user NAME            Non-root sudo user to create/configure

SSH keys (at least one is needed unless the user already has keys;
if none is given, root's authorized_keys are copied):
  -k, --ssh-key "KEY"        Public key string (e.g. "ssh-ed25519 AAAA... me@laptop")
  -K, --ssh-key-file PATH    File containing one or more public keys

Options:
  -p, --ssh-port PORT        SSH port (default: 22)
  -a, --allow-port SPEC      Extra UFW allow rule, repeatable (e.g. 80/tcp, 443/tcp)
      --sudo-nopasswd        Allow the user to sudo without a password
      --auto-reboot HH:MM    Let unattended-upgrades reboot at this time when needed
  -c, --config FILE          Load settings from a config file (see hardening.conf.example)
  -l, --log-file PATH        Log file (default: ${LOG_FILE})
      --skip-user | --skip-ssh | --skip-ufw | --skip-fail2ban | --skip-updates
                             Skip individual steps
  -n, --dry-run              Show what would change, change nothing
  -y, --yes                  Do not ask for confirmation
      --force                Disable SSH passwords even if no key is found (DANGEROUS)
  -h, --help                 Show this help
  -V, --version              Show version

Examples:
  sudo ./${SCRIPT_NAME} --user deploy --dry-run
  sudo ./${SCRIPT_NAME} --user deploy -K ~/id_ed25519.pub -p 2222 -a 80/tcp -a 443/tcp -y
EOF
}

# ----------------------------------------------------------------------------
# Argument parsing and validation
# ----------------------------------------------------------------------------
load_config() {
    local file="$1"
    [[ -r "$file" ]] || die "Cannot read config file: $file"
    # Only accept simple KEY=VALUE lines for known keys (no code execution).
    local key value
    while IFS='=' read -r key value || [[ -n "$key" ]]; do
        key="${key//[[:space:]]/}"
        [[ -z "$key" || "$key" == \#* ]] && continue
        value="${value%%#*}"
        value="${value#"${value%%[![:space:]]*}"}"
        value="${value%"${value##*[![:space:]]}"}"
        value="${value%\"}"; value="${value#\"}"
        case "$key" in
            NEW_USER|SSH_KEY|SSH_KEY_FILE|SSH_PORT|SUDO_NOPASSWD|AUTO_REBOOT_TIME|\
            F2B_BANTIME|F2B_FINDTIME|F2B_MAXRETRY|LOG_FILE)
                printf -v "$key" '%s' "$value" ;;
            EXTRA_PORTS)
                IFS=', ' read -r -a EXTRA_PORTS <<<"$value" ;;
            *) warn "Ignoring unknown config key: $key" ;;
        esac
    done <"$file"
}

parse_args() {
    # First pass: find --config so CLI flags can override it.
    local i
    for ((i = 1; i <= $#; i++)); do
        if [[ "${!i}" == "-c" || "${!i}" == "--config" ]]; then
            local j=$((i + 1))
            CONFIG_FILE="${!j:-}"
        fi
    done
    [[ -n "$CONFIG_FILE" ]] && load_config "$CONFIG_FILE"

    while (($# > 0)); do
        case "$1" in
            -u|--user)          NEW_USER="${2:?--user needs a value}"; shift ;;
            -k|--ssh-key)       SSH_KEY="${2:?--ssh-key needs a value}"; shift ;;
            -K|--ssh-key-file)  SSH_KEY_FILE="${2:?--ssh-key-file needs a value}"; shift ;;
            -p|--ssh-port)      SSH_PORT="${2:?--ssh-port needs a value}"; shift ;;
            -a|--allow-port)    EXTRA_PORTS+=("${2:?--allow-port needs a value}"); shift ;;
            --sudo-nopasswd)    SUDO_NOPASSWD="true" ;;
            --auto-reboot)      AUTO_REBOOT_TIME="${2:?--auto-reboot needs HH:MM}"; shift ;;
            -c|--config)        shift ;;  # already handled
            -l|--log-file)      LOG_FILE="${2:?--log-file needs a value}"; shift ;;
            --skip-user)        SKIP_USER="true" ;;
            --skip-ssh)         SKIP_SSH="true" ;;
            --skip-ufw)         SKIP_UFW="true" ;;
            --skip-fail2ban)    SKIP_FAIL2BAN="true" ;;
            --skip-updates)     SKIP_UPDATES="true" ;;
            -n|--dry-run)       DRY_RUN="true" ;;
            -y|--yes)           ASSUME_YES="true" ;;
            --force)            FORCE="true" ;;
            -h|--help)          usage; exit 0 ;;
            -V|--version)       echo "${SCRIPT_NAME} ${SCRIPT_VERSION}"; exit 0 ;;
            *)                  usage >&2; die "Unknown option: $1" ;;
        esac
        shift
    done
}

validate() {
    [[ -n "$NEW_USER" ]] || { usage >&2; die "--user is required"; }
    [[ "$NEW_USER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || die "Invalid username: $NEW_USER"
    [[ "$NEW_USER" != "root" ]] || die "--user must not be root"
    if ! [[ "$SSH_PORT" =~ ^[0-9]+$ ]] || ((SSH_PORT < 1 || SSH_PORT > 65535)); then
        die "Invalid SSH port: $SSH_PORT"
    fi
    [[ -z "$AUTO_REBOOT_TIME" || "$AUTO_REBOOT_TIME" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]] \
        || die "Invalid --auto-reboot time (expected HH:MM): $AUTO_REBOOT_TIME"
    [[ -z "$SSH_KEY_FILE" || -r "$SSH_KEY_FILE" ]] || die "Cannot read key file: $SSH_KEY_FILE"
    [[ "$F2B_MAXRETRY" =~ ^[0-9]+$ ]] || die "F2B_MAXRETRY must be a number"
    local p
    for p in "${EXTRA_PORTS[@]}"; do
        [[ "$p" =~ ^[0-9]{1,5}(:[0-9]{1,5})?(/(tcp|udp))?$ ]] || die "Invalid --allow-port: $p"
    done
}

preflight() {
    if [[ $EUID -ne 0 ]]; then
        if [[ "$DRY_RUN" == "true" ]]; then
            warn "Not running as root: dry-run results may be incomplete"
        else
            die "Run as root (sudo ./${SCRIPT_NAME} ...)"
        fi
    fi

    # Fall back to a local log file if the default is not writable (e.g. dry-run as user).
    if ! { touch "$LOG_FILE" 2>/dev/null; }; then
        LOG_FILE="./server-hardening.log"
        touch "$LOG_FILE"
    fi
    chmod 0600 "$LOG_FILE" 2>/dev/null || true

    [[ -r /etc/os-release ]] || die "Cannot detect OS (/etc/os-release missing)"
    # shellcheck source=/dev/null
    . /etc/os-release
    case "${ID:-}" in
        ubuntu|debian) ;;
        *) case " ${ID_LIKE:-} " in
               *" debian "*) warn "Untested Debian derivative: ${PRETTY_NAME:-unknown}" ;;
               *) die "Unsupported OS: ${PRETTY_NAME:-unknown} (Ubuntu/Debian only)" ;;
           esac ;;
    esac
    info "Detected ${PRETTY_NAME:-$ID}"
    command -v systemctl >/dev/null || die "systemd is required"
}

# ----------------------------------------------------------------------------
# Step 1: sudo user + SSH keys
# ----------------------------------------------------------------------------
collect_keys() {
    # Prints the deduplicated list of public keys to install.
    {
        [[ -n "$SSH_KEY" ]] && printf '%s\n' "$SSH_KEY"
        [[ -n "$SSH_KEY_FILE" ]] && cat "$SSH_KEY_FILE"
        if [[ -z "$SSH_KEY" && -z "$SSH_KEY_FILE" && -s /root/.ssh/authorized_keys ]]; then
            cat /root/.ssh/authorized_keys
        fi
    } | grep -E '^(ssh-(ed25519|rsa)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com) ' \
      | awk '!seen[$0]++' || true
}

setup_user() {
    section "Step 1/5: sudo user '${NEW_USER}'"
    local changed="false"

    if id "$NEW_USER" &>/dev/null; then
        ok "User ${NEW_USER} already exists"
    else
        run useradd --create-home --shell /bin/bash --user-group "$NEW_USER"
        changed="true"
        ok "Created user ${NEW_USER}"
    fi

    if id -nG "$NEW_USER" 2>/dev/null | tr ' ' '\n' | grep -qx sudo; then
        ok "${NEW_USER} is already in the sudo group"
    else
        run usermod -aG sudo "$NEW_USER"
        changed="true"
        ok "Added ${NEW_USER} to the sudo group"
    fi

    # SSH keys
    local home ssh_dir auth_keys keys added=0 key
    home="$(getent passwd "$NEW_USER" | cut -d: -f6 || true)"
    home="${home:-/home/${NEW_USER}}"
    ssh_dir="${home}/.ssh"
    auth_keys="${ssh_dir}/authorized_keys"
    keys="$(collect_keys)"

    if [[ -z "$keys" ]]; then
        warn "No SSH public keys provided (and root has none to copy)"
    else
        run install -d -m 0700 -o "$NEW_USER" -g "$NEW_USER" "$ssh_dir"
        while IFS= read -r key; do
            [[ -z "$key" ]] && continue
            if [[ -f "$auth_keys" ]] && grep -qxF "$key" "$auth_keys"; then
                continue
            fi
            if [[ "$DRY_RUN" == "true" ]]; then
                printf '%s[dry-run]%s add key to %s: %.50s...\n' "$C_YELLOW" "$C_RESET" "$auth_keys" "$key"
            else
                printf '%s\n' "$key" >>"$auth_keys"
            fi
            added=$((added + 1))
        done <<<"$keys"
        if [[ "$DRY_RUN" != "true" && -f "$auth_keys" ]]; then
            chown "$NEW_USER:$NEW_USER" "$auth_keys"
            chmod 0600 "$auth_keys"
        fi
        if ((added > 0)); then
            changed="true"
            ok "Installed ${added} SSH key(s) for ${NEW_USER}"
        else
            ok "SSH keys already installed"
        fi
    fi

    # sudo access: password or NOPASSWD
    local sudoers="/etc/sudoers.d/90-${NEW_USER}"
    if [[ "$SUDO_NOPASSWD" == "true" ]]; then
        if printf '%s ALL=(ALL) NOPASSWD:ALL\n' "$NEW_USER" | write_file "$sudoers" 0440; then
            [[ "$DRY_RUN" == "true" ]] || visudo -cf "$sudoers" >>"$LOG_FILE" 2>&1 \
                || { rm -f "$sudoers"; die "Invalid sudoers file generated, removed it"; }
            changed="true"
            ok "Passwordless sudo enabled for ${NEW_USER}"
        else
            ok "Passwordless sudo already configured"
        fi
    elif [[ "$(passwd -S "$NEW_USER" 2>/dev/null | awk '{print $2}')" != "P" ]]; then
        if [[ "$DRY_RUN" == "true" ]]; then
            warn "${NEW_USER} has no password: would prompt to set one (needed for sudo)"
        elif [[ -t 0 ]]; then
            info "Set a password for ${NEW_USER} (used for sudo only, not for SSH):"
            passwd "$NEW_USER"
            changed="true"
        else
            die "${NEW_USER} has no password and stdin is not a TTY. Set one first or use --sudo-nopasswd"
        fi
    fi

    if [[ "$changed" == "true" ]]; then
        record "sudo user" "changed" "$NEW_USER"
    else
        record "sudo user" "ok" "$NEW_USER"
    fi
}

# ----------------------------------------------------------------------------
# Step 2: SSH hardening
# ----------------------------------------------------------------------------
user_has_keys() {
    local home
    home="$(getent passwd "$NEW_USER" | cut -d: -f6 || true)"
    [[ -n "$home" && -s "${home}/.ssh/authorized_keys" ]] && return 0
    # In dry-run the user may not exist yet: trust the keys we would install.
    [[ "$DRY_RUN" == "true" && -n "$(collect_keys)" ]]
}

ssh_service() {
    if systemctl cat ssh.service &>/dev/null; then
        echo ssh
    else
        echo sshd
    fi
}

harden_ssh() {
    section "Step 2/5: OpenSSH hardening"

    if ! user_has_keys; then
        if [[ "$FORCE" == "true" ]]; then
            warn "No SSH key for ${NEW_USER}, continuing because of --force"
        else
            record "ssh" "skipped" "no SSH key for ${NEW_USER} (lockout protection)"
            error "Refusing to disable password login: ${NEW_USER} has no authorized SSH key."
            error "Pass --ssh-key/--ssh-key-file, or --force if you really know what you are doing."
            return 0
        fi
    fi

    # sshd uses the FIRST value it reads for each keyword, and the Include line
    # sits at the top of sshd_config, so a "00-" drop-in wins over cloud-init's
    # 50-cloud-init.conf and over the defaults below it.
    if ! grep -qE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' /etc/ssh/sshd_config; then
        warn "sshd_config has no Include for sshd_config.d, adding it at the top"
        if [[ "$DRY_RUN" != "true" ]]; then
            cp -p /etc/ssh/sshd_config "/etc/ssh/sshd_config.bak.${TIMESTAMP}"
            sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config
        fi
    fi

    local changed="false"
    if write_file "$SSHD_DROPIN" 0644 <<EOF
# Managed by linux-server-hardening (${SCRIPT_NAME} v${SCRIPT_VERSION})
Port ${SSH_PORT}
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
PermitEmptyPasswords no
MaxAuthTries 3
LoginGraceTime 30
X11Forwarding no
ClientAliveInterval 300
ClientAliveCountMax 2
EOF
    then
        changed="true"
    fi

    if [[ "$changed" == "false" ]]; then
        ok "SSH configuration already hardened"
        record "ssh" "ok" "port ${SSH_PORT}, keys only, no root"
        return 0
    fi

    if [[ "$DRY_RUN" == "true" ]]; then
        record "ssh" "changed" "port ${SSH_PORT}, keys only, no root (dry-run)"
        return 0
    fi

    mkdir -p /run/sshd
    if ! sshd -t >>"$LOG_FILE" 2>&1; then
        error "sshd config test failed, rolling back"
        if [[ -f "${SSHD_DROPIN}.bak.${TIMESTAMP}" ]]; then
            mv "${SSHD_DROPIN}.bak.${TIMESTAMP}" "$SSHD_DROPIN"
        else
            rm -f "$SSHD_DROPIN"
        fi
        record "ssh" "failed" "sshd -t rejected the config (rolled back)"
        return 0
    fi

    # Ubuntu 22.10+ may use socket activation: the port comes from ssh.socket,
    # regenerated from sshd_config by systemd's sshd-socket-generator.
    if systemctl is-active --quiet ssh.socket 2>/dev/null; then
        run systemctl daemon-reload
        run systemctl restart ssh.socket
    fi
    run systemctl restart "$(ssh_service)"

    if sshd -T 2>/dev/null | grep -qi '^passwordauthentication no'; then
        ok "SSH hardened (effective config verified with sshd -T)"
    else
        warn "SSH restarted but sshd -T does not report PasswordAuthentication no"
    fi
    warn "Keep this session open and test a NEW login: ssh -p ${SSH_PORT} ${NEW_USER}@<server-ip>"
    record "ssh" "changed" "port ${SSH_PORT}, keys only, no root"
}

# ----------------------------------------------------------------------------
# Step 3: UFW firewall
# ----------------------------------------------------------------------------
setup_ufw() {
    section "Step 3/5: UFW firewall"
    ensure_packages ufw

    local before=""
    command -v ufw >/dev/null && before="$(ufw status verbose 2>/dev/null || true)"

    run ufw default deny incoming
    run ufw default allow outgoing
    # Always allow SSH *before* enabling the firewall, to avoid locking ourselves out.
    run ufw limit "${SSH_PORT}/tcp" comment 'SSH (rate limited)'
    if [[ "$SSH_PORT" != "22" ]] && grep -q "^Port ${SSH_PORT}$" "$SSHD_DROPIN" 2>/dev/null; then
        # Port 22 is no longer used by sshd: drop the old rule if present.
        run ufw delete limit 22/tcp || true
        run ufw delete allow 22/tcp || true
    fi
    local p
    for p in "${EXTRA_PORTS[@]}"; do
        run ufw allow "$p"
    done
    run ufw --force enable

    local after=""
    [[ "$DRY_RUN" == "true" ]] || after="$(ufw status verbose 2>/dev/null || true)"
    if [[ "$DRY_RUN" == "true" ]]; then
        record "ufw" "changed" "deny in, allow ${SSH_PORT}/tcp ${EXTRA_PORTS[*]:-} (dry-run)"
    elif [[ "$before" == "$after" ]]; then
        ok "UFW already configured"
        record "ufw" "ok" "active"
    else
        ok "UFW active: $(ufw status | grep -cE 'ALLOW|LIMIT' || true) allow/limit rules"
        record "ufw" "changed" "deny in, allow ${SSH_PORT}/tcp ${EXTRA_PORTS[*]:-}"
    fi
}

# ----------------------------------------------------------------------------
# Step 4: fail2ban
# ----------------------------------------------------------------------------
setup_fail2ban() {
    section "Step 4/5: fail2ban"
    # Debian 12+ logs to journald only, so use the systemd backend everywhere.
    ensure_packages fail2ban python3-systemd

    # Ban through UFW when we manage it, otherwise keep fail2ban's default action.
    local banaction="banaction = ufw"
    [[ "$SKIP_UFW" == "true" ]] && banaction="# banaction: distribution default"

    local changed="false"
    if write_file "$F2B_JAIL" 0644 <<EOF
# Managed by linux-server-hardening (${SCRIPT_NAME} v${SCRIPT_VERSION})
[DEFAULT]
bantime  = ${F2B_BANTIME}
findtime = ${F2B_FINDTIME}
maxretry = ${F2B_MAXRETRY}
${banaction}
backend  = systemd

[sshd]
enabled = true
port    = ${SSH_PORT}
mode    = aggressive
EOF
    then
        changed="true"
    fi

    run systemctl enable fail2ban
    if [[ "$changed" == "true" ]]; then
        run systemctl restart fail2ban
        ok "fail2ban configured (sshd jail, ban ${F2B_BANTIME} after ${F2B_MAXRETRY} failures)"
        record "fail2ban" "changed" "sshd jail on port ${SSH_PORT}"
    else
        run systemctl start fail2ban
        ok "fail2ban already configured"
        record "fail2ban" "ok" "sshd jail on port ${SSH_PORT}"
    fi
}

# ----------------------------------------------------------------------------
# Step 5: unattended upgrades
# ----------------------------------------------------------------------------
setup_updates() {
    section "Step 5/5: automatic security updates"
    ensure_packages unattended-upgrades apt-listchanges

    local changed="false" reboot="false" reboot_time="02:00"
    if [[ -n "$AUTO_REBOOT_TIME" ]]; then
        reboot="true"
        reboot_time="$AUTO_REBOOT_TIME"
    fi

    if write_file "$APT_AUTO" 0644 <<'EOF'
// Managed by linux-server-hardening
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF
    then changed="true"; fi

    if write_file "$APT_UU_LOCAL" 0644 <<EOF
// Managed by linux-server-hardening
Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";
Unattended-Upgrade::Remove-Unused-Dependencies "true";
Unattended-Upgrade::Automatic-Reboot "${reboot}";
Unattended-Upgrade::Automatic-Reboot-Time "${reboot_time}";
EOF
    then changed="true"; fi

    run systemctl enable --now unattended-upgrades

    if [[ "$changed" == "true" ]]; then
        ok "Unattended upgrades enabled (auto-reboot: ${reboot})"
        record "auto-updates" "changed" "daily, auto-reboot=${reboot}"
    else
        ok "Unattended upgrades already enabled"
        record "auto-updates" "ok" "daily, auto-reboot=${reboot}"
    fi
}

# ----------------------------------------------------------------------------
# Summary
# ----------------------------------------------------------------------------
print_summary() {
    section "Summary"
    local entry step status detail color
    printf '  %-14s %-9s %s\n' "STEP" "STATUS" "DETAIL"
    for entry in "${SUMMARY[@]}"; do
        IFS='|' read -r step status detail <<<"$entry"
        case "$status" in
            ok) color="$C_GREEN" ;; changed) color="$C_BLUE" ;;
            skipped) color="$C_YELLOW" ;; *) color="$C_RED" ;;
        esac
        printf '  %-14s %s%-9s%s %s\n' "$step" "$color" "$status" "$C_RESET" "$detail"
        printf '  %-14s %-9s %s\n' "$step" "$status" "$detail" >>"$LOG_FILE" 2>/dev/null || true
    done
    printf '\nLog file: %s\n' "$LOG_FILE"
    [[ "$DRY_RUN" == "true" ]] && printf '%sDry-run: no changes were made.%s\n' "$C_YELLOW" "$C_RESET"
    return 0
}

main() {
    parse_args "$@"
    validate
    preflight

    info "${SCRIPT_NAME} v${SCRIPT_VERSION} starting (dry-run: ${DRY_RUN})"
    info "User: ${NEW_USER} | SSH port: ${SSH_PORT} | Extra ports: ${EXTRA_PORTS[*]:-none}"

    if ! confirm "Apply hardening to $(hostname)?"; then
        die "Aborted by user"
    fi

    if [[ "$SKIP_USER" == "true" ]]; then record "sudo user" "skipped" "--skip-user"; else setup_user; fi
    if [[ "$SKIP_SSH" == "true" ]]; then record "ssh" "skipped" "--skip-ssh"; else harden_ssh; fi
    if [[ "$SKIP_UFW" == "true" ]]; then record "ufw" "skipped" "--skip-ufw"; else setup_ufw; fi
    if [[ "$SKIP_FAIL2BAN" == "true" ]]; then record "fail2ban" "skipped" "--skip-fail2ban"; else setup_fail2ban; fi
    if [[ "$SKIP_UPDATES" == "true" ]]; then record "auto-updates" "skipped" "--skip-updates"; else setup_updates; fi

    print_summary
}

main "$@"
