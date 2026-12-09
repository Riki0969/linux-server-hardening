# linux-server-hardening

[![lint](https://github.com/riccardocosta-dev/linux-server-hardening/actions/workflows/shellcheck.yml/badge.svg)](https://github.com/riccardocosta-dev/linux-server-hardening/actions/workflows/shellcheck.yml)
![Shell](https://img.shields.io/badge/shell-bash-4EAA25?logo=gnubash&logoColor=white)
![Ubuntu | Debian](https://img.shields.io/badge/Ubuntu%20%7C%20Debian-supported-E95420?logo=ubuntu&logoColor=white)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

**One command to take a fresh Ubuntu/Debian VPS from "root + password" to a sensible security baseline.**

A single, dependency-free Bash script that applies the hardening steps every new server needs, safely and repeatably. It is **idempotent** (run it as many times as you like), has a **`--dry-run`** mode that shows every change before it happens, and writes a **full log** of what it did.

![Hardening run](docs/screenshots/hardening-run.svg)

---

## Features

| Step | What it does |
|------|--------------|
| 1. Sudo user | Creates a non-root user, adds it to `sudo`, installs your SSH public key(s) (or copies root's keys) |
| 2. SSH | `PermitRootLogin no`, `PasswordAuthentication no`, optional custom port, `MaxAuthTries 3`, idle timeouts |
| 3. Firewall | UFW: deny all incoming, allow outgoing, **rate-limited** SSH, optional extra ports (80/443...) |
| 4. fail2ban | `sshd` jail with the systemd backend (works on Debian 12+ without `auth.log`), bans via UFW |
| 5. Updates | `unattended-upgrades` for daily security patches, optional automatic reboot window |

### Built-in safety nets

- **Lockout protection**: refuses to disable password login if the new user has no SSH key (override only with `--force`).
- **Config validation**: runs `sshd -t` before restarting SSH and **rolls back** automatically if the config is invalid, then verifies the effective settings with `sshd -T`.
- **Firewall ordering**: SSH is always allowed *before* UFW is enabled.
- **Backups**: every modified file is saved as `<file>.bak.<timestamp>`.
- **Drop-in configs**: changes go to `/etc/ssh/sshd_config.d/00-hardening.conf` and similar files instead of editing distro defaults, so package upgrades never conflict. The `00-` prefix matters: sshd keeps the *first* value it reads, so this file wins over cloud-init's `50-cloud-init.conf` (which often re-enables passwords on VPS images).
- **Socket activation aware**: handles Ubuntu 22.10+ `ssh.socket` when changing the port.

## Requirements

- Ubuntu 20.04 / 22.04 / 24.04 or Debian 11 / 12 / 13 (other Debian derivatives work with a warning)
- Root access (`sudo`)
- systemd, OpenSSH server
- Your **public** SSH key (e.g. `~/.ssh/id_ed25519.pub` on your laptop)

## Quick start

```bash
# On the server, as root
git clone https://github.com/riccardocosta-dev/linux-server-hardening.git
cd linux-server-hardening

# 1. Preview everything (no changes)
sudo ./harden.sh --user deploy --ssh-key "ssh-ed25519 AAAA... you@laptop" --dry-run

# 2. Apply
sudo ./harden.sh --user deploy --ssh-key "ssh-ed25519 AAAA... you@laptop" -p 2222 -a 80/tcp -a 443/tcp
```

> **Important:** keep your current SSH session open and test a **new** login (`ssh -p 2222 deploy@SERVER_IP`) before you log out.

## Usage

```text
Usage: sudo ./harden.sh --user NAME [options]

Required:
  -u, --user NAME            Non-root sudo user to create/configure

SSH keys (if none is given, root's authorized_keys are copied):
  -k, --ssh-key "KEY"        Public key string
  -K, --ssh-key-file PATH    File containing one or more public keys

Options:
  -p, --ssh-port PORT        SSH port (default: 22)
  -a, --allow-port SPEC      Extra UFW allow rule, repeatable (e.g. 80/tcp, 443/tcp)
      --sudo-nopasswd        Allow the user to sudo without a password
      --auto-reboot HH:MM    Let unattended-upgrades reboot at this time when needed
  -c, --config FILE          Load settings from a config file
  -l, --log-file PATH        Log file (default: /var/log/server-hardening.log)
      --skip-user | --skip-ssh | --skip-ufw | --skip-fail2ban | --skip-updates
  -n, --dry-run              Show what would change, change nothing
  -y, --yes                  Do not ask for confirmation
      --force                Disable SSH passwords even if no key is found (DANGEROUS)
  -h, --help                 Show help
```

### Using a config file

For repeatable setups (e.g. the same baseline on several client servers), copy [`hardening.conf.example`](hardening.conf.example):

```bash
cp hardening.conf.example hardening.conf
nano hardening.conf
sudo ./harden.sh --config hardening.conf --yes
```

The config file is **parsed, never executed** (only known `KEY=VALUE` pairs are accepted), and CLI flags override it.

### Non-interactive / automation

```bash
sudo ./harden.sh --user deploy -K /root/deploy.pub --sudo-nopasswd --yes
```

`--yes` skips the confirmation prompt; `--sudo-nopasswd` avoids the password prompt for the new user (useful with Ansible or cloud-init).

## Example output

Real output of a dry run (`--user deploy -p 2222 -a 80/tcp -a 443/tcp --dry-run`), shortened:

```text
2026-11-27 11:39:34 [INFO ] Detected Ubuntu 24.04.3 LTS
2026-11-27 11:39:34 [INFO ] harden.sh v1.0.0 starting (dry-run: true)
2026-11-27 11:39:34 [INFO ] User: deploy | SSH port: 2222 | Extra ports: 80/tcp 443/tcp

==> Step 1/5: sudo user 'deploy'
[dry-run] useradd --create-home --shell /bin/bash --user-group deploy
[dry-run] usermod -aG sudo deploy
[dry-run] install -d -m 0700 -o deploy -g deploy /home/deploy/.ssh
[dry-run] add key to /home/deploy/.ssh/authorized_keys: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyFor...

==> Step 2/5: OpenSSH hardening
[dry-run] would write /etc/ssh/sshd_config.d/00-hardening.conf:
    | Port 2222
    | PermitRootLogin no
    | PasswordAuthentication no
    | ...

==> Step 3/5: UFW firewall
[dry-run] ufw default deny incoming
[dry-run] ufw default allow outgoing
[dry-run] ufw limit 2222/tcp comment SSH (rate limited)
[dry-run] ufw allow 80/tcp
[dry-run] ufw allow 443/tcp
[dry-run] ufw --force enable

==> Step 4/5: fail2ban
[dry-run] would write /etc/fail2ban/jail.d/sshd-hardening.local:
    | bantime  = 1h
    | maxretry = 5
    | banaction = ufw
    | backend  = systemd
    | ...

==> Step 5/5: automatic security updates
[dry-run] would write /etc/apt/apt.conf.d/20auto-upgrades: ...

==> Summary
  STEP           STATUS    DETAIL
  sudo user      changed   deploy
  ssh            changed   port 2222, keys only, no root
  ufw            changed   deny in, allow 2222/tcp 80/tcp 443/tcp
  fail2ban       changed   sshd jail on port 2222
  auto-updates   changed   daily, auto-reboot=false

Log file: /var/log/server-hardening.log
Dry-run: no changes were made.
```

On a second run, every step reports `ok` instead of `changed`: nothing is rewritten and no service is restarted unnecessarily.

## Verify the result

```bash
sudo sshd -T | grep -Ei '^(port|permitrootlogin|passwordauthentication)'
sudo ufw status verbose
sudo fail2ban-client status sshd
systemctl status unattended-upgrades --no-pager
```

![Verification](docs/screenshots/verification.svg)

## Files changed on the server

| File | Purpose |
|------|---------|
| `/etc/ssh/sshd_config.d/00-hardening.conf` | SSH hardening drop-in |
| `/etc/fail2ban/jail.d/sshd-hardening.local` | fail2ban jail |
| `/etc/apt/apt.conf.d/20auto-upgrades` | enables periodic upgrades |
| `/etc/apt/apt.conf.d/52unattended-upgrades-local` | cleanup and reboot policy |
| `/etc/sudoers.d/90-<user>` | only with `--sudo-nopasswd` (validated with `visudo`) |
| `/var/log/server-hardening.log` | run log (mode 600) |

### Rollback

Every file above is backed up before being overwritten. To undo the SSH changes, for example:

```bash
sudo rm /etc/ssh/sshd_config.d/00-hardening.conf   # or restore the .bak.<timestamp> copy
sudo systemctl restart ssh
```

## Development

```bash
shellcheck --severity=style harden.sh   # lint (also runs in GitHub Actions)
bash -n harden.sh                       # syntax check
```

CI runs ShellCheck and a dry-run smoke test on every push.

## Related projects

- [vps-setup-checklist](https://github.com/riccardocosta-dev/vps-setup-checklist): the full step-by-step VPS setup guide this script automates
- [docker-nginx-ssl-stack](https://github.com/riccardocosta-dev/docker-nginx-ssl-stack): next step, deploy apps with HTTPS
- [python-automation-toolkit](https://github.com/riccardocosta-dev/python-automation-toolkit): uptime monitoring and backups

## Need this done on your server?

I set up and secure Linux VPS (Ubuntu/Debian) for small businesses and developers: hardening, Docker, HTTPS, backups and monitoring.
Contact me on [Fiverr](https://www.fiverr.com/matrix0393) or [Upwork](https://www.upwork.com/freelancers/~01a4c7bf7079392d3d).

## License

[MIT](LICENSE)
