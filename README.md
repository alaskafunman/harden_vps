# harden_vp
# harden_vps.sh

![Bash Script](https://img.shields.io/badge/Bash-Script-4EAA25?style=for-the-badge&logo=gnubash&logoColor=white)
![Ubuntu/Debian](https://img.shields.io/badge/Ubuntu%2FDebian-VPS-E95420?style=for-the-badge&logo=ubuntu&logoColor=white)
![Made With AI](https://img.shields.io/badge/Made%20With-AI-7C3AED?style=for-the-badge)
![Use At Your Own Risk](https://img.shields.io/badge/Use%20At-Your%20Own%20Risk-DC2626?style=for-the-badge)

**THIS WAS MADE WITH AI**
Use it at your own risk.

## What It Does

harden_vps.sh is an interactive shell script for hardening a fresh Ubuntu/Debian VPS. It walks through creating a sudo user, setting up SSH keys, locking down sshd, installing fail2ban, configuring UFW, and a handful of other steps — one confirmed prompt at a time, with backups and rollback built in so a mistake doesn't turn into a lockout.

## Features

* Interactive menu, or run a specific mode with a flag
* Dry-run mode — preview every change before anything is applied
* Guided mode — shows you each command and waits for you to run it yourself
* Run only selected parts instead of the full checklist
* Automatic backup + one-command rollback for SSH and PAM config
* Checkmarked recap at the end showing what changed and what's actually open

## Run It

```
chmod +x harden_vps.sh
sudo ./harden_vps.sh
```

Or jump straight to a mode:

```
sudo ./harden_vps.sh --dry-run
sudo ./harden_vps.sh --guided
sudo ./harden_vps.sh --rollback
sudo ./harden_vps.sh --rollback-pam
sudo ./harden_vps.sh --help
```

## What It Hardens

**Access**
* Sudo user + SSH keys
* sshd hardening (root login, password auth, port, banner)
* PAM lockout policy

**Network**
* UFW firewall
* fail2ban
* Sysctl network hardening

**Hygiene**
* Unattended security upgrades
* NTP time sync
* Idle session timeout

## Files

* `harden_vps.sh` - the full script
