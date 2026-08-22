# CyberRange Problem Catalog — the Checklist Layer

**Status:** Seed content for the **checklist layer** of the pool (cyber_range_spec.md §5.2): the general baseline that public checklists cover. It is roughly **half** the pool — public checklists never enumerate every service, every application, or scenario-specific state, and the real problem space is far broader.
**Source:** Grounded in real competition practice and public player-made checklists (credited as design grounding; all scenario content is original). Nothing enters a scenario until the exact supported control and command path is verified against VCE's surface for the target OS.

The catalog is organized by OS, then by security control. Each item records what the vulnerable state looks like, what the required state is, and the pitfalls real players learned the hard way.

**What this layer is for:** it is the ceiling of checklist-driven play, calibrated from competition results: ~70–80 points on Silver, ~60 on Gold, ~40 on Platinum (excluding forensics). A player who knows this catalog cold reaches those scores and no further — the remaining points require investigation, relationships, and scenario-specific state that no checklist can predict. Full completion is a rare, earned outcome (a perfect score is a once-in-a-career result).

---

# 1. Cross-OS Principles

These rules came from real practice and apply across every pool:

1. **The README is a whitelist source.** Real teams note down the ports, users, and programs the README allows before touching anything. The game's README must make that possible (employee directory, approved software, important notes) without teaching.
2. **Required services are preserved.** "Do not assume all of these need to be stopped" — sshd is sometimes required. A challenge must never require disabling a service the README requires.
3. **Forensics before remediation.** Real checklists: "Do forensics questions first — you may destroy the requisite information if you work on the checklist." The consequence is real in tiers; the habit is taught in Training.
4. **Updates matter.** Both checklists emphasize updating everything; missing updates are a scored category.
5. **Default accounts and default state.** Windows admin shares (`C$`, `ADMIN$`, `IPC$`) are default and stay; other shares are the vulnerability. Guest/default accounts are vulnerable when enabled.
6. **Masquerading and persistence hide in plain sight.** Malware analysis via service hosts (svchost), unusual processes, `/etc/hosts` tampering, rc.local, crontab, autoruns.

---

# 2. Windows Pool

## 2.1 Accounts and identity

| Item | Vulnerable state | Required state |
|------|------------------|----------------|
| Unauthorized user | A rogue account exists (and may be in Administrators) | Account deleted |
| Unauthorized admin | Rogue or legitimate user in Administrators | Only README-approved users in Administrators |
| Missing required user | README-listed employee absent | Account created with the README's groups |
| Guest / DefaultAccount | Enabled | Disabled |
| Built-in Administrator | Enabled (vulnerable) | Disabled (default) — or configured per README |
| Password expiry | `PasswordExpires=False` on accounts | `PasswordExpires=True` (real practice uses `wmic UserAccount set PasswordExpires=True`) |
| Hidden users | Present via `net user`/`lusrmgr` | Only README users |

## 2.2 Password and account policy

Real practice values (the machine may differ; the README/company policy is the requirement, not these defaults):

- Enforce password history: 5
- Maximum password age: 90 days
- Minimum password age: 15 days
- Minimum password length: 10
- Complexity requirements: enabled
- Reversible encryption: disabled
- Account lockout duration: 30 minutes
- Lockout threshold: 10 attempts
- Reset lockout counter after: 30 minutes
- Limit local use of blank passwords to console logon only: enabled

Vulnerable states: weak length, no history, no lockout, blank passwords allowed, long max age, weak company-specific policy. The README may state the company's own numbers (Silver) or leave them expected (Gold/Platinum).

## 2.3 Services and startup

Real practice: disable unless the README requires them — Telnet, FTP, UPnP Device Host, Remote Registry, IIS, NetMeeting Remote Desktop Sharing, Routing and Remote Access, Simple File Sharing, SSD Discovery, Windows Messenger Service, Remote Access Connection Manager, Remote Desktop Configuration, Remote Desktop Services (when RDP is not required).

Rules:
- Event Log must be running and auto-start (never disable it).
- Required services (per README) stay enabled.
- Startup/autoruns: inspect the Run keys and remove unauthorized entries.

## 2.4 Remote Desktop

Real practice decision logic:
- If the README does not require remote access: disable RDP and its supporting services.
- If it is critical: keep it, but require Network Level Authentication and set the RDP security layer to SSL.

## 2.5 Firewall and network

- Firewall enabled on all profiles.
- Inbound rules only as the README permits; block/remove unauthorized allow rules (for example RDP open to the world).
- Shares: disable accidental shares; the default administrative shares stay.

## 2.6 Programs and software

- Remove suspicious programs and "hacking tools."
- Install/update the README's approved applications to the required versions.
- Uninstall banned software.

## 2.7 Registry (configuration and policy objects)

Real practice targets:
- Autorun: `HKLM\...\CurrentVersion\Run` (and RunOnce) — unauthorized entries removed.
- UAC: enable; prompt behavior per policy.
- LM hash / LAN Manager compatibility: modern settings required.
- `AlwaysInstallElevated`: disabled (never 1).
- `RestrictAnonymous` / anonymous access: restricted per policy.
- `LimitBlankPasswordUse`-style settings: enabled.

## 2.8 Audit policy

Real practice enables success/failure auditing across the categories: Account Logon (credential validation, Kerberos), Account Management (user/group/computer account management), Logon/Logoff (logon, logoff, lockout, special logon), Policy Change (audit policy change, authentication policy change), Privilege Use (sensitive privilege use), System (security state change, system integrity), Object Access (file share, registry, removable storage). Vulnerable state: auditing off or partial.

## 2.9 Files and artifacts

- Suspicious files in user profiles, Public, Downloads, and Temp.
- Planted backdoor binaries and scripts; verify with hashes (real practice uses `Get-FileHash`).
- Unauthorized files in startup folders.

## 2.10 Windows updates

- Missing updates is a scored category; the required update state is per scenario.

---

# 3. Ubuntu Pool

## 3.1 Accounts and identity

- Unauthorized users; unauthorized sudo members.
- Users with empty passwords.
- Missing required users (create per README).
- `/etc/sudoers` / `/etc/sudoers.d`: unauthorized entries (real practice: `visudo`).

## 3.2 Passwords and password policy

Real practice mechanics:

- File permissions on identity state: `/etc/shadow`, `/etc/passwd`, `/etc/group` must not be world-readable (real practice: `chmod 440`; `/etc/shadow` must never be readable by normal users).
- PAM password requirements: `pam_cracklib.so` (or `pam_pwquality`) with arguments enforcing uppercase (`ucredit=-1`), lowercase (`lcredit=-1`), special (`ocredit=-1`), digits (`dcredit=-1`), and minimum length (`minlen=10`).
- Account aging via `/etc/login.defs` (PASS_MAX_DAYS and friends).

Vulnerable states: no complexity, no length, no aging, world-readable shadow.

## 3.3 Services

Real practice: disable telnet, vsftpd (FTP), snmp, pop3, sendmail, dovecot, and similar when not required — but **never** a service the README requires (sshd is the classic trap). Inspect with `service --status-all` / `systemctl`.

## 3.4 Firewall and network

- `ufw` enabled.
- Rules as the README permits.
- `/etc/hosts`: unauthorized entries are DNS tampering — a real item.
- Check listening services (`lsof -i -n -P` / `netstat`).

## 3.5 SSH

Real practice hardening of `/etc/ssh/sshd_config`:
- Protocol 2 only
- `PermitRootLogin no`
- `PermitEmptyPasswords no`
- `X11Forwarding no`
- `UsePAM yes`
- `/etc/ssh` directory permissions not world-writable/readable

## 3.6 Software

- Remove banned tools (netcat is the classic; also games, torrent clients).
- Install/update required packages and tools.
- Missing updates are a scored category (`apt`).

## 3.7 Persistence

- `/etc/rc.local`: unauthorized entries (netcat and friends).
- `/etc/crontab` and user crontabs: unauthorized entries.
- Rootkit checks (real practice: `chkrootkit`).
- Suspicious processes.

## 3.8 Files and permissions

- World-writable sensitive files (shadow, passwd, group, ssh config).
- Planted files in `/tmp`, web roots, and user home directories.
- Wrong owners/groups on sensitive files.

---

# 4. macOS Pool

macOS is a supported OS for real-world IT (not a competition OS). Items mirror the Windows/Ubuntu controls through macOS interfaces:

- Account and group state via `dscl` / `sysadminctl`.
- Login items and launchd agents (persistence).
- Firewall state (`networksetup`-observable state).
- Application Firewall and privacy settings where observable.
- Permissions on sensitive files.
- Software update state.
- Remote access services (Screen Sharing, Remote Login/SSH) enabled vs required.

---

# 5. Forensics Question Seeds

Real competition format: short-answer files on the Desktop, scored from machine state. Question types grounded in practice:

| Type | Example | Evidence |
|------|---------|----------|
| Process/port | "What process is listening on port 4444?" | `netstat`/`lsof`/`tasklist` state |
| Account event | "What user account was created on 2026-08-20?" | user database state / logs |
| Attacker access | "What IP address accessed this system?" | auth/event logs |
| Artifact | "What is the full path of the suspicious file?" | the file itself |
| Membership | "Which user is in the Administrators group but should not be?" | group state |
| Machine identity | "What is the machine's serial number?" | system identity state |
| Startup | "What unauthorized program runs at startup?" | autorun/launchd/cron state |

Rules (cyber_range_spec.md §12): evidence can be destroyed by remediation; the artifact forfeits the question; the forensics-first habit is taught in Training, never in tiers; answers validate from normalized scenario state.

---

# 6. Tier Assignment Guidance

- **Silver:** the checklist basics — accounts, passwords, firewall on, obvious services, obvious programs, file permissions, autoruns. Independently solvable, no adversarial behavior.
- **Gold:** policy depth and relationships — full password/lockout policy, audit policy, registry/LSA settings, SSH/PAM hardening, sudoers, updates with required versions, RDP decisions, limited self-restoring behavior.
- **Platinum:** active persistence and incident chains — cron/rc.local/service restorers, masquerading binaries, corrupted configs, chains where fixing the visible symptom is insufficient, forensics woven into the incident.

Each item entering a scenario must name its target OS, its exact supported control and command path on that OS, and be testable from a clean generated machine (cyber_range_spec.md §5.1).