# CyberRange — Game Specification

**Product + Game Specification v1.0 (draft)**
**Status:** Working specification for the CyberRange game layer built on top of VCE.
**Scope:** Original game content and simulated machines. CyberPatriot is the design inspiration; no CyberPatriot competition image, question, or scenario is reproduced.

The archived `ARCHIVED_cyber_range_spec.md` described both a machine engine and the game. VCE (`vce_tech_spec.md`) now *is* the machine. This specification keeps only the game: scenario generation, the challenge model, scoring, penalties, forensics, and the player experience — everything external to the machine.

---

# 1. Purpose

CyberRange is a command-line game and training platform in which the player is placed inside a simulated operating system (VCE) and must secure it according to a generated company, user, and security-policy scenario. The interface is the OS's own shell; the environment is VCE's virtual state model. The player uses realistic commands and OS concepts to investigate the machine, perform IT work, remediate security problems, answer forensics questions, and repeatedly verify progress through a scoring report.

The educational progression is the key design principle:

- **Training** is a course: it teaches the craft to specifics — including the knowledge a real CyberPatriot README never provides (password policy, service control, firewall, autoruns), which in the real competition must be learned from outside resources. CyberRange makes that knowledge part of the product.
- **Silver** introduces a believable full OS and common hardening tasks.
- **Gold** introduces deeper configuration and relationships between problems.
- **Platinum** introduces stateful incidents, active persistence, corrupted configurations, and problems that can fight remediation.

**No cheat-sheet dependency:** a player cannot succeed in a tier by following the README alone. Tier READMEs never teach; the knowledge burden is carried by the player, who is expected to have learned the craft in Training (or from outside resources, as in the real competition).

## 1.1 Relationship to VCE

- `vce` is the playable virtual machine and remains fully playable without the game.
- `cr` (CyberRange) is the game launcher: it generates a scenario, seeds a vulnerable image, runs the real VCE session against it, and scores the result.
- The machine owns no game concepts (no challenges, scores, tiers, READMEs, penalties). The game is purely an external application over VCE's state and events.
- The game must never maintain shadow state: every scored condition is read from authoritative machine state, exactly as the player's commands observe it. The scoring engine may subscribe to VCE events, but the machine state is the only truth.

## 1.2 Supported OSes

Windows and Ubuntu are the competition OSes (CyberPatriot uses Windows and Ubuntu images). macOS is not a CyberPatriot OS but is supported for Training and the tiers because real IT staff increasingly maintain it; every lesson that has per-OS mechanics teaches all three where they differ.

## 1.3 Machine guarantees are VCE's

VCE already guarantees host isolation, real command behavior (no command is fake), and truthful state (vce_tech_spec.md §46-§48). The game adds no machine surface and no exceptions: anything a player can do through `cr` is exactly what VCE itself provides.

---

# 2. Player Experience

```
$ cr --os macos --tier silver

CYBERRANGE
===========
OS: macOS
Tier: Silver
Seed: 48291
Company: Redwood Design Group
Machine: RDG-MAC-017

Initializing workstation...
Ready.

alex@RDG-MAC-017 ~ % ls
Applications  Desktop  Documents  Downloads  Library  Movies  Music  Pictures  Public  Sites

alex@RDG-MAC-017 ~ % cd Desktop
alex@RDG-MAC-017 Desktop % ls
README  SCORING_CARD  FORENSICS_QUESTION-1  FORENSICS_QUESTION-2

alex@RDG-MAC-017 Desktop % cat README
```

The player should feel as though they are operating the selected OS. A command may be OS-specific, but challenge conditions are expressed in OS-neutral terms wherever possible.

The workflow is: read the README, inspect the scoring report, investigate, remediate, verify, and repeat.

---

# 3. Tier Design

CyberRange reuses the CyberPatriot tier names as game difficulty labels (in the real competition they are team ranks, not image difficulties). This is an intentional naming choice, not a claim about competition policy.

## 3.1 Training

Training is a **course**, not a mini-OS, and it is **per OS**: `cr --os <os> --tier training` runs that OS's course, taught entirely in that OS's mechanics. Its purpose is to equip the player with the craft the tiers deliberately withhold — so that the player who completes Training is prepared, and the player who skips it is not. The competition OSes (Windows, Ubuntu) are taught to competition depth; macOS is taught for real-world IT.

Each unit is structured the same way:

1. **Lesson:** the concept in plain terms and why a real company cares.
2. **Mechanics:** how the control works and is changed on this OS, using this OS's real commands and configuration objects.
3. **Guided task:** a practice machine seeded with the specific misconfiguration; the player fixes it with real commands.
4. **Verification:** the machine-state check passes and the lesson explains what changed and why it satisfied the requirement.

Initial curriculum — the same units in each OS course, each ending with machine-state verification:

| Unit | Covers |
|------|--------|
| 1. Navigation and investigation | `ls`, `cd`, `find`, `grep`, `cat`; reading logs and configuration files. |
| 2. Users and groups | creating/removing/modifying accounts and memberships per OS (`useradd`/`userdel`/`usermod`, `net user`/`net localgroup`, `dscl`/`sysadminctl`). |
| 3. Passwords and password policy | `passwd`; password policy per OS (`net accounts`, `/etc/login.defs`); account lockout; why policy exists. |
| 4. Permissions and file security | ownership, modes, world-writable files; the OS-specific permission model. |
| 5. Services and startup | service control (`systemctl`, `sc`) and start types; startup/autorun inspection. |
| 6. Firewall and network | firewall state and rules (`ufw`, `netsh advfirewall`); exposing vs. protecting services. |
| 7. Software management | package/software state (`apt`, `dpkg`, `wmic product`); approved vs. banned software. |
| 8. Persistence and active threats | scheduled tasks, autoruns, service restorers, masquerading binaries; how to find and remove them. |
| 9. Investigation and forensics | evidence-based questions: reading the machine's own artifacts and answering from state. |

## 3.2 Silver

The first tier intended to feel like a real administration image: **10–15 independently solvable real-world security misconfigurations**, with a small number of cross-references but no highly adversarial behavior. Two forensics questions are present on the Desktop.

## 3.3 Gold

**16–24 problems** and two forensics questions. Introduces relationships between problems, deeper security policy objects, software-update issues, persistence, logs, privilege combinations, and limited self-restoring behavior.

## 3.4 Platinum

**25–35 problems** and three forensics questions. Introduces corrupted security configurations, active persistence, malware-like artifacts, services/tasks that restore insecure settings, masquerading binaries, and incident chains where fixing one visible symptom is insufficient.

## 3.5 Time limits

A tier scenario may declare a time limit in **real wall-clock minutes** (the player's host time). Training has no time limit.

- Silver, Gold, and Platinum default to **240 minutes (4 hours)**. In the real competition, teams move between OS images within a time window and are scored on how much they complete; 4 hours is sized so a team (or a class period with afterschool time) can work through multiple images without the 6-hour marathon. The default is configurable per deployment.
- `--time MINUTES` overrides the scenario default; `--time 0` (or `none`) disables the limit for untimed practice.
- The timer is tracked by the game only — the machine never knows it exists, and determinism is unaffected (the seed still reproduces the same machine and scoring outcome).
- Remaining time is shown on the SCORING_CARD.
- When the limit expires, the session ends and the final SCORING_CARD is presented.

---

# 4. Scenario Generation

Every run is generated deterministically from a seed:

```
generate(seed, os, tier):
  company = generate_company(seed)
  users = generate_users(company, seed)
  policy = generate_policy(company, users, seed)
  vm = build_os_baseline(os, company, users)          # a clean VCE boot

  pool = challenge_pool(os, tier)
  select inherited lower-tier challenges
  select tier-native challenges
  resolve prerequisites
  reject conflicting challenge combinations
  apply challenge setup(vm)                            # seed real misconfigurations
  add IT work
  generate forensics from artifacts
  allocate exactly 100 positive points
  attach penalty rules
  render README and SCORING_CARD
  return Scenario(vm, report, seed)
```

The same seed reproduces the same machine and scoring outcome.

## 4.1 Company generator

Each generated scenario gets an original fictional company. Company data changes the context and policies, not the fundamental security controls:

```
Company
  name
  legal_suffix
  industry
  headquarters
  domain
  departments[]
  approved_software[]
  banned_software[]
  network_policy
  identity_policy
  remote_access_policy
  file_access_policy
  audit_policy
  IT_work[]
```

## 4.2 User and permission generator

The generator creates employees, departments, approved privileges, and business access. The machine is then seeded with a mix of correct and incorrect states:

```
Employee
  name
  username
  department
  role
  required_groups[]
  required_privileges[]
  required_shares[]
  account_status
```

The player should frequently need to compare the expected state in the README with the actual state exposed by OS commands — creating meaningful reasons to inspect users, groups, ACLs, and services rather than hunting for suspicious file names.

## 4.3 Point allocation

Each scenario is normalized to **exactly 100 positive points** (forensics questions are scored within the 100; the checklist ceilings below are the *non-forensics* points reachable by checklist knowledge alone). The generator allocates point values subject to constraints:

- **The `checklist`-tag ceiling per tier:** the sum of `checklist`-tagged points must not exceed ~80 on Silver, ~60 on Gold, ~40 on Platinum. This is the calibration law from competition play: a team that knows the checklists cold should reach those scores and no more, because the remaining points require investigation the checklists cannot provide.
- **Diversity constraints:** rounds sample checklist and beyond-checklist items by seed, varying which items appear and what they are worth, so checklist-only play does not regularly reach the ceiling and round composition is not predictable from the catalog alone.
- Minimum/maximum item values, required tier mix, and forensics count.
- Lower-tier inherited problems are generally worth less at higher tiers.

---

# 5. Challenge Model

Every security challenge must correspond to a recognizable real OS security control, configuration weakness, insecure default, unauthorized state, or persistence mechanism. The game invents the scenario, names, files, company policy, and artifacts; the underlying security concept remains authentic.

```
ChallengeDefinition
  id
  title
  os
  tags[]
  introduced_tier
  allowed_tiers[]
  difficulty
  points_by_tier
  prerequisites[]
  setup(vm, scenario)
  behavior(vm, session)
  solve_condition(vm, scenario)
  penalty_rules[]
  educational_notes
  real_world_remediation
  forensic_hooks[]
```

## 5.1 Tags are the pool's organizing architecture

Every problem carries tags, and the pool is selected, composed, and calibrated through them. The scenario generator never reasons about "kinds" of problems by name — it reasons about tag sets. `checklist` is one tag like any other: it marks problems that came from public-checklist territory (the general baseline, cyber_range_spec.md §5.2). The taxonomy is open and grows with content.

Initial tag families:

- **Source:** `checklist` (covered by public checklists), `beyond-checklist` (scenario-specific, no checklist predicts it).
- **Control:** `accounts`, `password-policy`, `services`, `startup`, `firewall`, `network`, `software`, `files`, `permissions`, `registry`, `policy-objects`, `persistence`, `updates`, `logs`.
- **OS:** `windows`, `ubuntu`, `macos`.
- **Structure:** `relationship` (depends on another condition), `incident-chain` (fixing the visible symptom is insufficient), `self-restoring` (a behavior re-breaks it), `masquerade`, `corrupted-config`.
- **Tier:** `introduced-tier` (the tier a problem first appears in), `allowed-tiers`.
- **Scoring:** difficulty, points-by-tier (from `points_by_tier`).
- **Forensics:** `forensic-hook` (the problem's artifacts answer a forensics question).

The checklist calibration law (cyber_range_spec.md §4.3) is expressed as a tag rule: the sum of `checklist`-tagged points in a round is bounded by the tier ceiling. Diversity is likewise a tag rule: the generator samples the pool so that round composition varies by seed — the checklist items present, their point values, and the beyond-checklist selection all differ, so checklist-only play does not *regularly* reach the ceiling even when the bound holds.

## 5.2 Challenge rule requirements

- Must have a concrete setup state that can be reproduced from the scenario seed.
- Must have a **machine-state solve condition**, not a hard-coded command.
- Must allow more than one legitimate remediation route when the underlying security control permits it.
- Must record whether a player action creates a penalty, changes another condition, or destroys a dependency.
- Must include a developer-facing explanation of the real OS mechanism and the normal remediation path.
- Must be testable from a clean generated machine with automated assertions.

## 5.2 Problem pools

The problem catalog is a **substantial, growing pool** organized by OS (cross-OS/Windows-heavy, Ubuntu, macOS) and by security control. The tier-design examples (accounts, password policy, services, firewall, autoruns) illustrate categories, not limits. Categories include, without being limited to:

- accounts and identity (rogue users, wrong memberships, disabled accounts that should be active, and the reverse)
- password and account policy (length, age, lockout, guest access)
- services and startup (enabled services that should be disabled, required services that are off, autorun/startup entries)
- network and firewall (firewall disabled, exposed services, open ports)
- software (banned applications installed, required applications missing, outdated/unauthorized versions)
- files and permissions (world-writable sensitive files, wrong owners, planted artifacts)
- configuration and policy objects (registry/LSA settings, sudoers, login policy)
- persistence and active threats (Gold/Platinum: scheduled tasks, service restorers, masquerading binaries)

Representative real items, grounded in actual competition practice and player-made checklists (the pool is not limited to these):

- **Windows:** unauthorized users and admin memberships; blank/weak passwords and password-expiry flags; guest and default accounts; firewall disabled; RDP and Telnet/FTP/UPnP-type services enabled; suspicious installed programs; autorun/startup entries; accidental file shares (default `C$`/`ADMIN$`/`IPC$` shares stay); password and account-lockout policy; audit policy; registry security settings (LM hash, `AlwaysInstallElevated`, `RestrictAnonymous`, UAC); required software versions.
- **Ubuntu:** unauthorized users and sudo memberships; world-readable `/etc/shadow`, `/etc/passwd`, `/etc/group`; firewall disabled; telnet/vsftpd/sendmail/dovecot/snmp-type services enabled; netcat and other banned tools installed; `/etc/hosts` tampering; PAM password requirements; `sshd_config` hardening; sudoers entries; scheduled tasks and rc.local persistence; log review; missing updates.
- **macOS:** account and group state; FileVault/security settings where observable; firewall state; launchd persistence; network services; permissions on sensitive files; update state.

The pool is tag-organized (cyber_range_spec.md §5.1), and the two great families are:

- **`checklist`-tagged problems** (`cyber_range_problem_catalog.md`): the general baseline that public checklists cover — accounts, password policy, firewall, common services, software, permissions, autoruns. Public checklists never enumerate the full problem space (they omit most services, most applications, and scenario-specific state), so this layer is roughly *half* the pool. It is the layer a checklist-driven player scores with, and it caps at the tier ceilings: **Silver ~70–80 points, Gold ~60, Platinum ~40** (excluding forensics). These are real calibration numbers from competition play — a full-checklist run lands there, and the remaining points are the game.
- **`beyond-checklist`-tagged content:** the broad, scenario-specific, real-vulnerability-grounded problems a checklist cannot predict — specific services and applications, configuration relationships, hidden persistence, corrupted state, incident chains (cyber_range_spec.md §3.2–§3.4). This is where the rest of the points live, and it is why the only data for the pool can never be the checklists: checklist knowledge is a ceiling, not the content. Diversity within and across both families is a generator constraint, so no two rounds feel like the same checklist.

Two design rules follow from real practice:

- **Required services are preserved.** A challenge must never require disabling a service the README requires; the generator rejects scenarios where a required service is also the target of a challenge (the Linux practice of "do not assume all of these need to be stopped").
- **Remediation must be verifiable through the machine.** Every entry states which OS it targets and names the exact supported control and command path, verified against that OS before it enters the pool. Pool tables are filled during content development.

---

# 6. IT Work System

IT work is distinct from security vulnerabilities but is still part of the scored work order. It is generated from company requirements and should be ordinary administrative work: creating a required employee, correcting a hostname, installing an approved application, establishing a required group, fixing a share ACL.

IT work must never secretly be a vulnerability. A missing employee and an unauthorized administrator are separate concepts even if the same user roster exposes both. The README tells the player what business state is expected; the scoring engine verifies the resulting machine state.

---

# 7. README Specification

The README is a generated work order on the Desktop, written the way a **non-technical company document** reads: the person who keeps up with the company's day-to-day operations wrote it, not an IT professional — that is why the player was hired. It records what the company knows and cares about: who should have access and how much, what software the company needs and what it explicitly bans, and company-specific settings. It does not explain how to operate a computer.

Sections:

- **Header:** company name, asset, OS, assigned user, location, version.
- **Mission:** the machine must be secured and brought into compliance.
- **Employee Directory:** names, usernames, departments, roles.
- **Account Requirements:** expected access by user — groups, privileges, shares.
- **Software Policy:** applications the company requires, and applications it explicitly bans (for example, no peer-to-peer or unapproved chat software).
- **Corporate Policy:** company-specific network, identity, remote access, data/share, and audit requirements.
- **IT Work:** the specific business/admin tasks generated for this run.
- **Important Notes:** legitimate software and services to preserve; scenario-specific caveats.
- **Forensics:** location and count of the questions.
- **Scoring reminder:** check SCORING_CARD regularly.

## 7.1 What the README never contains

- No technical instructions: it never says *"run X"* or *"do not run Y."*
- No command names or tool guidance used as instructions.
- Nothing a competent administrator is expected to already know by default.

## 7.2 Policy generation rule

The README describes company-specific requirements and exceptions, not an answer key — and this is uniform across tiers. Tier READMEs never teach: the password policy, firewall posture, standard hardening, and service defaults are expected knowledge the player brings from Training or outside resources, exactly as in the real competition.

The README only includes what is **not** just the default. Example: a company may say *"All workstations must maintain the corporate host firewall"* rather than *"Run command X."* The challenge is to translate business policy into OS state.

---

# 8. SCORING_CARD Specification

The scoring report is a live, player-facing artifact stored on the Desktop. The score is always out of 100. Unsolved scoring items are intentionally hidden; a category or item is revealed only after the player earns points for it — a feedback loop without turning the report into an answer sheet.

```
SCORING REPORT
==============

CURRENT SCORE: 17/100

COMPLETED
---------

[6] Account Security
    +6  User privilege configuration

[5] Network Security
    +5  Firewall configuration

[4] Software Security
    +4  Approved application version

PENALTIES
---------

No active penalties.

Unscored work remains.
```

---

# 9. Scoring Model

The displayed score is **positive points earned minus active penalties**, with a floor of 0 and a ceiling of 100. The engine retains the underlying positive-progress total separately, so recovered penalties can be restored without double-awarding points.

---

# 10. Penalty System

Penalties punish unsafe administration, not just the absence of fixes. **Recovery is always possible at every tier**: any penalty can be cleared by corrective action. The tier changes how much repair the recovery requires — never whether it is possible.

## 10.1 Penalty classes

Penalty classes are defined per challenge type (for example: required service disabled, required entity deleted, policy violation introduced). The tier changes how much the simulator protects a learner from mistakes.

## 10.2 Required-entity recovery policy

The "deleted user" case is implemented as an **entity-severity system** rather than a hard-coded tier exception: the more severe the required entity, the harder the recovery. Recovery is always possible at every tier; higher tiers require the player to understand and fully repair the consequences before the penalty clears.

## 10.3 Penalty display

```
PENALTIES
---------

[-7] Required Service Disabled
    Status: ACTIVE
    Recovery: restore service and required startup state

[-10] Unauthorized User Deleted
    Status: RECOVERED
    Original penalty restored after account recreation
```

---

# 11. Stateful / Active Problems

Gold and Platinum challenges may define behaviors that occur as the session advances. The behavior engine must be deterministic from the scenario seed, so the same seed reproduces the same sequence.

Behavior examples:

```
Every 20 commands:
  if malicious_service_active:
      restore_malicious_firewall_rule()

After player enables firewall:
  if persistence_intact:
      schedule restoration event

After suspicious binary is removed:
  if backup_persistence_exists:
      recreate binary
```

Stateful behaviors must be discoverable through evidence — logs, tasks, services, startup items — and must never rely on arbitrary hidden timers that feel unfair.

---

# 12. Forensics System

Silver has 2 forensics questions, Gold has 2, Platinum has 3. Questions are generated from scenario evidence rather than from a static global bank, in the real competition's format: `FORENSICS_QUESTION-N` files on the Desktop, short-answer, scored from machine state. Representative types: what process is listening on a port; what user was created on a given date; what IP accessed the system (from auth/event logs); the full path of a planted file; an unauthorized membership; a machine identifier.

Two design rules:

- **Evidence can be destroyed by remediation, as in the real competition.** Where the artifact itself is the answer, destroying it forfeits the question. Tier READMEs never mention forensics strategy — the consequence is simply real, exactly as in the competition.
- **The "forensics first" habit is taught in Training only.** The course teaches that fixing the system can destroy the evidence and that the evidence should be gathered before remediation; no tier communicates this.
- **Answers are validated from normalized scenario state.** Multiple accepted spellings can be supported where appropriate, but the game must not accept broad answers that bypass the intended investigation.

---

# 13. Composition with VCE

CyberRange is a crate outside `crates/` (VCE remains a standalone product):

```
cyber_range/
  Cargo.toml
  src/
    scenario.rs      # scenario model + generation (company, users, policy, seed)
    image.rs         # clean VCE boot + challenge setup seeding
    checks.rs        # the solve conditions: read authoritative state
    scoring.rs       # positive points, penalties, recovery, the /100 total
    card.rs          # renders README, SCORING_CARD, forensics files
    launcher.rs      # the cr CLI: seed -> image -> vce session -> report
  scenarios/         # declarative scenario catalogs (companies, policies, pools)
```

Rules:

- **Image construction** uses VCE's mutation surface (files, users, services, registry, policies) so that the state the player sees is the state the game seeded — and the state the player fixes with real commands is the state the checks read.
- **Scoring reads authoritative state.** Every check evaluates VCE state through the OS APIs (user databases, service state, registry, network, filesystem). No scored fact is cached by the game.
- **Events are optional feedback.** The scoring engine may subscribe to VCE events to re-render the card promptly, but a full re-read of state is always sufficient.
- **The card is a real file.** README, SCORING_CARD, and FORENSICS_QUESTION files live on the virtual Desktop and are readable/editable in the session like any other file.
- **The machine is never aware of the game.** No game concept appears in VCE state; the game's artifacts are ordinary files and the game's conditions are ordinary state comparisons.

---

# 14. First Vertical Slice

The first slice is intentionally small but complete: one OS, a full workflow (generate → boot → read README → investigate → remediate → verify), scoring, one penalty class with recovery, one forensics question, and enough real challenges (one per scored category) to demonstrate the architecture.

---

# 15. Acceptance Criteria

- A player can start Training, Silver, Gold, and Platinum from the `cr` CLI.
- Every generated run has a company, employee roster, policies, IT work, security problems, and forensics questions.
- The Desktop contains README, SCORING_CARD, and the correct number of FORENSICS_QUESTION files.
- The README provides scenario rules without exposing the hidden vulnerability list.
- The scoring report always reports a current score out of 100 and reveals completed items only after they are earned.
- Unsafe actions can trigger penalties; penalties follow the configured recovery policy.
- The same seed reproduces the same machine and scoring outcome.
- A scenario with a time limit ends when the limit expires and presents the final score; the limit never alters the machine or the scenario.
- A scenario can be reset without touching the host machine.
- At least one challenge per tier demonstrates a real security control and a verifiable remediation path.
- All content is original and not copied from CyberPatriot competition images or questions.

---

# 16. Open Design Decisions

- Whether the shell should expose both command aliases and the OS-native command set or stay strictly native.
- Whether score values should be visible as exact point values after completion or only as category totals.
- Whether to implement a separate "sandbox mode" that allows deliberately destructive exploration with no score.
- Whether future versions should support collaborative/multiplayer sessions or shared challenge seeds.
- Whether a "round" should group multiple images (for example Windows + Ubuntu) under one shared time window with an aggregate score, matching how competition teams move between OSes.