CyberRange
Product + Technical Specification v1.0
A procedural, command-line operating-system security simulator inspired by the CyberPatriot workflow
Status: Working specification for implementation. Scope is original game content and simulated machines; no CyberPatriot competition image, question, or scenario is reproduced.


1. Executive Summary
CyberRange is a command-line game and training platform in which the player is placed inside a simulated operating system and must secure it according to a generated company, user, and security-policy scenario. The interface intentionally resembles the native shell of the selected OS, but the environment is a virtual state model rather than a real VM. The player uses realistic commands and OS concepts to investigate the machine, perform IT work, remediate security problems, answer forensics questions, and repeatedly verify progress through a scoring report.
The educational progression is the key design principle. Training teaches navigation and the investigation workflow with a deliberately small fake OS. Silver introduces a believable full OS and common hardening tasks. Gold introduces deeper configuration and relationships between problems. Platinum introduces stateful incidents, active persistence, corrupted configurations, and problems that can fight remediation.
The game is CyberPatriot-inspired in workflow and presentation, not in its proprietary competition content. Current CyberPatriot materials describe their Network Security Challenge as finding and fixing security vulnerabilities in virtual machine images, maintaining critical services, and answering questions; their rules also state that a score can be reduced by actions that make a system less secure or conflict with a scenario, with points lost to penalties recoverable through corrective action. This specification adopts those broad design principles while generating original scenarios, policies, questions, and machine states.
2. Product Goals
Teach practical operating-system navigation and security administration through a command-line interface.
Teach the workflow: read the README, inspect the scoring report, investigate, remediate, verify, and repeat.
Use real security configuration concepts rather than game-only “vulnerabilities.”
Make Windows, Ubuntu, and macOS meaningfully different while teaching transferable concepts.
Generate a fresh but reproducible machine on every run through a seed.
Make higher tiers harder through investigation depth, interaction, and consequences rather than only adding more checklist items.
Make unsafe actions matter through penalties while preserving a forgiving learning path at lower tiers.
Keep the default environment entirely inside the application so a player can safely practice on a business computer without changing the host OS.
3. Non-Goals
Do not build a real Windows/macOS/Linux VM in v1.
Do not modify the host machine, host registry, host services, host firewall, or host user accounts during normal play.
Do not reproduce actual CyberPatriot competition images, READMEs, scoring data, questions, or other restricted competition material.
Do not require exploitation of a live third-party system to solve challenges.
Do not make the shell a full operating-system implementation; implement the commands and state models needed by the curriculum.
4. Player Experience
$ cyberrange --os macos --tier silver  CYBERRANGE =========== OS: macOS Tier: Silver Seed: 48291 Company: Redwood Design Group Machine: RDG-MAC-017  Initializing workstation... Ready.  alex@RDG-MAC-017 ~ % ls Applications Desktop Documents Downloads Library Movies Music Pictures Public Sites  alex@RDG-MAC-017 ~ % cd Desktop alex@RDG-MAC-017 Desktop % ls README SCORING_REPORT FORENSICS_QUESTION-1 FORENSICS_QUESTION-2  alex@RDG-MAC-017 Desktop % cat README
The player should feel as though they are operating the selected OS, while the engine underneath evaluates a virtual machine model. A command may be OS-specific, but the challenge condition should be expressed in OS-neutral terms wherever possible.
5. Tier Design


In the real CyberPatriot competition, “Silver/Gold/Platinum” are team skill tiers rather than this project’s per-image difficulty labels. CyberRange intentionally reuses the labels as game difficulty names. Current CyberPatriot 19 materials describe Platinum, Gold, and Silver as ranking tiers.
5.1 Training
Training is scripted. It should not attempt to simulate a whole operating system. Only the filesystem, users, commands, and configuration objects required for the lesson exist. The command set is introduced gradually. Example sequence: ls → cd → pwd → cat → grep → find → sudo → permissions → scoring verification.
Problem 1: locate and read the Desktop README.
Problem 2: navigate to a specified path and identify a configuration file.
Problem 3: correct a deliberately simple file permission issue.
Problem 4: correct a simple user or service setting.
Problem 5: verify the resulting score in SCORING_REPORT.
5.2 Silver
Silver is the first tier intended to feel like a real administration image. It contains 10–15 independently solvable real-world security misconfigurations, with a small number of cross-references but no highly adversarial behavior. Two forensics questions are present on the Desktop.
5.3 Gold
Gold contains 16–24 problems and two forensics questions. It introduces relationships between problems, deeper security policy objects, software-update issues, persistence, logs, privilege combinations, and limited self-restoring behavior.
5.4 Platinum
Platinum contains 25–35 problems and three forensics questions. It introduces corrupted security configurations, active persistence, malware-like artifacts, services/tasks that restore insecure settings, masquerading binaries, and incident chains where fixing one visible symptom is insufficient.
6. Architecture
CLI / TUI    │    ├── Command Parser    ├── Shell Renderer    │    ▼ OS Adapter    │    ├── Command implementations    ├── Path semantics    ├── Native-looking output    │    ▼ Virtual Machine State    │    ├── Filesystem    ├── Users / groups / privileges    ├── Services / processes    ├── Network / firewall    ├── Software inventory    ├── Scheduled tasks / startup    ├── Security policies    ├── Logs / artifacts    └── Challenge state    │    ├──────────────┐    ▼              ▼ Challenge Engine  Scoring Engine    │              │    ├── Setup      ├── positive checks    ├── behaviors  ├── penalties    └── conditions └── score history    │    └──────► Scenario Generator               ├── company               ├── users               ├── policy               ├── challenge selection               └── forensics
6.1 Core modules


7. Virtual Machine State
The virtual machine is the authoritative state of the game. Commands must mutate this state, not individual challenge objects. Challenges observe the state and scoring rules determine whether a requirement is satisfied.
VirtualMachine   metadata     hostname     os     os_version     company     assigned_user     seed     time   filesystem   users   groups   privileges   processes   services   network   firewall   software   scheduled_tasks   startup_items   security_policies   logs   shares   browser_state   challenge_state   session_state
8. OS Adapters
Each OS has a native-feeling command layer over the same virtual machine concepts. A challenge should declare a capability such as firewall, users, services, or persistence; the OS adapter defines the correct path, command, and output representation.


9. Real Security Problem Model
Every security challenge must correspond to a recognizable real OS security control, configuration weakness, insecure default, unauthorized state, or persistence mechanism. The game invents the scenario, names, files, company policy, and artifacts; the underlying security concept remains authentic.
ChallengeDefinition   id   title   os   tags[]   introduced_tier   allowed_tiers[]   difficulty   points_by_tier   prerequisites[]   setup(vm, scenario)   behavior(vm, session)   solve_condition(vm, scenario)   penalty_rules[]   educational_notes   real_world_remediation   forensic_hooks[]
9.1 Challenge rule requirements
Must have a concrete setup state that can be reproduced from the scenario seed.
Must have a machine-state solve condition, not a single hard-coded command.
Must allow more than one legitimate remediation route when the underlying security control permits it.
Must record whether a player action creates a penalty, changes another condition, or destroys a dependency.
Must include a developer-facing explanation of the real OS mechanism and normal remediation path.
Must be testable from a clean generated machine with automated assertions.
10. Initial Real-World Problem Pool
The following is the initial content backlog. This is a candidate pool, not a claim that every item belongs in every OS or tier. The implementation should verify the exact supported control and command path for the target OS version before adding a challenge.
10.1 Cross-OS / Windows-heavy Silver pool


10.2 Ubuntu pool


10.3 macOS pool


11. IT Work System
IT work is distinct from security vulnerabilities, but it is still part of the scored work order. IT work is generated from company requirements and should be ordinary administrative work such as creating a required employee, correcting a hostname, installing an approved application, establishing a required group, or fixing a share ACL.


IT work should never secretly be a vulnerability. A missing employee and an unauthorized administrator are separate concepts even if the same user roster exposes both. The README tells the player what business state is expected; the scoring engine verifies the resulting machine state.
12. Company Generator
Each generated scenario gets an original fictional company. Company data changes the context and policies, not the fundamental security controls.
Company   name   legal_suffix   industry   headquarters   domain   departments[]   approved_software[]   network_policy   identity_policy   remote_access_policy   file_access_policy   audit_policy   IT_work[]


13. User and Permission Generator
The generator creates employees, departments, approved privileges, and business access. The actual machine is then seeded with a mix of correct and incorrect states.
Employee   name   username   department   role   required_groups[]   required_privileges[]   required_shares[]   account_status  MachineState   users[]   groups[]   memberships[]   file_acl[]
The player should frequently need to compare the expected state in the README with the actual state exposed by OS commands. This creates meaningful reasons to inspect users, groups, ACLs, and services rather than simply hunting for files with suspicious names.
14. README Specification
The README is a generated work order. It should use an original layout and prose but perform the same functional role as a competition-style README: explain the scenario, company context, authorized users, business requirements, special rules, and assigned work.
Header: company name, asset, OS, assigned user, location, version.
Mission: explain that the machine must be secured and brought into compliance.
Employee Directory: names, usernames, departments, roles.
Account Requirements: expected privilege/group state by user.
Corporate Policy: network, identity, software, remote access, data/share, audit requirements.
IT Work: specific business/admin tasks generated for this run.
Important Notes: legitimate software/services that should be preserved; any scenario-specific caveats.
Forensics: location and count of questions.
Scoring reminder: check SCORING_REPORT regularly.
14.1 Policy generation rule
The README should describe company-specific requirements and exceptions, not provide a direct answer key. Common security knowledge should be intentionally omitted when it would remove the investigative task. Example: a company may say “All workstations must maintain the corporate host firewall” rather than “Run command X.” The challenge is to translate business policy into OS state.
15. SCORING_REPORT Specification
The scoring report is a live player-facing artifact stored on the Desktop. The score is always out of 100. Unsolved scoring items are intentionally hidden. A category or item is revealed only after the player earns points for it.
SCORING REPORT ==============  CURRENT SCORE: 17/100  COMPLETED ---------  [6] Account Security     +6  User privilege configuration  [5] Network Security     +5  Firewall configuration  [4] Software Security     +4  Approved application version  PENALTIES ---------  No active penalties.  Unscored work remains. 
The first time a player checks the report, it should not reveal the complete checklist. After a successful condition is detected, the newly earned item and its category become visible. This creates a feedback loop without turning the report into an answer sheet.
16. Scoring Model


Displayed score is calculated as positive points earned minus active penalties, with a floor of 0 and a ceiling of 100. The engine should also retain the underlying positive-progress total separately so recovered penalties can be restored without double-awarding points.
17. Penalty System
Penalties exist because the simulation should punish unsafe administration, not just reward fixes. Current CyberPatriot rules describe penalties as score reductions when an action makes the system less secure or conflicts with scenario requirements; they also say points lost to penalties can be recovered by corrective action. CyberRange will use that concept, while explicitly making the recovery behavior a game-design parameter by tier and by penalty type.
17.1 Penalty classes


Design intent: the tier changes how much the simulator protects a learner from mistakes. This is an original CyberRange rule, not a claim about an official CyberPatriot Silver/Gold/Platinum penalty policy. The official sources consulted describe penalty recovery generally, not a universal tier-specific permanence rule.
17.2 Required-entity recovery policy
The “deleted user” example should be implemented as an entity-severity system rather than a hard-coded tier exception.


This provides the “you can recover from a mistake at lower difficulty, but Platinum can force you to understand consequences” feeling without relying on an undocumented claim about the real competition.
17.3 Penalty display
PENALTIES ---------  [-7] Required Service Disabled     Status: ACTIVE     Recovery: restore service and required startup state  [-10] Unauthorized User Deleted     Status: RECOVERED     Original penalty restored after account recreation 
18. Stateful / Active Problems
Gold and Platinum challenges may define behaviors that occur as the session advances. The behavior engine must be deterministic from the scenario seed so the same seed reproduces the same sequence.
Behavior examples  Every 20 commands:   if malicious_service_active:       restore_malicious_firewall_rule()  After player enables firewall:   if persistence_intact:       schedule restoration event  After suspicious binary is removed:   if backup_persistence_exists:       recreate binary 
Stateful behaviors must be discoverable through evidence and must never rely on arbitrary hidden timers that feel unfair. The player should be able to investigate logs, tasks, services, startup items, or other artifacts that explain the behavior.
19. Forensics System
Silver has 2 questions, Gold has 2, Platinum has 3. Questions are generated from scenario evidence rather than from a static global bank.


Question answers should be validated from normalized scenario state. Multiple accepted spellings can be supported where appropriate, but the game should not accept broad answers that bypass the intended investigation.
20. Difficulty Distribution


21. Challenge Selection and Generation
generate(seed, os, tier):   company = generate_company(seed)   users = generate_users(company, seed)   policy = generate_policy(company, users, seed)   vm = build_os_baseline(os, company, users)    pool = challenge_pool(os, tier)   select inherited lower-tier challenges   select tier-native challenges   resolve prerequisites   reject conflicting challenge combinations   apply challenge setup(vm)   add IT work   generate forensics from artifacts   allocate exactly 100 positive points   attach penalty rules   render README and SCORING_REPORT   return Scenario(vm, report, seed)
21.1 Point allocation
Each scenario is normalized to exactly 100 positive points. The scenario generator chooses a set of scored conditions and then allocates point values subject to constraints such as minimum/maximum item values, required tier mix, and forensics count. Lower-tier inherited problems should generally be worth less at higher tiers.


22. Command Set
The shell should implement only commands that are useful to the selected OS and curriculum, but the commands should behave plausibly. Unsupported commands should produce native-looking errors rather than generic game messages.


23. Safety Model
Normal play must operate entirely against a virtual machine state.
No command should fall through to the host shell.
The engine must reject absolute host paths and host-resource access.
The default scenario must not require administrator/root privileges on the host.
Any future “real machine integration” mode must be explicit, opt-in, and clearly separated from game mode.
The safe training assumption is that a user can run CyberRange on a work computer without altering its security state.
24. Testing Strategy


25. Recommended First Content Set
The first vertical slice should be intentionally small but complete: one OS, a full workflow, scoring, penalties, one forensics question, and enough real issues to demonstrate the architecture.


26. Suggested Repository Layout
cyberrange/ ├── src/ │   ├── cli/ │   ├── shell/ │   ├── vm/ │   ├── filesystem/ │   ├── identity/ │   ├── services/ │   ├── network/ │   ├── software/ │   ├── persistence/ │   ├── logging/ │   ├── scoring/ │   ├── penalties/ │   ├── forensics/ │   ├── generation/ │   ├── reporting/ │   └── os/ │       ├── base/ │       ├── windows/ │       ├── ubuntu/ │       └── macos/ ├── challenges/ │   ├── common/ │   ├── windows/ │   ├── ubuntu/ │   └── macos/ ├── content/ │   ├── companies/ │   ├── policies/ │   ├── readme_templates/ │   └── forensics/ ├── tests/ └── docs/     └── CyberRange_Specification_v1.docx
27. Acceptance Criteria for v1
A player can start Training, Silver, Gold, and Platinum from the CLI.
A player can select Windows, Ubuntu, and macOS once their adapters are implemented.
The selected OS has a convincing prompt, path model, filesystem skeleton, and command behavior.
Every generated run has a company, employee roster, policies, IT work, security problems, and forensics questions.
The Desktop contains README, SCORING_REPORT, and the correct number of FORENSICS_QUESTION files.
The README provides scenario rules without exposing the exact hidden vulnerability list.
The scoring report always reports a current score out of 100 and reveals completed items only after they are earned.
Unsafe actions can trigger penalties; penalties follow the scenario’s configured recovery policy.
The same seed reproduces the same machine and scoring outcome.
A scenario can be reset without touching the host machine.
At least one challenge per tier demonstrates a real security control and a verifiable remediation path.
All content is original and not copied from CyberPatriot competition images or questions.
28. Reference Basis
These sources were consulted only for high-level workflow and scoring principles. They are not content sources for challenge text or competition images.
CyberPatriot current competition challenges and scoring values: https://www.uscyberpatriot.org/competition/current-competition/challenges-by-round
CyberPatriot CP17 Rules Book, Network Security Challenge and scoring/penalty language: https://www.uscyberpatriot.org/Documents/CP-17%20Rules%20Book%2020%20June%202024.pdf
CyberPatriot Competition Round FAQ, scoring report and image reset information: https://author.uscyberpatriot.org/Pages/Competition/FAQ.aspx
Microsoft Windows authentication and password policy documentation: https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/group-policy-settings-used-in-windows-authentication
Microsoft strong password enforcement documentation: https://learn.microsoft.com/en-us/windows/win32/secmgmt/strong-password-enforcement-and-passfilt-dll
Ubuntu server security suggestions: https://ubuntu.com/server/docs/explanation/security/security_suggestions/
29. Open Design Decisions
Whether the shell should expose both command aliases and the OS-native command set or stay strictly native.
Whether score values should be visible as exact point values after completion or only as category totals.
Whether “irreversible” Platinum penalties should be resettable by a session restart or require the player to fully repair the resulting state.
Whether to implement a separate “sandbox mode” that allows deliberately destructive exploration with no score.
Whether future versions should support collaborative/multiplayer sessions or shared challenge seeds.
