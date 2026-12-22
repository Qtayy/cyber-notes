# Ransomware Incident Response, Architecture & Hardening Playbook

A comprehensive, technical reference covering how modern ransomware operations work, how to execute a structured Incident Response (IR) during a live corporate compromise, and how to architect proactive defenses that prevent encryption and extortion.

---

## Table of Contents

1. [What Is Ransomware?](#1-what-is-ransomware)
2. [Anatomy of a Modern Ransomware Attack (Kill Chain)](#2-anatomy-of-a-modern-ransomware-attack-kill-chain)
3. [Incident Response Roadmap (Live Breach Playbook)](#3-incident-response-roadmap-live-breach-playbook)
   - [Phase 1: Immediate Containment (The First 60 Minutes)](#phase-1-immediate-containment-the-first-60-minutes)
   - [Phase 2: Forensic Triage & Scope Assessment](#phase-2-forensic-triage--scope-assessment)
   - [Phase 3: Legal, Regulatory & Extortion Handling](#phase-3-legal-regulatory--extortion-handling)
   - [Phase 4: Eradication & Clean-Room Recovery](#phase-4-eradication--clean-room-recovery)
   - [Phase 5: Post-Incident Review (Post-Mortem)](#phase-5-post-incident-review-post-mortem)
4. [Forensic Telemetry: Critical Event IDs & Artifacts](#4-forensic-telemetry-critical-event-ids--artifacts)
5. [Proactive Defense: Ransomware Resilience & Hardening](#5-proactive-defense-ransomware-resilience--hardening)
6. [Incident Commander Quick-Action Checklist](#6-incident-commander-quick-action-checklist)

---

## 1. What Is Ransomware?

**Ransomware** is a class of malicious software that denies an organization access to its data, systems, or business operations—typically through strong hybrid cryptography (e.g., AES-256 / ChaCha20 for file encryption paired with RSA-2048/4096 or Curve25519 to protect the symmetric keys)—and demands payment in exchange for decryption tools or non-disclosure of stolen data.

### Primary Categories
* **Crypto-Ransomware:** Encrypts user files, databases, VMware ESXi/Hyper-V virtual disks (`.vmdk`, `.vhdx`), and network shares while leaving the core OS bootable enough to display a ransom note (`README_RESTORE.txt`).
* **Locker Ransomware:** Locks the operating system interface or Master Boot Record (MBR) without necessarily encrypting every file.
* **Wipers (Disguised as Ransomware):** Destructive malware designed to permanently destroy data and infrastructure while displaying a fake ransom note to cause confusion and delay attribution (no valid decryption key exists).

### The Ransomware-as-a-Service (RaaS) Economy
Modern enterprise attacks are rarely executed by a lone hacker. They operate like an underground supply chain:
1. **Initial Access Brokers (IABs):** Specialists who compromise corporate networks (via exposed VPNs, unpatched edge appliances, or stolen credentials) and sell established access on dark web forums.
2. **RaaS Developers / Operators:** Build, maintain, and update the ransomware payload, leak sites, and negotiation portals, taking a percentage cut of each ransom.
3. **Affiliates:** Rent the RaaS payload, buy access from IABs, perform internal hands-on-keyboard lateral movement, steal sensitive data, disable backups, and detonate the encryptor.

### Evolution of Extortion Models
* **Single Extortion:** Encrypt systems and demand payment for the decryption key.
* **Double Extortion (Standard Today):** Exfiltrate sensitive corporate data (financial records, HR/PII, source code, legal contracts) *before* encrypting systems. Even if the victim restores from clean backups, attackers threaten to publish the data on public leak sites.
* **Triple Extortion:** Combines encryption and data leaks with Distributed Denial-of-Service (DDoS) attacks and direct harassment of the victim's customers, business partners, or regulators to maximize pressure.

---

## 2. Anatomy of a Modern Ransomware Attack (Kill Chain)

Enterprise ransomware is almost never an "instant" event. Attackers typically dwell inside a network for **days to weeks** before triggering encryption (often on Friday nights, weekends, or public holidays when SOC staffing is lowest).

```text
[1. Initial Access] ---> [2. Execution & Foothold] ---> [3. Discovery & PrivEsc]
                                                                  |
                                                                  v
[6. Impact / Encryption] <--- [5. Exfiltration & Sabotage] <--- [4. Lateral Movement]
```

| Stage | Objective | Common Techniques & Tools | MITRE ATT&CK |
| :--- | :--- | :--- | :--- |
| **1. Initial Access** | Breach the perimeter | Exploiting public-facing edge devices (VPNs, firewalls, web apps), brute-forcing exposed RDP, compromised vendor accounts, infostealer logs, malicious email attachments/links. | `T1190`, `T1133`, `T1078`, `T1566` |
| **2. Execution & Persistence** | Maintain durable access | PowerShell/WMI execution, legitimate RMM tools (AnyDesk, ScreenConnect, Atera) to blend in, Cobalt Strike / Sliver beacons, scheduled tasks, new local/AD accounts. | `T1059`, `T1219`, `T1053`, `T1136` |
| **3. Credential Access & PrivEsc** | Obtain Domain Admin / Tier-0 control | Dumping LSASS memory (`Mimikatz`, `nanodump`, `comsvcs.dll`), Kerberoasting, AS-REP Roasting, extracting `NTDS.dit`, exploiting unpatched AD CS (`ESC1–ESC8`). | `T1003`, `T1558`, `T1649` |
| **4. Discovery & Lateral Movement** | Map high-value assets (DBs, backups, hypervisors) | BloodHound, SharpHound, `AdFind`, `nltest`, port scanning (`nmap`/`masscan`), moving via SMB, RDP, PsExec, WMI, and WinRM. | `T1087`, `T1018`, `T1021` |
| **5. Defense Evasion & Sabotage** | Blind defenders & eliminate recovery options | Killing EDR via Bring Your Own Vulnerable Driver (BYOVD), clearing Event Logs, stopping database/backup services, deleting Volume Shadow Copies (`vssadmin`, `wmic`), wiping NAS/SAN snapshots. | `T1562`, `T1490`, `T1070`, `T1489` |
| **6. Exfiltration** | Steal data for double extortion | Archiving shares (`7z`/`rar`) and uploading via `Rclone`, `MegaSync`, `WinSCP`, `FileZilla`, or custom HTTPS channels. | `T1560`, `T1567`, `T1048` |
| **7. Impact** | Maximize operational disruption | Mass-deploying the encryptor across endpoints via Active Directory **Group Policy Objects (GPO)**, `PsExec`, or directly over SSH onto VMware ESXi hosts; dropping ransom notes. | `T1486`, `T1484` |

---

## 3. Incident Response Roadmap (Live Breach Playbook)

Aligned with **NIST SP 800-61** (Preparation → Detection & Analysis → Containment, Eradication & Recovery → Post-Incident Activity). Panic-driven mistakes (powering off infected machines, reconnecting backups to a live network, or messaging over compromised corporate email) routinely double the damage.

### Phase 1: Immediate Containment (The First 60 Minutes)

**Goal:** Stop active encryption, halt lateral movement, and protect unencrypted backups without destroying forensic evidence.

1. **Isolate Infected Endpoints from the Network (Do NOT Power Off):**
   * Unplug Ethernet cables, disable Wi-Fi, or apply **Host Isolation** through your EDR console.
   * **Never shut down or reboot affected machines immediately.** Powering off destroys volatile RAM artifacts—including active C2 connections, injected fileless payloads, and in rare cases, in-memory encryption keys. If a machine must be halted to stop live encryption of critical shares, isolate its network first; only hibernate/suspend VMs (taking a memory snapshot) rather than hard-powering off.
2. **Disconnect Backups Immediately:**
   * Physically or logically sever network access to backup servers (Veeam, Commvault, Rubrik), NAS appliances, and SAN management interfaces. Attackers systematically target backup consoles and delete immutable/local retention policies first.
3. **Cut External Access & Lateral Channels:**
   * Temporarily disable external VPN gateways, public-facing RDP/SSH jump hosts, and third-party remote support tools (RMM).
   * Block lateral protocols (SMB TCP 445, RDP TCP 3389, WinRM TCP 5985/5986) between workstation subnets and server/hypervisor VLANs at the internal firewall.
4. **Activate Out-of-Band (OOB) Communications:**
   * Assume corporate email, Microsoft Teams, Slack, and Active Directory are monitored by the adversary. Move all IR coordination to an independent, encrypted channel (e.g., dedicated Signal group or personal mobile phones).
5. **Emergency Identity Containment:**
   * Disable suspected compromised user, service, and Domain Admin accounts.
   * Revoke all active cloud/SSO refresh tokens (Entra ID / Okta / Google Workspace).
   * **If Domain Admin compromise is confirmed:** Plan a **double reset of the `krbtgt` account password** to invalidate forged Golden Tickets.
     > **Critical:** Wait at least **10–12 hours** (or full AD replication + maximum Kerberos TGT lifetime) between the first and second `krbtgt` reset; resetting twice back-to-back breaks active Kerberos authentication across the entire domain.

---

### Phase 2: Forensic Triage & Scope Assessment

**Goal:** Preserve evidence and answer three decisive questions: *How did they get in? Where did they go? What did they steal?*

1. **Preserve Evidence (Chain of Custody):**
   * Copy the ransom note, 2–3 encrypted sample files (plus their original unencrypted versions if available), and suspicious binaries to read-only storage. Record SHA-256 hashes of all collected artifacts.
   * Capture volatile memory (`WinPmem`, `DumpIt`, or hypervisor `.vmem` snapshots) from Patient Zero and affected domain controllers before taking them offline.
   * Export firewall, VPN, proxy, DNS, EDR, and Windows Event logs immediately to an isolated, write-protected storage location before log rollover overwrites them.
2. **Identify Patient Zero & Entry Vector:**
   * Trace the earliest anomalous logon, suspicious process execution, or perimeter exploit (VPN/firewall logs, web server access logs, email gateway logs).
3. **Determine Blast Radius (Lateral Movement Scope):**
   * Audit all newly created accounts, GPO modifications (`SYSVOL` changes), scheduled tasks, and unexpected RMM installations across all subnets and ESXi/Hyper-V hosts.
4. **Assess Data Exfiltration (Double Extortion Check):**
   * Inspect perimeter firewall, NetFlow, and web proxy logs over the past 14–30 days for unusual outbound data spikes (gigabytes uploaded to unfamiliar IPs, MEGA, Backblaze, cloud storage buckets, or FTP/SFTP endpoints).
   * Search endpoints for staging artifacts (`*.7z`, `*.rar`, `rclone.exe`, `rclone.conf`, `WinSCP.ini`).

---

### Phase 3: Legal, Regulatory & Extortion Handling

1. **Engage Legal Counsel & Cyber Insurance Immediately:**
   * Notify internal/external legal counsel so forensic investigations can be coordinated under legal privilege where applicable.
   * Contact your cyber insurance carrier's breach coach *before* hiring external DFIR vendors or making any external statements (policies often mandate approved vendor panels).
2. **Mandatory Regulatory & Law Enforcement Notifications:**
   * **Data Protection Authorities:** If personal data (PII) was encrypted or exfiltrated, statutory breach notification clocks apply—typically **within 72 hours** of becoming aware of the breach under both **GDPR (EU)** and **KVKK (Türkiye)**.
   * **National CERT / Law Enforcement:** Report IoCs, hashes, and ransom notes to national cyber incident response teams (e.g., **USOM** in Türkiye, **CISA/FBI** in the US, **NCSC** in the UK) and file formal reports with cybercrime law enforcement.
3. **Evaluating the Ransom Demand:**
   * **Check Free Decryptors First:** Identify the ransomware strain using the ransom note, file extension, and sample files via [No More Ransom](https://www.nomoreransom.org/) (`Crypto Sheriff`) or `ID Ransomware`. Never upload sensitive corporate documents to public analysis sites—use non-sensitive encrypted files (e.g., a generic Windows file or blank template).
   * **Risks of Paying:** Paying a ransom does **not** guarantee a functional decryptor (many decryptors corrupt large databases), does **not** guarantee stolen data will actually be deleted, marks the organization as a willing payer for future attacks, and may violate international sanctions laws (e.g., OFAC sanctions against designated threat groups).

---

### Phase 4: Eradication & Clean-Room Recovery

**Goal:** Rebuild on verified, clean infrastructure so the attacker cannot immediately re-encrypt the environment.

1. **Close the Initial Entry Vector First:**
   * Patch the exploited appliance/software, close exposed RDP/management ports, and revoke all compromised credentials *before* bringing any restored system back online.
2. **Nuke & Pave (Do Not "Clean" Infected Hosts):**
   * Never trust antivirus removal on a ransomware-compromised server or domain controller. Hidden persistence mechanisms (web shells, rogue scheduled tasks, WMI event subscriptions, backdoored DLLs) frequently survive cleanup.
   * Reimage compromised hosts from trusted, known-good OS golden images.
3. **Sandbox / Clean-Room Backup Verification:**
   * Restore backups into an **isolated quarantine VLAN** first.
   * Scan restored data with updated EDR/YARA rules for dormant payloads, unauthorized RMM tools, web shells, and attacker persistence dating back to the dwell-time window.
   * Verify database integrity before promoting backups to production.
4. **Phased Restoration Order:**
   1. **Tier 0 — Identity & Core Infrastructure:** Active Directory (clean rebuild or verified clean backup + completed double `krbtgt` reset), DNS, DHCP, PKI/CA, and hypervisor management.
   2. **Security & Visibility:** EDR agents, Sysmon, SIEM log forwarding, and patched firewall rules.
   3. **Tier 1 — Mission-Critical Applications:** ERP, databases, email, financial/production services.
   4. **Tier 2 — User Workstations:** Reimaged endpoints with enforced MFA and updated passwords.
5. **Global Credential & Secret Rotation:**
   * Force password resets for all users, service accounts, local admin accounts (via LAPS), database credentials, API keys, cloud IAM keys, VPN pre-shared keys, and TLS/code-signing certificates.

---

### Phase 5: Post-Incident Review (Post-Mortem)

Within 2 weeks of stabilization, conduct a blameless technical debrief and produce a formal executive & engineering report covering:
* **Attack Timeline:** Exact entry time, dwell time, detection time, containment time, and full recovery time (**MTTD**, **MTTC**, **MTTR**).
* **Root Cause Analysis:** Technical and procedural gaps that enabled initial access, privilege escalation, and lateral spread.
* **Control Updates:** New SIEM detection rules, hardened GPOs, network firewall rules, and updated IR playbooks tested via tabletop exercises.

---

## 4. Forensic Telemetry: Critical Event IDs & Artifacts

During triage, prioritize harvesting these high-signal Windows logs to reconstruct the attack chain:

| Log Channel | Event ID | What It Indicates |
| :--- | :--- | :--- |
| **Security** | `4624` / `4625` | Successful / failed logons (focus on Logon Type `3` Network and `10` RDP for lateral movement & brute force). |
| **Security** | `4648` | Logon using explicit credentials (`runas`, lateral movement tools). |
| **Security** | `4688` | Process creation (enable Command Line logging in GPO to catch `vssadmin`, `wmic`, `rclone`, encoded PowerShell). |
| **Security** | `4720` / `4728` / `4732` | New user account created / added to privileged global or local groups (e.g., Domain Admins, Administrators). |
| **Security** | `4769` | Kerberos TGS ticket requested (watch for RC4 encryption `0x17` anomalies indicating Kerberoasting). |
| **Security** | `1102` | Audit log cleared (classic pre-encryption anti-forensics indicator). |
| **System** | `7045` | New service installed (PsExec, Cobalt Strike SMB beacons, BYOVD vulnerable drivers). |
| **System** | `104` | System event log cleared. |
| **PowerShell** | `4104` | Script Block Logging (captures de-obfuscated malicious PowerShell commands). |
| **Sysmon** | `1`, `3`, `10`, `11`, `22` | Process creation with hashes (`1`), network connections (`3`), LSASS memory access (`10`), file creation (`11`), DNS queries (`22`). |
| **RDP LocalSession** | `21`, `24`, `25` | Interactive RDP session logons, disconnects, and reconnects with source IP. |

### High-Signal Pre-Encryption Commands to Hunt For
```text
vssadmin.exe delete shadows /all /quiet
wmic shadowcopy delete
wbadmin delete catalog -quiet
bcdedit /set {default} bootstatuspolicy ignoreallfailures
bcdedit /set {default} recoveryenabled no
wevtutil cl Security
rclone.exe copy \\fileserver\share remote:exfil --transfers 16
```

---

## 5. Proactive Defense: Ransomware Resilience & Hardening

Prevention and architectural containment are the only guaranteed ways to defeat both encryption and double extortion.

### 1. The 3-2-1-1-0 Backup Architecture
Standard online backups are no longer sufficient—modern affiliates always compromise the backup server before encrypting production.
* **3** total copies of critical data (1 production + 2 backups).
* **2** different storage media types (e.g., local disk + cloud object storage or tape).
* **1** copy stored **offsite**.
* **1** copy **immutable (WORM — Write Once, Read Many)** or physically **air-gapped**, managed via completely separate credentials (never domain-joined to corporate Active Directory!).
* **0** unverified backups — run automated monthly restore drills to confirm clean recovery and measure real Recovery Time Objective (RTO).

### 2. Identity & Active Directory Hardening
* **Enforce Phishing-Resistant MFA Everywhere:** Mandatory on VPN, webmail, cloud consoles, backup portals, hypervisors (vCenter/ESXi), and privileged admin logins.
* **Remove Local Administrator Rights:** Standard users must not have local admin on workstations. Deploy **Windows LAPS** so every machine has a unique, automatically rotated local admin password (stopping pass-the-hash lateral movement).
* **Implement Active Directory Tiering:** Strictly separate Tier 0 (Domain Controllers, AD CS, Entra Connect, Backup Servers), Tier 1 (Application Servers), and Tier 2 (Workstations). Never log into a workstation or Tier 1 server with a Domain Admin account.
* **Harden Protocols & AD CS:** Enforce SMB Signing, disable LLMNR/NBT-NS, restrict NTLMv1, audit AD Certificate Services templates, and protect LSASS with Credential Guard / RunAsPPL.

### 3. Attack Surface Reduction & Network Segmentation
* **Eliminate Direct Perimeter Exposure:** Never expose RDP (`3389`), SMB (`445`), WinRM, database ports, or ESXi management interfaces directly to the internet. Require VPN + MFA + Jump Host.
* **Strict Micro-Segmentation:** Block workstation-to-workstation SMB/RDP (`445`/`3389`) via host firewall. Isolate server VLANs, hypervisor management networks, IoT/guest networks, and backup VLANs with least-privilege firewall rules.
* **Egress Filtering:** Restrict outbound internet access from servers (domain controllers, databases, and backup servers rarely need direct outbound internet access to arbitrary IPs—blocking it stops C2 callbacks and Rclone exfiltration).
* **Aggressive Edge Patching:** Treat critical CVEs on VPN appliances, firewalls, load balancers, and hypervisors as **24–48 hour emergency patches**.

### 4. Endpoint Protection, Telemetry & Deception
* **EDR with Tamper Protection:** Deploy modern EDR across all endpoints and Linux/ESXi servers with password-protected tamper resistance enabled.
* **Block Unauthorized RMM & Exfil Tools:** Use AppLocker / Windows Defender Application Control (WDAC) or EDR policies to alert/block unauthorized RMM binaries (AnyDesk, Atera, Splashtop, ngrok) and bulk transfer tools (`rclone.exe`, `megasync.exe`).
* **Microsoft Attack Surface Reduction (ASR) Rules:** Block Office applications from creating child processes, block credential stealing from LSASS, and block untrusted unsigned processes running from USB/temp directories.
* **Centralized Append-Only Logging:** Ship Sysmon, PowerShell `4104`, Windows Security, and Firewall logs in real time to an off-host SIEM so attackers cannot blind responders by clearing local logs (`wevtutil cl`).
* **Cyber Deception Tripwires:** Deploy honey Kerberoastable accounts (monitoring Event ID `4769`), decoy SMB shares with Canarytokens, and internal honeypots to detect lateral reconnaissance *before* encryption begins.

---

## 6. Incident Commander Quick-Action Checklist

Use this printable checklist during an active ransomware emergency:

- [ ] **Isolate** affected hosts from the network (unplug Ethernet / disable Wi-Fi / EDR contain).
- [ ] **Do NOT power off** running encrypted hosts (preserve volatile RAM evidence).
- [ ] **Disconnect** backup servers, NAS, and SAN management networks immediately.
- [ ] **Switch to Out-of-Band** communications (do not trust corporate email/chat).
- [ ] **Block** external VPN/RDP entry points and unauthorized RMM tools at the perimeter firewall.
- [ ] **Disable** compromised accounts and revoke all cloud/SSO active sessions.
- [ ] **Preserve** ransom notes, sample encrypted files, memory dumps, and firewall/VPN/AD logs.
- [ ] **Assess exfiltration** via outbound firewall/proxy volume logs (prepare for double extortion).
- [ ] **Notify** executive leadership, legal counsel, cyber insurance, and regulatory bodies (72-hour KVKK/GDPR window if PII is impacted).
- [ ] **Verify** whether a free decryptor exists (`nomoreransom.org`) before considering any other option.
- [ ] **Patch** the initial entry vector and execute double `krbtgt` reset (if AD compromised) before restoring.
- [ ] **Rebuild** from clean golden images and scan restored backups inside a quarantine VLAN before going live.
- [ ] **Rotate** all domain, local, service, database, cloud, and API credentials globally.
