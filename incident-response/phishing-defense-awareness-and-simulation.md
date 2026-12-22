# Corporate Phishing Defense, Awareness & Simulation Playbook

An end-to-end engineering and operational guide for IT and cybersecurity professionals—covering modern phishing vectors (including MFA-bypassing AiTM attacks), technical email and identity hardening, structuring a blameless corporate security awareness program, executing GoPhish simulations, and responding when an employee clicks.

---

## Table of Contents

1. [What Is Phishing & Modern Attack Vectors](#1-what-is-phishing--modern-attack-vectors)
2. [Technical Defense-in-Depth (IT & Security Baseline)](#2-technical-defense-in-depth-it--security-baseline)
   - [Email Authentication: SPF, DKIM & DMARC](#email-authentication-spf-dkim--dmarc)
   - [Mail Gateway & Endpoint Filtering](#mail-gateway--endpoint-filtering)
   - [Identity Hardening Against AiTM (MFA Bypass)](#identity-hardening-against-aitm-mfa-bypass)
3. [How to Inform & Educate the Company](#3-how-to-inform--educate-the-company)
   - [Building a Blameless Reporting Culture](#building-a-blameless-reporting-culture)
   - [Role-Based Training Matrix](#role-based-training-matrix)
   - [The 6 Golden Rules for Employees](#the-6-golden-rules-for-employees)
   - [Corporate Awareness Email Template (IT/Security Briefing)](#corporate-awareness-email-template-itsecurity-briefing)
4. [Running a Phishing Simulation Program (GoPhish Framework)](#4-running-a-phishing-simulation-program-gophish-framework)
5. [Phishing Incident Response Playbook (When Someone Clicks)](#5-phishing-incident-response-playbook-when-someone-clicks)
6. [Email Header Forensics Quick Reference](#6-email-header-forensics-quick-reference)
7. [IT & Security Rollout Checklist](#7-it--security-rollout-checklist)

---

## 1. What Is Phishing & Modern Attack Vectors

**Phishing** is a social engineering attack that manipulates human trust, urgency, or authority to steal credentials, hijack active sessions, trigger unauthorized wire transfers, or deliver malware. Even the strongest firewall is bypassed if a single employee hands over an authenticated session.

Modern corporate phishing goes far beyond poorly spelled spam emails:

| Vector | Mechanism & Target | Why It Succeeds |
| :--- | :--- | :--- |
| **Spear Phishing** | Tailored emails researched via LinkedIn, OSINT, or breached vendor threads targeting specific employees. | References real colleagues, projects, or software used internally. |
| **BEC (Business Email Compromise) / Whaling** | Impersonates executives (CEO/CFO) or real vendors requesting urgent wire transfers, IBAN changes, or gift cards—often containing **no malicious links or attachments**. | Bypasses traditional URL/malware scanners entirely because it is pure text social engineering. |
| **AiTM (Adversary-in-the-Middle)** | Uses reverse-proxy toolkits (e.g., Evilginx) sitting between the victim and Microsoft 365 / Google Workspace to steal **both credentials and the post-MFA session cookie**. | Completely defeats SMS OTP and standard 6-digit Authenticator TOTP codes. |
| **Quishing (QR Code Phishing)** | Embeds malicious URLs inside QR codes attached to PDFs or emails ("Scan to re-verify MFA"). | Bypasses text/URL email gateways and forces victims onto unmanaged personal mobile devices. |
| **OAuth / Consent Phishing** | Tricks users into granting permissions (`Mail.Read`, `Files.Read.All`) to a rogue third-party cloud app on legitimate Microsoft/Google consent screens. | No password is stolen, MFA is satisfied legitimately, and access persists even after a password reset. |
| **Vishing & Helpdesk Social Engineering** | Phone calls (increasingly aided by AI voice cloning) targeting employees or IT Helpdesk staff to force MFA resets or install remote support tools (RMM). | Exploits human helpfulness and lack of out-of-band caller verification at the helpdesk. |
| **Callback Phishing (TOAD)** | Sends fake invoices ("$799 Auto-Renewal — Call to Cancel") prompting victims to dial an attacker-controlled call center that talks them into installing AnyDesk/TeamViewer. | Contains zero malicious links/files; the victim initiates the connection voluntarily. |
| **HTML Smuggling & Fileless Lures** | Sends `.html` or `.svg` attachments that reconstruct malicious payloads (`.iso`, `.zip`, `.lnk`) locally inside the browser via JavaScript. | Evades perimeter email attachment inspection by assembling the payload on the endpoint. |

---

## 2. Technical Defense-in-Depth (IT & Security Baseline)

Never treat employees as your first line of defense—employees are your **last** line of defense. Before running awareness sessions or blaming users for clicking, IT and security must eliminate 80%+ of phishing technically.

### Email Authentication: SPF, DKIM & DMARC

Configure all three DNS records for every corporate domain (including parked/unused domains):

1. **SPF (Sender Policy Framework):** Lists authorized IP addresses/mail servers allowed to send mail on behalf of your domain.
   ```dns
   v=spf1 include:_spf.google.com include:spf.protection.outlook.com -all
   ```
   *(Keep DNS lookups under the 10-lookup RFC limit; prefer hard fail `-all` once verified.)*

2. **DKIM (DomainKeys Identified Mail):** Cryptographically signs outgoing emails with a private key so receivers can verify the message was not altered in transit via your public key in DNS (`selector._domainkey.yourdomain.com`).

3. **DMARC (Domain-based Message Authentication, Reporting & Conformance):** Instructs receiving mail servers what to do when SPF/DKIM alignment fails and sends telemetry reports back to IT. Roll out in three controlled phases so legitimate marketing/CRM services are not broken:
   * **Phase 1 — Monitor (`p=none`):** Collect reports for 2–4 weeks and identify all legitimate shadow-IT senders.
     ```dns
     v=DMARC1; p=none; rua=mailto:dmarc-reports@yourdomain.com; fo=1
     ```
   * **Phase 2 — Quarantine (`p=quarantine`):** Send unaligned spoofed mail to Spam/Junk (start with `pct=25`, ramp to `pct=100`).
     ```dns
     v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc-reports@yourdomain.com
     ```
   * **Phase 3 — Enforce (`p=reject`):** Hard-block unauthorized domain spoofing outright.
     ```dns
     v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; rua=mailto:dmarc-reports@yourdomain.com
     ```
   * **Parked / Non-Sending Domains:** Protect unused corporate domains immediately with `v=spf1 -all` and `v=DMARC1; p=reject; sp=reject;`.

4. **MTA-STS & TLS-RPT:** Enforce encrypted SMTP transport between mail servers to prevent downgrade/MITM attacks.

---

### Mail Gateway & Endpoint Filtering

* **External Sender Tagging:** Automatically prepend a subtle, clear visual banner to every email originating outside the company (e.g., `[EXTERNAL EMAIL] — Verify sender address before clicking links or sharing sensitive info.`). Avoid overly noisy banners on internal threads to prevent banner fatigue.
* **Block High-Risk Attachment Types at the Gateway:** Strip or quarantine `.iso`, `.img`, `.vhd`, `.lnk`, `.hta`, `.js`, `.jse`, `.vbs`, `.wsf`, `.bat`, `.cmd`, `.scr`, `.exe`, `.svg`, `.html`/`.htm`, and password-protected `.zip`/`.rar` files by default.
* **Disable Office Macros from the Internet:** Enforce Microsoft Mark-of-the-Web (MotW) macro blocking via GPO/Intune so downloaded `.docm`/`.xlsm` files cannot execute VBA macros.
* **URL Rewriting & Sandbox Detonation:** Enable time-of-click URL inspection (Safe Links / Proofpoint / Mimecast / Cloudflare Area 1) to catch phishing pages that turn malicious *after* email delivery.
* **Lookalike Domain Monitoring:** Monitor Certificate Transparency (CT) logs and newly registered domains for typosquats of your corporate domain (e.g., `c0mpany.com`, `company-login.com`, `cornpany.com`).
* **One-Click Phishing Report Button:** Deploy a native **"Report Phishing"** add-in in Outlook/Gmail that forwards the raw `.eml` (with full headers) directly to `security@yourdomain.com` or your SOC ticketing queue.

---

### Identity Hardening Against AiTM (MFA Bypass)

Because AiTM reverse proxies easily steal 6-digit TOTP and SMS codes, harden authentication for high-risk roles first (Admins, Finance, HR, Executives), then all staff:

* **Deploy Phishing-Resistant MFA (FIDO2 / WebAuthn / Passkeys):** Hardware security keys (YubiKey) and platform passkeys cryptographically bind authentication to the **exact domain origin**. Even if a user is tricked into visiting `login.microsoft-verify-corp.com`, FIDO2 mathematically refuses to sign the challenge—stopping AiTM completely.
* **Conditional Access Policies:** Restrict logins to compliant/managed corporate devices, block legacy authentication protocols (IMAP/POP/SMTP Basic Auth), block impossible travel / high-risk countries, and enforce strict session lifetimes.
* **Restrict User OAuth App Consent:** Disable users' ability to self-approve unverified third-party cloud applications in Entra ID / Google Workspace; require IT admin approval workflow to kill Consent Phishing.
* **Helpdesk Verification SOP:** Require strict out-of-band identity verification (e.g., live video call with government/company ID or manager sign-off) before IT Helpdesk resets any employee's password or MFA method.

---

## 3. How to Inform & Educate the Company

Annual 60-minute compliance slide decks do not change employee behavior. As an IT/Security engineer, your goal is to deliver **short, realistic, jargon-free guidance** and turn employees into active human sensors rather than frightened bystanders.

### Building a Blameless Reporting Culture

* **Never Shame or Punish Employees for Clicking:** If employees fear HR disciplinary action or public embarrassment, they will **hide** the fact that they clicked or typed their password—giving attackers hours of uncontested dwell time.
* **Reward Fast Reporting:** Treat a reported phishing email as a win. Acknowledge employees who report real attacks or simulations ("Thanks for flagging this—you just helped us block this campaign for the whole company").
* **Keep Communication Practical:** Replace abstract terms like *"adversary-in-the-middle token replay"* with concrete visuals: *"Here is what a fake Microsoft login URL looks like, and here is what happens in 3 seconds if you enter your code."*

---

### Role-Based Training Matrix

Different departments face completely different lures. Tailor short (10–15 minute) quarterly briefings accordingly:

| Department | Primary Threats Faced | Specific Training Focus |
| :--- | :--- | :--- |
| **All Employees** | Credential harvesting, Quishing, fake IT/HR notices, malicious attachments | Checking sender domains, hovering links, never sharing MFA codes, using the Report button immediately. |
| **Finance & Accounting** | **BEC**, fake vendor IBAN change requests, fraudulent urgent executive wire transfers | Mandatory **dual-channel verbal verification** (call known phone number on file, never the number inside the email) for *any* bank/IBAN change or transfer above threshold. |
| **Human Resources & Recruiting** | Weaponized resumes (`.pdf`, `.zip`, `.iso`, `.lnk` disguised as CVs), payroll credential theft | Never opening compressed/archive resumes or enabling macros; viewing CVs exclusively inside sandboxed ATS portals or browser viewers. |
| **Executives & Assistants** | Whaling, deepfake voice/video calls, calendar/inbox compromise, travel-related lures | Hardware FIDO2 keys, strict assistant-to-executive verification codewords/channels for urgent financial or confidential requests. |
| **IT & Helpdesk** | Vishing ("I'm locked out before a client meeting, reset my MFA!"), fake SaaS admin alerts | Rigid identity verification checklist before resetting MFA/passwords; never accepting remote access requests from unverified callers. |

---

### The 6 Golden Rules for Employees

Distribute this concise checklist as a 1-page PDF, intranet banner, and onboarding handout:

1. **Check the Real Address, Not the Display Name:** Attackers easily spoof display names like `"CEO Name"` or `"IT Support"`. Always expand the sender address and check `Reply-To` for subtle misspellings (`rn` instead of `m`, extra hyphens like `company-support.com`).
2. **Pause When Pressured by Urgency or Fear:** *"Account suspended in 2 hours"*, *"Confidential urgent transfer"*, or *"Mandatory HR disciplinary document"* are engineered to trigger panic and bypass critical thinking. Stop and breathe for 10 seconds.
3. **Verify Financial & Sensitive Requests via a Second Channel:** Never confirm an IBAN update, wire transfer, password request, or confidential data export by replying to the same email. Call the requester using a **previously known** phone number or internal directory.
4. **Inspect Links & Distrust Email QR Codes:** Hover over links on desktop to inspect the real root domain before clicking. Never scan unsolicited QR codes inside emails/PDFs with your phone.
5. **Never Share Passwords or 6-Digit MFA Codes:** IT will **never** ask for your current password, MFA code, or ask you to approve an unexpected push notification ("MFA Fatigue"). If you didn't initiate the login, tap **Deny** and alert IT immediately.
6. **Report Early—Zero Blame:** If you think an email is suspicious, **or if you already clicked/entered your password**, report it to IT immediately. Fast reporting stops a single mistake from becoming a company-wide breach.

---

### Corporate Awareness Email Template (IT/Security Briefing)

Use this ready-to-adapt template when rolling out an awareness update or warning staff about active phishing campaigns:

```text
Subject: [Security Update] Quick Guide: Spotting Modern Phishing & How to Report Suspicious Emails

Hi Team,

Over the past few months, cybercriminals have increasingly targeted companies with highly convincing fake emails—ranging from fake Microsoft/Google login alerts and QR code scans to fake vendor invoice/IBAN changes.

Because technical filters block most threats but no filter is 100% perfect, here are 4 quick habits that keep both you and the company safe:

1. Verify the sender's actual domain — Do not trust the display name alone. Check the address after the "@" symbol.
2. Beware of artificial urgency — Messages threatening account lockouts or demanding immediate payment/approval are classic red flags.
3. Confirm payment or IBAN changes by phone — Always call the vendor or colleague using a known phone number (not the number listed in the email).
4. Never share MFA codes or approve unexpected login prompts — IT will never ask for your password or 6-digit verification code.

What to do if you see something suspicious (or accidentally click):
- Use the "Report Phishing" button in your email client, OR forward the email as an attachment to security@yourdomain.com.
- If you already clicked a link or entered your credentials, let IT know right away. There is zero blame for reporting—speed is what protects the company.

Thank you for helping keep our systems and customer data secure.

Best regards,
IT & Information Security Team
```

---

## 4. Running a Phishing Simulation Program (GoPhish Framework)

Simulations measure whether training actually works. **GoPhish** (`getgophish.com`) is the standard open-source platform for authorized internal campaigns.

### 1. Governance & Prerequisites (Mandatory Before Launching)
* **Written Executive & HR Approval:** Document exact scope, target groups, templates, schedule, and escalation rules before sending a single test email.
* **Dedicated Simulation Infrastructure:** Run GoPhish on an isolated server with a lookalike training domain (never use production company domains or production mail relays). Configure proper SPF/DKIM/DMARC on the simulation domain.
* **Scoped Gateway Allowlisting:** Allowlist the simulation server IP/headers in your mail gateway (and disable URL rewriting *only* for the simulation header) so security gateways don't auto-click every tracking link and ruin your metrics.
* **No Real Credential Storage:** Configure GoPhish landing pages **never** to capture or store actual employee passwords in plaintext—track *submission events* only, or discard submitted values immediately.

### 2. Progressive Campaign Cadence (Quarterly)
* **Quarter 1 (Baseline — Medium Difficulty):** Realistic IT password expiration or shared document notification. Establishes baseline metrics.
* **Quarter 2 (Finance & HR Focus):** Fake payroll/benefits update or vendor invoice review (testing verification SOPs).
* **Quarter 3 (Modern Vectors — Quishing):** PDF attachment containing a QR code leading to an internal awareness landing page.
* **Quarter 4 (High Realism — Spear / Executive):** Targeted role-relevant scenario to test whether reporting habits hold under pressure.

### 3. Just-in-Time (JIT) Teachable Moments
When an employee clicks a simulated phishing link, redirect them immediately to a clean, friendly internal **2-minute learning page** highlighting the exact 3 red flags they missed in that specific email (sender domain, mismatched URL, urgency cue). Instant feedback produces far higher retention than emailing them a video three weeks later.

### 4. Metrics & KPIs to Track for Management

Do not focus solely on who failed—highlight **detection speed and reporting growth**:

| Metric | Formula / Definition | Healthy Target |
| :--- | :--- | :--- |
| **Click Rate** | `(Unique Clicks / Emails Delivered) × 100` | `< 5%` after 6–12 months |
| **Credential Submission Rate** | `(Users Who Submitted Form / Emails Delivered) × 100` | `< 2%` |
| **Phishing Report Rate** | `(Users Who Reported Simulation to IT / Emails Delivered) × 100` | `> 50%` (higher is better) |
| **Resilience Ratio** | `Report Rate / Click Rate` | Steadily increasing quarter-over-quarter |
| **Median Time-to-First-Report** | Time from campaign launch until the first employee alerts IT/SOC | `< 15 minutes` |

---

## 5. Phishing Incident Response Playbook (When Someone Clicks)

When an employee reports a click, credential entry, or attachment execution, follow this exact sequence immediately:

### Case A: User Only Clicked a Link (No Credentials Entered, No File Run)
1. Inspect the URL safely inside an isolated sandbox (`urlscan.io`, Browserling, or an isolated VM)—**never** open it on an admin workstation.
2. Check proxy/EDR/browser telemetry to confirm no drive-by download occurred.
3. Block the malicious domain/IP at DNS, firewall, and web proxy.
4. Search mail logs and purge the campaign from all other employee mailboxes.

### Case B: User Entered Credentials (or Approved an AiTM / MFA Prompt)
Assume full account compromise immediately:
1. **Revoke All Active Sessions & Refresh Tokens:** In Entra ID (`Revoke sessions`) or Google Workspace (`Sign out user` / revoke cookies). Changing the password alone does **not** kill stolen AiTM session cookies!
2. **Reset the User's Password** (to a strong, unique password).
3. **Audit MFA Methods:** Check if the attacker registered a rogue Authenticator app, phone number, or security key under the user's account and remove it.
4. **Audit Mailbox Rules & Forwarding:** Attackers immediately create hidden inbox rules (e.g., auto-moving emails containing `"invoice"`, `"security"`, or `"hack"` to RSS Feeds / Deleted Items, or auto-forwarding mail externally). Inspect and purge malicious rules via Exchange Online / Google Workspace Admin.
5. **Audit OAuth Applications & Delegations:** Revoke any unfamiliar third-party enterprise apps or mailbox delegate permissions (`SendAs`, `FullAccess`).
6. **Review Sign-In & Audit Logs:** Check the last 24–72 hours for unfamiliar IPs, impossible travel, `MailItemsAccessed`, SharePoint/Drive downloads, or internal phishing emails sent *from* the compromised account to coworkers/clients.
7. **Purge & Notify:** Soft/hard-delete the phishing email across the entire tenant, block sender/domain/URL IoCs, and notify any external vendors if BEC emails were sent from the compromised mailbox.

### Case C: User Opened/Executed a Malicious Attachment
1. **Network-Isolate the Endpoint Immediately** via EDR (do not power off).
2. Capture the attachment SHA-256 hash and check EDR telemetry for child processes (`cmd.exe`, `powershell.exe`, `mshta.exe`, `rundll32.exe`), persistence mechanisms (Run keys, Scheduled Tasks, Startup folder), and outbound C2 connections.
3. Follow Case B credential containment if infostealer behavior (browser cookie/LSASS access) is suspected.
4. Reimage the endpoint if execution is confirmed.

---

## 6. Email Header Forensics Quick Reference

When analyzing a reported `.eml` file, inspect the raw headers from **bottom to top** (chronological order of mail hops):

* **`Received:` (Read Bottom → Top):** The bottom-most `Received` header from a server you trust shows the actual originating IP/host. Attackers can forge headers *below* your mail gateway, never above it.
* **`Authentication-Results:`:** Shows the verdict evaluated by your receiving gateway:
  * `spf=pass` / `spf=softfail` / `spf=fail`
  * `dkim=pass header.d=example.com`
  * `dmarc=pass` / `dmarc=fail`
* **`From:` vs. `Return-Path:` vs. `Reply-To:`:**
  * `From:` is what the user sees (easily spoofed).
  * `Return-Path:` is the actual envelope sender used for bounces and SPF evaluation.
  * `Reply-To:` pointing to a free webmail (`@gmail.com`) or unrelated domain when `From:` claims to be an executive/vendor is a classic BEC indicator.
* **Helpful Analysis Tools:** MXToolbox Email Header Analyzer, Google Admin Toolbox Messageheader, CyberChef (for decoding Base64/URL-encoded links and inspecting HTML smuggling payloads).

---

## 7. IT & Security Rollout Checklist

- [ ] **Audit & Enforce Email Auth:** Verify SPF, DKIM, and migrate DMARC to `p=quarantine` → `p=reject` across all active and parked domains.
- [ ] **Harden Mail Gateway:** Enable `[EXTERNAL]` sender tagging, block dangerous extensions (`.iso`, `.lnk`, `.html`, `.svg`, `.js`), and enable time-of-click URL sandboxing.
- [ ] **Lock Down Endpoints:** Block internet-origin Office macros (MotW) and enforce Attack Surface Reduction (ASR) rules.
- [ ] **Eliminate AiTM & Consent Phishing:** Roll out FIDO2/WebAuthn phishing-resistant MFA for privileged/high-risk users and restrict user OAuth app consent.
- [ ] **Deploy One-Click Reporting:** Install the "Report Phishing" button in Outlook/Gmail routed directly to IT/SOC.
- [ ] **Establish Helpdesk & Finance Verification SOPs:** Enforce verbal out-of-band callbacks for IBAN/wire changes and live ID verification for MFA resets.
- [ ] **Launch Blameless Awareness & Micro-Training:** Distribute the 6 Golden Rules and hold targeted 15-minute briefings for Finance, HR, IT, and Executives.
- [ ] **Run Quarterly GoPhish Simulations:** Obtain written management sign-off, use JIT teachable pages, and track Click Rate, Report Rate, and Time-to-First-Report.
- [ ] **Document & Test Phishing IR Playbook:** Ensure IT/SOC knows how to revoke session cookies, inspect inbox rules, audit OAuth grants, and purge tenant-wide campaigns within minutes.
