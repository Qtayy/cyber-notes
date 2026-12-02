# File Path Traversal

## Lab 1: File Path Traversal, Simple Case

### Overview
- **Platform:** PortSwigger Web Security Academy
- **Vulnerability Class:** Server-Side Vulnerability / Path Traversal (Arbitrary File Read)
- **Vulnerable Endpoint:** `GET /image?filename=<file>`
- **Objective:** Retrieve the contents of `/etc/passwd` from the target server.

---

### Root Cause
The web application dynamically loads product images by appending user-supplied input from the `filename` query parameter directly to a base filesystem directory (e.g., `/var/www/images/` + `filename`) without validating or sanitizing directory traversal sequences (`../`). Because no path canonicalization or allowlist is enforced, an attacker can escape the intended web root and read arbitrary files accessible to the web server user (`www-data`).

---

### Methodology & Exploitation Steps

1. **Traffic Interception & Filtering (Burp Suite)**
   - Launched Burp Suite's built-in Chromium browser with **Proxy → Intercept** set to `Off` to browse the target naturally.
   - Navigated to **Proxy → HTTP history** and disabled the default **Filter on** setting (Burp hides image and CSS MIME types by default, which hides `/image?filename=` requests).
   - Distinguished between static asset paths (`/resources/images/...`, non-vulnerable) and the parameterized file-fetching endpoint (`GET /image?filename=23.jpg`).

2. **Payload Injection (Repeater)**
   - Sent the `GET /image?filename=<img_name>` request to **Burp Repeater** (`Ctrl + R`).
   - Replaced the `filename` parameter value with traversal sequences (`../`) to climb out of the image directory to the Linux root (`/`) and target `/etc/passwd`:
     ```http
     GET /image?filename=../../../etc/passwd HTTP/2
     ```

3. **Verification**
   - The server responded with `HTTP/2 200 OK` (retaining `Content-Type: image/jpeg`) and returned the raw contents of `/etc/passwd` in the response body.

---

### Proof of Concept (PoC)

**Request:**
```http
GET /image?filename=../../../etc/passwd HTTP/2
Host: <LAB-ID>.web-security-academy.net
Accept: image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8
```

**Response:**
```http
HTTP/2 200 OK
Content-Type: image/jpeg
X-Frame-Options: SAMEORIGIN
Content-Length: 2316

root:x:0:0:root:/root:/bin/bash
...
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
...
peter:x:12001:12001::/home/peter:/bin/bash
carlos:x:12002:12002::/home/carlos:/bin/bash
user:x:12000:12000::/home/user:/bin/bash
elmer:x:12099:12099::/home/elmer:/bin/bash
academy:x:10000:10000::/academy:/bin/bash
...
mysql:x:106:107:MySQL Server,,,:/nonexistent:/bin/false
```

**Screenshot:**

<img width="1259" height="798" alt="Lab 1 PoC - Burp Repeater" src="https://github.com/user-attachments/assets/d1bf9147-8cbf-4382-bbc7-605e7932cea0" />

---

### Post-Exploitation: Real-World Pentest Escalation

Reading `/etc/passwd` confirms the vulnerability (PoC) and exposes system accounts rather than password hashes (which reside in root-only `/etc/shadow`). In a real-world engagement, arbitrary file read is leveraged to pivot toward credential access, lateral movement, or Remote Code Execution (RCE):

1. **User & Service Enumeration**
   - From the `/etc/passwd` output, interactive shell users (`/bin/bash`) were identified: `peter`, `carlos`, `user`, `elmer`, and `academy`.
   - Service accounts such as `mysql` indicate a local database service running on the host.

2. **SSH Keys & Shell History Extraction**
   - Attempt to read private SSH keys and command histories for every discovered interactive user to gain direct shell access:
     - `/home/<user>/.ssh/id_rsa` (or `id_ed25519`, `authorized_keys`)
     - `/home/<user>/.bash_history` or `.zsh_history`

3. **Application Source Code & Secret Harvesting**
   - Locate the web root and dump configuration files containing database credentials, API keys, JWT secrets, or cloud tokens:
     - `/var/www/html/.env`, `config.php`, `wp-config.php`, `settings.py`, `application.properties`
     - `/proc/self/environ` (environment variables of the running web process)
     - `/proc/self/cmdline` (startup command revealing exact application paths)

4. **Web Server & Internal Network Reconnaissance**
   - Map virtual hosts, reverse proxies, and hidden internal services:
     - `/etc/nginx/sites-enabled/default` or `/etc/apache2/sites-enabled/000-default.conf`
     - `/etc/hosts`
     - `/proc/net/tcp` and `/proc/net/arp` (listening internal ports and neighboring hosts)

5. **Checking for Escalation to RCE (Arbitrary File Read vs. LFI)**
   - Verify whether the backend merely reads and outputs the file (Arbitrary File Read — no direct code execution) or dynamically executes/includes it (Local File Inclusion, e.g., PHP `include()`).
   - If LFI is present, test log poisoning (injecting payloads into `User-Agent` and including `/var/log/nginx/access.log` or `/var/log/apache2/access.log`) or language-specific wrappers (`php://filter`, `/proc/self/fd/*`) to achieve RCE.

---

### Remediation
- **Avoid passing user input directly to filesystem APIs:** Map files to indirect identifiers (e.g., database IDs or static allowlists) instead of raw filenames.
- **Strict Input Validation:** If filenames must be accepted, restrict input to an explicit allowlist or strictly alphanumeric characters (rejecting `/`, `\`, and `..`).
- **Path Canonicalization Check:** Resolve the full canonical path after concatenating the base directory and verify that the resulting path strictly starts with the intended base directory before opening the file.
