# Access Control Vulnerabilities — PortSwigger Web Security Academy

Technical notes and lab write-ups covering **Access Control** vulnerabilities, privilege escalation mechanisms, and exploitation techniques.

---

## Core Concepts

### What is Access Control?

Access control enforces constraints on who or what is authorized to perform specific actions or access resources. In web applications, it relies on two foundational layers:

* **Authentication:** Verifies that a user is who they claim to be.
* **Session Management:** Identifies which subsequent HTTP requests belong to that authenticated user.
* **Access Control (Authorization):** Determines whether the user is actually permitted to execute the requested action.

### Vertical Privilege Escalation

Occurs when a user gains access to functionality reserved for higher-privileged roles (e.g., a standard or unauthenticated user accessing administrative actions such as deleting accounts).

### Unprotected Functionality

At its simplest, vertical privilege escalation happens when sensitive endpoints are hidden from the standard UI but lack server-side authorization checks. Attackers can reach them directly via:

* Common predictable paths (e.g., `/admin`)
* Information disclosure in files like `/robots.txt`
* Directory/path brute-forcing using wordlists

---

## Lab 01: Unprotected Admin Functionality

* **Level:** Apprentice
* **Category:** Vertical Privilege Escalation / Unprotected Functionality
* **Objective:** Access the unprotected admin panel and delete the user `carlos`.
* **Tools Required:** Web Browser (optional: `curl` or Burp Suite)

### Vulnerability Analysis

The application omits links to the administrative interface from the regular user navigation, relying on security through obscurity. However, the hidden path is disclosed inside `/robots.txt`, and the backend fails to verify whether incoming requests to that endpoint belong to an authenticated administrator.

### Exploitation Steps

1. **Discover the hidden path via `/robots.txt`:**
Navigate to `https://<LAB-ID>.web-security-academy.net/robots.txt` (or fetch via CLI):
```bash
curl -s https://<LAB-ID>.web-security-academy.net/robots.txt

```


The response discloses the restricted administrative endpoint:
```text
User-agent: *
Disallow: /administrator-panel

```


2. **Access the admin panel directly:**
Navigate directly to the root domain with the discovered path (replacing `/robots.txt`, not appending to it):
```text
https://<LAB-ID>.web-security-academy.net/administrator-panel

```


The administrative panel loads without requiring authentication or elevated privileges.
3. **Delete the target user:**
Locate `carlos` in the user list and click **Delete** to solve the lab.

### Remediation

* Never rely on obscurity (hiding UI links or using non-obvious URLs) as an access control mechanism.
* Enforce strict server-side authentication and role-based access control (RBAC) checks on every sensitive endpoint.
* Avoid listing sensitive administrative or internal routes in `/robots.txt`.
