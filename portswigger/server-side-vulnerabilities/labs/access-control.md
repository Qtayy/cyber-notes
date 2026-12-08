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



<img width="601" height="80" alt="image" src="https://github.com/user-attachments/assets/63d53289-8f17-42b7-8090-691d31d1f619" />
<img width="1220" height="460" alt="image" src="https://github.com/user-attachments/assets/d31ec758-d459-4a3b-8548-ab68f195ba42" />




<img width="1113" height="476" alt="image" src="https://github.com/user-attachments/assets/05e4e6e1-321d-4bc9-bce7-0bd128dea60e" />


<img width="1244" height="618" alt="image" src="https://github.com/user-attachments/assets/7d63bec8-e352-441a-b2e0-8b266c3bc5e2" />

<img width="1243" height="460" alt="image" src="https://github.com/user-attachments/assets/6a0d62ce-a28e-433f-a7ae-53e1500192f3" />
