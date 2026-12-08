# Access Control Vulnerabilities — PortSwigger Web Security Academy

Technical notes and lab write-ups covering **Access Control** vulnerabilities, privilege escalation mechanisms, and manual exploitation techniques using Burp Suite and browser developer tools.

---

## Lab Summary Matrix

| # | Lab Title | Level | Vulnerability Category | Exploitation Vector |
| --- | --- | --- | --- | --- |
| **01** | Unprotected admin functionality | Apprentice | Vertical Privilege Escalation | Hidden `/administrator-panel` path disclosed in `/robots.txt` |
| **02** | Unprotected admin functionality with unpredictable URL | Apprentice | Vertical Privilege Escalation | Obfuscated `/admin-XXXXXX` path leaked in client-side `<script>` |
| **03** | User role controlled by request parameter | Apprentice | Parameter-Based Access Control | Manipulating `Admin=false` cookie to `Admin=true` in authenticated requests |
| **04** | User ID controlled by request parameter, with unpredictable user IDs | Apprentice | Horizontal Privilege Escalation (IDOR) | Harvesting `carlos`'s GUID from blog post author link and swapping `id` parameter |

---

## Core Concepts

### 1. Access Control Fundamentals

Access control enforces constraints on who or what is authorized to perform specific actions or access resources. In web applications, it depends on three distinct layers:

* **Authentication:** Verifies that a user is who they claim to be.
* **Session Management:** Identifies which subsequent HTTP requests belong to that authenticated user.
* **Access Control (Authorization):** Determines whether the user is permitted to carry out the requested action.

### 2. Vertical Privilege Escalation

Occurs when a user gains access to functionality reserved for higher-privileged roles (e.g., a standard or unauthenticated user accessing administrative actions such as deleting accounts).

* **Unprotected Functionality:** Sensitive endpoints are hidden from the standard UI but lack server-side authorization checks. Attackers locate them via predictable paths (`/admin`), information leaks (`/robots.txt`, client-side JavaScript), or wordlist brute-forcing.
* **Parameter-Based Access Control:** Applications determine user roles at login and store them in user-controllable locations—such as hidden form fields, cookies (`Admin=false`), or query string parameters (`?admin=true`, `?role=1`). Modifying these values bypasses authorization when the backend trusts client-supplied role flags.

### 3. Horizontal Privilege Escalation & IDOR

Occurs when a user accesses resources belonging to another user of the same privilege level (e.g., viewing another user's profile via `/myaccount?id=123`).

* **Insecure Direct Object Reference (IDOR):** Arises when user-controlled parameter values directly reference database records or objects without ownership validation.
* **Unpredictable Identifiers (GUIDs):** Even when applications replace sequential IDs with Globally Unique Identifiers (GUIDs) to prevent guessing, other users' GUIDs frequently leak in public application features such as blog posts, comments, or user directories.

### 4. Horizontal to Vertical Privilege Escalation

A horizontal privilege escalation attack can often be chained into a vertical privilege escalation by targeting an administrative user's account ID or GUID. Accessing an administrator's account page may expose their password, provide a password-reset mechanism, or grant direct access to privileged functionality.

---

## Lab 01: Unprotected Admin Functionality

* **Level:** Apprentice
* **Category:** Vertical Privilege Escalation / Unprotected Functionality
* **Objective:** Access the unprotected admin panel and delete the user `carlos`.
* **Tools:** Web Browser (optional: `curl` or Burp Suite)

### Vulnerability Analysis

The application omits links to the administrative interface from standard user navigation, relying on security through obscurity. However, the restricted endpoint is listed in `/robots.txt`, and the backend does not enforce authentication or role checks when the URL is requested directly.

### Exploitation Steps

1. **Discover the hidden path via `/robots.txt`:**
Navigate to `https://<LAB-ID>.web-security-academy.net/robots.txt` or fetch it via CLI:
```bash
curl -s https://<LAB-ID>.web-security-academy.net/robots.txt

```


Response:
```text
User-agent: *
Disallow: /administrator-panel

```


2. **Access the admin panel directly:**
Navigate to the root domain with the discovered path:
```text
https://<LAB-ID>.web-security-academy.net/administrator-panel

```


3. **Delete the target user:**
Locate `carlos` in the user list and click **Delete** to solve the lab.

---

## Lab 02: Unprotected Admin Functionality with Unpredictable URL

* **Level:** Apprentice
* **Category:** Vertical Privilege Escalation / Security by Obscurity
* **Objective:** Locate the obfuscated admin panel URL in client-side code and delete the user `carlos`.
* **Tools:** Burp Suite (Proxy / Repeater) or Browser DevTools

### Vulnerability Analysis

Instead of using a predictable `/admin` route, the application hosts the admin interface at a randomized path (e.g., `/admin-XXXXXX`). However, the front-end page includes inline JavaScript visible to all users that constructs the admin link and hardcodes the exact path.

### Exploitation Steps

1. **Inspect the home page response:**
Load the lab home page with Burp Proxy active, open **Proxy > HTTP history**, select the `GET /` request, and inspect the **Response** tab (or press `Ctrl + U` in the browser).
2. **Locate the leaked admin URL in JavaScript:**
Search the response body for `admin` to find the inline `<script>` block:
```javascript
var isAdmin = false;
if (isAdmin) {
    var adminPanelTag = document.createElement('a');
    adminPanelTag.setAttribute('href', '/admin-XXXXXX');
    adminPanelTag.innerText = 'Admin panel';
    ...
}

```


3. **Access the panel and delete `carlos`:**
Navigate to `https://<LAB-ID>.web-security-academy.net/admin-XXXXXX` (or send the path via Burp Repeater) and click **Delete** next to `carlos`.

---

## Lab 03: User Role Controlled by Request Parameter

* **Level:** Apprentice
* **Category:** Vertical Privilege Escalation / Parameter-Based Access Control
* **Objective:** Escalate privileges to administrator by modifying the `Admin` cookie and delete the user `carlos`.
* **Credentials:** `wiener:peter`
* **Tools:** Burp Suite (Proxy / Repeater)

### Vulnerability Analysis

Upon login, the server sets a `Set-Cookie: Admin=false` header in the client's browser and subsequently relies on that cookie value—without server-side session role validation—to authorize requests to `/admin`.

### Exploitation Steps

1. **Authenticate as a standard user:**
Log in via `/login` using `wiener:peter`.
2. **Capture an authenticated request in Burp Suite:**
Open **Proxy > HTTP history**, locate the `200 OK` `GET /my-account?id=wiener` request, and send it to **Burp Repeater** (`Ctrl + R`).
3. **Modify the request path and `Admin` cookie:**
Keep the valid `session` cookie intact, change `Admin=false` to `Admin=true`, and update the request line to `/admin`:
```http
GET /admin HTTP/2
Host: <LAB-ID>.web-security-academy.net
Cookie: session=<VALID_SESSION_COOKIE>; Admin=true

```


4. **Delete the target user:**
Once the `200 OK` admin panel response confirms access, send the deletion request in Repeater:
```http
GET /admin/delete?username=carlos HTTP/2
Host: <LAB-ID>.web-security-academy.net
Cookie: session=<VALID_SESSION_COOKIE>; Admin=true

```


The server responds with `302 Found` redirecting to `/admin`, confirming `carlos` has been deleted.

---

## Lab 04: User ID Controlled by Request Parameter, with Unpredictable User IDs

* **Level:** Apprentice
* **Category:** Horizontal Privilege Escalation / IDOR (GUID Disclosure)
* **Objective:** Retrieve the API key belonging to `carlos` and submit it as the solution.
* **Credentials:** `wiener:peter`
* **Tools:** Web Browser / Burp Suite

### Vulnerability Analysis

The `/my-account` endpoint retrieves user profile data based on the user-controllable `id` query parameter without verifying that the requested GUID matches the currently authenticated user's session. Although users are identified by non-sequential GUIDs, those identifiers are exposed in public blog post author links.

### Exploitation Steps

1. **Harvest the target user's GUID:**
Browse the home page blog posts, locate an article written by `carlos`, and click on his username. Note his GUID from the resulting URL (e.g., `/blogs?userId=<CARLOS-GUID>`).
2. **Log in to your own account:**
Authenticate with `wiener:peter` and navigate to `/my-account?id=<WIENER-GUID>`.
3. **Exploit the IDOR parameter:**
Replace `<WIENER-GUID>` in the `id` query parameter with `<CARLOS-GUID>`:
```text
https://<LAB-ID>.web-security-academy.net/my-account?id=<CARLOS-GUID>

```


4. **Extract and submit the API key:**
Copy the **Your API Key** value displayed on `carlos`'s account page and submit it via the lab banner.

---

## Remediation Best Practices

* **Enforce Server-Side Authorization:** Validate user permissions on the backend for every sensitive endpoint and object access request, rather than trusting client-side cookies, hidden fields, or query parameters.
* **Avoid Security Through Obscurity:** Do not rely on hidden UI links, unlisted routes, or `/robots.txt` rules to protect administrative interfaces.
* **Bind Object Access to Session Identity:** Resolve account pages and user-specific resources directly from the server-side authenticated session rather than accepting user-supplied `id` or `userId` parameters.
* **Protect Internal Identifiers:** Avoid exposing internal user GUIDs or primary keys in public-facing endpoints such as blog author links, comments, or API responses.

---

## Lab Screenshots


<img width="601" height="80" alt="image" src="https://github.com/user-attachments/assets/63d53289-8f17-42b7-8090-691d31d1f619" />
<img width="1220" height="460" alt="image" src="https://github.com/user-attachments/assets/d31ec758-d459-4a3b-8548-ab68f195ba42" />




<img width="1113" height="476" alt="image" src="https://github.com/user-attachments/assets/05e4e6e1-321d-4bc9-bce7-0bd128dea60e" />


<img width="1244" height="618" alt="image" src="https://github.com/user-attachments/assets/7d63bec8-e352-441a-b2e0-8b266c3bc5e2" />

<img width="1243" height="460" alt="image" src="https://github.com/user-attachments/assets/6a0d62ce-a28e-433f-a7ae-53e1500192f3" />
