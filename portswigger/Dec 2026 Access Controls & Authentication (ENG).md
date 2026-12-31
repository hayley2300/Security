# PortSwigger Web Security Academy — Study Notes

> Transitioning from 10 years of IT development at a foreign bank → Application Security (AppSec)
> Tool: Burp Suite Community Edition
> Topics covered: **Access Control** / **Authentication**

---

## Table of Contents

1. [Burp Suite — Key Features Used](#1-burp-suite--key-features-used)
2. [Access Control](#2-access-control)
3. [Authentication](#3-authentication)
4. [Concept Highlights](#4-concept-highlights)
5. [Developer Takeaways — How to Fix](#5-developer-takeaways--how-to-fix)

---

## 1. Burp Suite — Key Features Used

Focused on features actually used during the labs.

### Proxy
- Core tool for intercepting and inspecting requests/responses between browser and server.
- **Intercept on/off**: Pause requests to view or edit them. When on, the page appears frozen.
- **HTTP history**: Log of all traffic. Pick a request here and send it to Repeater/Intruder.
- **Response interception**: Configure in `Proxy settings → Response interception rules`.
  - After intercepting a request, right-click → **Do intercept → Response to this request** to catch its response.
  - Enabling the `Or | Request | Was intercepted` rule auto-catches responses of intercepted requests.

### Repeater
- Manually edit and resend a **single** request. Primary tool for Access Control labs.
- Right-click a request → **Send to Repeater** (shortcut `Ctrl+R`).
- `GET` params live in the **first line after `?`**; `POST` params live in the **body (bottom)**.
- Repeater is not a browser, so it doesn't navigate — it only shows the Response.
  - To view in a real browser: right-click response → **Show response in browser** → copy URL → open in browser.

### Intruder
- Automatically sends the same request **many times with varying values**. Primary tool for Authentication labs.
- Payload positions marked with `§...§`. Use **Add §** / **Clear §**.
- **Attack types**
  - **Sniper**: 1 position. One list cycled through that position.
  - **Pitchfork**: 2 positions. Two lists applied **in parallel pairs** (list1-1 ↔ list2-1).
  - **Cluster bomb**: 2 positions. **All combinations** of the two lists.
    - ⚠️ Payload 1 is the inner loop (fast), Payload 2 is the outer loop (slow).
- **Payload types**
  - **Simple list**: list of strings.
  - **Numbers**: numeric range (From/To/Step). `Min integer digits` pads width (e.g. 4 → `0001`).
  - **Null payloads**: generates N empty values. Used to "repeat the same request N times."
- **Payload processing**: transform each payload before sending, rules applied **in order**.
  - Example: `Hash: MD5` → `Add prefix: carlos:` → `Encode: Base64-encode`
- **Grep - Extract**: extract a region of the response (e.g. error message) into a results column.
- **Grep - Match**: flag whether a given string is present.
- **Resource pool → Maximum concurrent requests**: number of simultaneous requests.
  - **Set to 1** to send requests in strict order. Essential for labs where "consecutive attempts" matter (e.g. account lock).
  - Resets to default for each new attack — always re-check.

### Decoder
- Encode/decode Base64, MD5, etc. (Newer versions use the `Recipe → Add step` model.)
- Used for decoding Base64 cookies, verifying string hashes, etc.

### Inspector
- Panel that parses and displays request/response cookies & parameters (auto-decodes Base64, etc.).

### Community Edition Limitations
- **Intruder throttle**: forced delay per request (hundreds of ms to seconds). Very slow for large attacks.
- **Concurrent request limits**, **result filtering (Pro only)**, and other restrictions.
- Large-volume labs (e.g. brute-forcing a 10,000-value 2FA code) are impractically slow on Community → can be substituted with conceptual understanding.

---

## 2. Access Control

> Core principle: **Access control must be enforced server-side, on every path, before any data is handled.**

Access control flaws are a collection of "the same principle broken in different ways."

### 2.1 Horizontal vs Vertical Privilege Escalation

| Type | Meaning | Banking analogy |
|---|---|---|
| **Horizontal** | Become a **different user** of the same level | Customer A viewing Customer B's account |
| **Vertical** | Gain a **higher privilege level** | A customer using admin functions |

### 2.2 Labs Solved

| Lab | Broken point | Technique used |
|---|---|---|
| Unprotected admin functionality | No access control on admin page | Direct URL access to `/admin` |
| User role controlled by request parameter | Privilege stored in a **cookie** (`Admin=false`) | Edit Set-Cookie in response to `true` |
| User role can be modified in user profile | Client-supplied `roleid` stored as-is | Inject `{"roleid":2}` via Repeater (Mass Assignment) |
| User ID controlled by request parameter | No check that requester is the owner (IDOR) | `id=wiener` → `id=carlos` |
| …with unpredictable user IDs (GUID) | Unguessable IDs used instead of real control | Collect carlos's GUID from a blog post, then use it |
| …with data leakage in redirect | 302 redirect but **data leaked in body** | Inspect 302 response body in Repeater |
| …with password disclosure | Password pre-filled in plaintext in masked input | Find `value=` in response |
| URL-based access control can be circumvented | Relies only on front-end URL blocking | Inject `X-Original-URL: /admin` header |
| Method-based access control can be circumvented | Privilege checked **only on a specific method** | Change `POST` → `GET` |
| Referer-based access control | Control based on the spoofable **Referer header** | Keep Referer as `/admin` in the request |

### 2.3 Key Patterns

- **IDOR (Insecure Direct Object Reference)**: accessing another's resource by changing only the ID. Occurs when the server doesn't verify ownership.
- **Never trust headers**: client-controllable headers like `X-Original-URL`, `Referer`, `X-Forwarded-Host` must not be the basis for access control.
- **Step skipping**: the server must verify that a later step followed the prior ones.

---

## 3. Authentication

> Core principle: authentication requires **enumeration prevention + brute-force prevention + token safety** together.

### 3.1 Username Enumeration

Uses **differences in responses** between valid and invalid usernames to discover real accounts.

| Lab | Distinguishing cue | Feature used |
|---|---|---|
| via different responses | Different message (`Invalid username` vs `Incorrect password`) | Intruder Sniper, compare Length |
| via subtly different responses | A **tiny difference** at the message end (period vs trailing space typo) | Grep - Extract to pull & sort the message |
| via response timing | **Response time** (valid username is slower due to long-password hash check) | Pitchfork + `X-Forwarded-For` + long password |
| via account lock | Only one username shows a **lock message** after 5 attempts | Cluster bomb + Null payload ×5 |

### 3.2 Brute-force & Protection Bypass

| Lab | Flaw | Key |
|---|---|---|
| Broken brute-force protection, IP block | **Success resets the failure counter** | Pitchfork: insert wiener success between carlos failures |
| Broken brute-force, multiple credentials per request (Expert) | One request accepts a password **array** | Send JSON `"password":["a","b",...]` in a single request |

### 3.3 2FA & Logic Flaws

| Lab | Flaw | Key |
|---|---|---|
| 2FA simple bypass | Logged-in state persists even if the code step is skipped | Type `/my-account` directly in the URL bar at the 2FA screen |
| Password reset broken logic | Emptying the reset token bypasses validation | Delete token value + set `username=carlos` |
| Password reset poisoning via middleware | Email link domain derived from `X-Forwarded-Host` | Spoof header to exploit server → steal token when victim clicks |

### 3.4 Cookie / Hash Related

| Lab | Flaw | Key |
|---|---|---|
| Brute-forcing a stay-logged-in cookie | Cookie = `base64(username:md5(password))` structure | Forge cookie via Payload processing (MD5→prefix→Base64) |
| Offline password cracking | Password hash **stored in a cookie** + comment XSS | Steal victim cookie via XSS → crack hash via search engine |

---

## 4. Concept Highlights

Concepts I looked into separately while doing the labs.

### 🔹 HTTP Methods (GET vs POST)
- **GET**: retrieves data. Params in the **URL first line after `?`**.
- **POST**: sends/changes data. Params in the **body (bottom)**.
- Many access control flaws are bypassed simply by swapping these.

### 🔹 HTTP Headers
- **Referer**: tells which page the request came from. Spoofable → must not be used for control.
- **X-Original-URL**: specifies the path to process. Some servers trust it → URL-block bypass.
- **X-Forwarded-For**: reports the user's original IP. Spoofable → IP-based block bypass.
- **X-Forwarded-Host**: how a proxy tells the back-end the original domain. Spoofable → email link manipulation (reset poisoning).
- **Common lesson**: all are **client-controllable**, so never use them as a basis for security decisions.

### 🔹 IDOR (Insecure Direct Object Reference)
- Horizontal privilege escalation by changing only the identifier (id) to reach another's resource.
- Making IDs unguessable (GUID) is **not a control** — IDs can leak through other screens.

### 🔹 Mass Assignment
- When client-supplied JSON is bound directly to a server object, unintended fields (e.g. `roleid`) also get set.
- **Fix**: use a DTO containing only the fields allowed to change.

### 🔹 MD5 Hash
- **One-way function**: password → hash works, but hash → password is **impossible (no decryption)**.
- **Same input always produces the same hash** → attack by hashing candidates and **comparing**.
- Common passwords have precomputed tables (rainbow tables), so they can even be **cracked via a search engine**.
- A 32-character hex string is likely MD5.

### 🔹 Online vs Offline Cracking
- **Online**: keep sending requests to the server to check. Subject to the server's rate limits.
- **Offline**: once you have the hash, compare candidates **on your own machine**. Independent of server limits.

### 🔹 XSS (Cross-Site Scripting)
- A flaw where unvalidated user input is output, causing **malicious script to run in another user's browser**.
- If `<script>alert(1)</script>` triggers a popup, it's vulnerable.
- Powerful when **chained** with other flaws, e.g. cookie theft (sending `document.cookie` to an attacker server).

### 🔹 exploit server (provided by PortSwigger)
- An "attacker role" server provided by the lab. No separate installation needed.
- Use the **Access log** to see requests/cookies sent by the victim (bot).
- The lab's simulated victim (carlos) acts as a bot that visits pages on its own → leaks its cookie.

### 🔹 2FA (Two-Factor Authentication)
- Password (step 1) + code (step 2) for layered protection.
- If the code is short digits (4-digit) and has **no attempt limit**, it's defeated by brute-force.

---

## 5. Developer Takeaways — How to Fix

"How to prevent it," tied to banking-system development experience.

| Vulnerability | Secure implementation |
|---|---|
| Judging privilege by cookie/parameter | Verify privilege from the **server session/DB** |
| Trusting client values as-is (roleid) | Use a **DTO** that only accepts allowed fields |
| IDOR | Scope queries to the session user, or **verify ownership server-side** |
| Checking privilege only on specific method/URL | Enforce on the function itself (e.g. `@PreAuthorize`) |
| Building link domain from the Host header | Use a **fixed domain** or validate against an allowlist |
| Different username/password error messages | Return an **identical message** on failure |
| Brute-force | Count failures per account regardless of success; proper lockout/delay |
| Predictable remember-me tokens | Issue **random, server-only tokens** and compare against DB |
| Storing passwords with MD5 | Use a **slow hash + salt** (e.g. bcrypt) |
| Storing sensitive data client-side (cookie) | Keep it server-side; expose only opaque tokens to the client |
| Including passwords in responses | **Never** put passwords in responses |

---

## Next Study Plan

- [ ] SQL injection
- [ ] SSRF (Server-Side Request Forgery)
- [ ] XXE injection
- [ ] OS command injection
- [ ] Path traversal
- [ ] JWT
- [ ] OAuth authentication
- [ ] XSS / CSRF (client-side)

**Goal**: Complete PortSwigger core topics → pass the free mock exam → earn **BSCP** → PentesterLab (code review) → **OSWE**

---

> ⚠️ All techniques in these notes were used only in the **authorized lab environment** of PortSwigger Web Security Academy.
> Testing other systems without authorization is illegal.
