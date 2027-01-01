# PortSwigger — SSRF Study Notes

> Transitioning from 10 years of IT development at a foreign bank → Application Security (AppSec)
> Tool: Burp Suite Community Edition
> Topic: **SSRF (Server-Side Request Forgery)**

---

## 1. SSRF Overview

**Server-Side Request Forgery** = making the server send requests on the attacker's behalf. When a web app sends requests to a user-supplied URL, manipulating that URL makes the **server access places it normally can't reach (internal network, itself)**.

```
Normal: server checks stock at http://stock.example.com/check
Attack: stockApi=http://localhost/admin
   → server accesses its own admin page
```

**Why it's powerful**: the server can reach places the attacker **can't reach directly**.
- Internal-only systems (`localhost`, `192.168.x.x`) are inaccessible externally but reachable by the server
- Bypasses access control that "trusts internal requests" by going through the server

> Analogy: an outsider (attacker) can't enter the internal vault, but asks an employee (the server) to fetch from it.

---

## 2. Attacks per Lab

| Lab | Defense | Bypass/technique |
|---|---|---|
| Basic SSRF against local server | none | `stockApi=http://localhost/admin` |
| Basic SSRF against another back-end | internal IP unknown | Intruder scan `192.168.0.1~255` |
| Blind SSRF with OOB detection | result not visible | **Collaborator** (Referer header) |
| Blacklist filter bypass | blocks `127.0.0.1`/`admin` | IP shorthand `127.1` + double-encode `%2561` |
| Open redirection bypass | whitelist | via an allowed server's **open redirect** |
| Whitelist filter bypass | host whitelist | URL parsing confusion `@`, `#` |
| Shellshock exploitation | result not visible | **Collaborator** + Shellshock |

### 2.1 Basic SSRF against local server
Access the server itself (`localhost`). Direct `/admin` is blocked, but a request from the server to itself passes as an "internal request."
```
stockApi=http://localhost/admin
stockApi=http://localhost/admin/delete?username=carlos
```
> **Principle**: your `localhost` is your PC, but the **server's `localhost` is the server itself**. `/admin` trusts internal requests, so it passes when routed through the server.

### 2.2 Basic SSRF against another back-end
Access a **different server** on the internal network. IP unknown, so scan.
```
stockApi=http://192.168.0.§1§:8080/admin   ← put 1~255 in §1§ (Intruder Numbers)
```
- Most IPs fail/404; only the admin server gives a different response (200) → identify by Length/Status
- `/24` = first 24 bits fixed, last 8 bits (0~255) free = 256 addresses

### 2.3 Blacklist filter bypass
Blocks `127.0.0.1` and the word `admin`.
```
127.0.0.1  →  127.1           (IP shorthand: system restores to 127.0.0.1)
admin      →  %2561dmin       (double-encode 'a': %61→%2561)
```
Final:
```
stockApi=http://127.1/%2561dmin/delete?username=carlos
```
> IPs have many forms: `127.0.0.1 = 127.1 = 2130706433 (dec) = 0x7f000001 (hex)`

### 2.4 Open redirection bypass
Whitelist blocks direct internal URLs. Go **via an allowed server's open redirect** instead.
```
stockApi=http://stock.weliketoshop.net/product/nextProduct?path=http://192.168.0.12:8080/admin
         └──── allowed URL (passes) ────┘└─ open redirect ─┘└─── redirect target ───┘
```
- Server: "going to the allowed stock server" → passes
- Stock server: redirects via `path` → server follows it to the internal admin server
- **Open redirect**: a vuln where a site redirects to a user-supplied URL without validation

### 2.5 Whitelist filter bypass (URL parsing confusion)
Host must be in the whitelist (`stock.weliketoshop.net`).
```
stockApi=http://localhost:80%2523@stock.weliketoshop.net/admin/delete?username=carlos
```
- **`@`**: for passing the whitelist. `@` before=credentials, after=host. The filter reads the part after `@` (`stock...`) as the host → allows.
- **`#` (`%2523`)**: for calling localhost. On actual connection, the part before `#` (`localhost`) is read as the host.
- **Common principle**: the filter's URL interpretation ≠ the actual connection's URL interpretation.

> Full URL structure: `http://user:password@host:port/path#fragment`
> Key weapons for whitelist bypass: `@`, `#`, `?` — confuse host determination.
> Exact byte-level behavior depends on the server's URL parser (edge case) → understand the concept + trial and error.

---

## 3. Concept Highlights

### 🔹 localhost / 127.0.0.1
Points to "itself." It's **relative to the speaker**, so when the server says `localhost`, it means the server itself. Thus server-internal resources unreachable externally become reachable via the server.

### 🔹 CIDR notation (`/24`)
`192.168.0.0/24` = first 24 bits fixed + last 8 bits free = `192.168.0.0`~`192.168.0.255` (256).
- Address count = 2^(32 − prefix). `/24`=256, `/16`=65,536.
- When scanning, vary only the last octet (1~255).

### 🔹 IP shorthand/alternate forms
`127.0.0.1` can be written many ways → blacklist bypass.
- `127.1` (shorthand), `2130706433` (decimal), `0x7f000001` (hex), `017700000001` (octal)

### 🔹 Open Redirection
A vuln where a site redirects to a user-supplied URL without validation. Alone it's for phishing, but **chained with SSRF** it becomes a relay to bypass whitelists. (Vulnerability chaining)

### 🔹 URL Parsing Confusion
The gap where the filter and the actual request library **judge the same URL's host differently**.
- `@`: treats before as credentials, after as host (or vice versa)
- `#`: cuts off what follows as a fragment
- Double encoding makes the check-time and connect-time interpretations differ

### 🔹 Double encoding & decode timing (review)
Encoding count = server's decode count. Align the timing so it's "hidden at check time, revealed at use time." (Same principle as Path traversal `%252f`, here `%2561`/`%2523`)

---

## 4. OOB / Burp Collaborator (SSRF context)

### Why OOB appears in SSRF
**Blind SSRF** = the server sends the request but **the result isn't in the response**. You can't read the admin page like in earlier labs.

| | Regular SSRF | Blind SSRF |
|---|---|---|
| Server sends request | ✅ | ✅ |
| Result visible in response | ✅ | ❌ |
| Confirmation | response content | **OOB (external signal)** |

### How to confirm with Collaborator
```
Set Referer (or a parameter) to a Collaborator domain
→ server sends a request (DNS/HTTP) to that domain
→ the request arrives at Collaborator → confirms "the server really requested my URL"
```

### Shellshock lab (advanced)
Chains Blind SSRF with a **Shellshock vuln** (command execution via a Bash environment variable) to run a command on the internal server and receive the result via Collaborator. The Shellshock payload goes in the User-Agent header.

### ⚠️ Community Edition limitation
- Collaborator is **Burp Suite Professional only.** Not in Community.
- Free alternative: Interactsh (projectdiscovery), etc. But the lab's "Solved" check is Collaborator-based, so the banner may not light up.
- **During BSCP exam**: Burp Pro is provided free → Collaborator available.
- → On Community, **substitute with conceptual understanding** and later batch the OOB labs with a Pro trial.

---

## 5. Developer Takeaways

| Weak defense | Why it breaks | Secure implementation |
|---|---|---|
| Server requests a user URL without validation | root cause of SSRF | Restrict URLs via an **allowlist** (allowed domains only) |
| "It came from inside, so trust it" | internal request spoofed via the server | Properly **authenticate/authorize** internal requests too |
| Blacklist (block 127.0.0.1 etc.) | bypassed via IP shorthand/radix/encoding | Use allowlist instead |
| String check of host "start" | parsing confusion via `@`, `#` | **Fully parse the URL and validate the host component** |
| Allowed server has an open redirect | abused as a relay | Validate redirects; don't follow redirects |

> **Core principles**:
> 1. User-input URLs: **allowlist + validate after full parsing**. Partial string checks always get bypassed.
> 2. Access control by **"is the request authorized"**, not "does it come from inside."
> 3. Blacklists get bypassed (same lesson as SQLi & Path traversal).

---

## SSRF Progress

- [x] Basic SSRF against the local server
- [x] Basic SSRF against another back-end system
- [x] SSRF with blacklist-based input filter bypass
- [x] SSRF with filter bypass via open redirection
- [x] SSRF with whitelist-based input filter bypass
- [ ] Blind SSRF with out-of-band detection (conceptual, needs Collaborator)
- [ ] Blind SSRF with Shellshock exploitation (conceptual, needs Collaborator)

**Next topics**: XSS → XXE → JWT

---

## OOB (Collaborator) Labs — Pending (batch later with Pro trial)

- [ ] Blind SQL injection with out-of-band interaction
- [ ] Blind SQL injection with out-of-band data exfiltration
- [ ] Blind OS command injection with out-of-band interaction
- [ ] Blind OS command injection with out-of-band data exfiltration
- [ ] Blind SSRF with out-of-band detection
- [ ] Blind SSRF with Shellshock exploitation

---

> ⚠️ All techniques in these notes were used only in the **authorized lab environment** of PortSwigger Web Security Academy.
> Testing other systems without authorization is illegal.
