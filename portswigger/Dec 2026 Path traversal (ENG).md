# PortSwigger — Path Traversal Study Notes

> Transitioning from 10 years of IT development at a foreign bank → Application Security (AppSec)
> Tool: Burp Suite Community Edition
> Topic: **Path Traversal (Directory Traversal)**

---

## 1. Path Traversal Overview

When user input is **used directly in a file path**, an attacker can use `../` (move up a directory) to climb the path and read server files that should be inaccessible.

```
Normal:  /image?filename=cat.jpg      → /var/www/images/cat.jpg
Attack:  /image?filename=../../../etc/passwd
                                      → /var/www/images/../../../etc/passwd
                                      → /etc/passwd is read
```

- `../` = move up one directory
- `/etc/passwd` = Linux user list file. The classic target to prove "read success"
- For Windows targets, use `..\` and `C:\windows\win.ini`, etc.

---

## 2. Defenses & Bypasses per Lab

The key is **"a different bypass for each defense."** Every bypass exploits the gap where "the validator" and "the code that actually uses the file" interpret the input **differently**.

| Lab | Server's defense | Bypass payload |
|---|---|---|
| simple case | none | `../../../etc/passwd` |
| stripped non-recursively | strips `../` **once** | `....//....//....//etc/passwd` |
| superfluous URL-decode | blocks `../` + **extra URL-decode** | `..%252f..%252f..%252fetc/passwd` |
| validation of start | path must **start with a specific folder** | `/var/www/images/../../../etc/passwd` |
| validation of file extension (null byte) | must **end with `.png`** | `../../../etc/passwd%00.png` |

### 2.1 Simple case
No defense. Succeeds with the basic payload.
```
filename=../../../etc/passwd
```
> Adjust the number of `../` to the folder depth. Extra ones are harmless since it stops at root.

### 2.2 Stripped non-recursively (strips `../` once)
Server finds and removes `../` **only once** (non-recursive).
```
....//  →  server removes the inner ../  →  ../  (created instead!)
```
```
filename=....//....//....//etc/passwd
```
> Wouldn't work if stripping were recursive (repeated). Exploits the "strip once" flaw.

### 2.3 Superfluous URL-decode (double encoding)
Server blocks `../`, then performs an **extra URL-decode** on the input.
```
input:  ..%252f..        (passes the block check — no visible ../)
 ↓ 1st decode: %25 → %
       ..%2f..
 ↓ 2nd decode: %2f → /
       ../..             (../ completed!)
```
```
filename=..%252f..%252f..%252fetc/passwd
```
> **Why encode only `%`?** URL decoding is triggered by `%`. Hiding only `%` as `%25` delays the decode by one step, so `/` is restored only on the 2nd decode. (Encoding the `2f` of `%2f` too also works but is excessive.)

### 2.4 Validation of start
Server checks that the path **starts with** `/var/www/images/`.
```
/var/www/images/../../../etc/passwd
       │ check: "starts correctly" → passes
       │ filesystem: actually processes ../
       ▼  /var/www/images/ → /var/www/ → /var/ → / → /etc/passwd
```
> The check looks only at the **start string**, while the filesystem processes the `../` in the middle.
> The base path (`/var/www/images/`) is found in practice via **error messages** or guessing common defaults.

### 2.5 Null byte bypass (extension check)
Server checks that it **ends with `.png`**.
```
../../../etc/passwd%00.png
                   │   └─ decoy for the extension check (the check sees this)
                   └─ %00 (null byte) terminates the string (file open stops here)
```
```
filename=../../../etc/passwd%00.png
```
> `%00` = null byte = string terminator character.
> The **extension check** sees the trailing `.png` and passes; the **file open** stops at `%00` and opens only `/etc/passwd`.
> Mostly works on old PHP/C-based systems. Modern languages often filter null bytes.

---

## 3. Concept Highlights

### 🔹 Recursive vs non-recursive stripping
- **Non-recursive**: strips `../` once → `....//` bypass works
- **Recursive**: strips repeatedly until none remain → `....//` bypass fails
- This lab is breakable because it "strips once."

### 🔹 Double URL encoding & decode timing
- Decoding is triggered by `%`.
- Wrapping just `%` as `%25` "delays the decode by one step."
- If the server decodes N times, the payload must be N-layers encoded to be restored (trace in reverse).

### 🔹 Validator vs actual processing (common principle)
The core pattern of path traversal bypasses:
- **validation of start**: check (start string) ≠ filesystem (`../` processing)
- **null byte**: check (whole `.png`) ≠ file open (cut at `%00`)
- Exploit the gap where two logics interpret the same input differently.

### 🔹 Finding the base path (in practice)
Labs give the path, but in practice:
1. Path leaked in error messages (most common)
2. Guessing common defaults (`/var/www/html/`, `C:\inetpub\wwwroot\`)
3. Discovery via other vulns (directory listing, etc.)

---

## 4. Developer Takeaways

| Weak defense | Why it breaks | Secure implementation |
|---|---|---|
| Strip `../` once | regenerated via `....//` | — |
| Blacklist `../` | bypassed via encoding | — |
| Check only start of path | middle `../` unprocessed | — |
| Check only extension | bypassed via null byte | — |
| Verbose errors | leaks the base path | generic message only; details in logs |

**Root defenses**:
1. **Canonicalize then validate** — resolve all `../` to get the **final path**, then check it's inside the allowed directory (`startsWith`). (Java: `getCanonicalPath()`)
2. **Don't use user input directly in file paths** — map via an internal **ID** (e.g. `id=3` → server decides the real filename)
3. Reject special characters like null bytes

> **Core principle**: "**canonicalize then check**," not "check then use." Blacklists/partial checks will always be bypassed. (Same lesson as SQLi's "blacklists get bypassed.")

---

## Path Traversal Progress

- [x] Simple case
- [x] Traversal sequences stripped non-recursively
- [x] Traversal sequences stripped with superfluous URL-decode
- [x] Validation of start of path
- [x] Validation of file extension with null byte bypass

**Next topics**: OS command injection → SSRF → XSS → XXE → JWT

---

> ⚠️ All techniques in these notes were used only in the **authorized lab environment** of PortSwigger Web Security Academy.
> Testing other systems without authorization is illegal.
