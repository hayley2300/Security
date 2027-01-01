# PortSwigger — SSRF 학습 노트

> 외국계 은행 IT 개발 10년차 → 애플리케이션 보안(AppSec) 전환 준비
> 학습 도구: Burp Suite Community Edition
> 대상 주제: **SSRF (Server-Side Request Forgery)**

---

## 1. SSRF 개요

**Server-Side Request Forgery(서버 측 요청 위조)** = 서버가 공격자 대신 요청을 보내게 만드는 공격. 웹앱이 사용자가 준 URL로 요청을 보내는 기능이 있을 때, 그 URL을 조작해 **서버가 원래 못 가는 곳(내부망, 자기 자신)에 대신 접근**하게 한다.

```
정상: 서버가 http://stock.example.com/check 로 재고 조회
공격: stockApi=http://localhost/admin
   → 서버가 자기 자신의 관리자 페이지에 접근
```

**왜 강력한가**: 서버는 공격자가 **직접 못 가는 곳**에 접근 가능.
- 내부 전용 시스템(`localhost`, `192.168.x.x`)은 외부에서 직접 접근 불가하지만 서버는 가능
- "내부에서 온 요청은 신뢰"하는 접근제어를 서버를 통해 우회

> 비유: 외부인(공격자)은 내부 금고실에 못 들어가지만, 내부 직원(서버)에게 심부름을 시켜 가져오게 한다.

---

## 2. 랩별 공격 정리

| 랩 | 방어 | 우회/기법 |
|---|---|---|
| Basic SSRF against local server | 없음 | `stockApi=http://localhost/admin` |
| Basic SSRF against another back-end | 내부 IP 모름 | Intruder로 `192.168.0.1~255` 스캔 |
| Blind SSRF with OOB detection | 결과 안 보임 | **Collaborator** (Referer 헤더) |
| Blacklist filter bypass | `127.0.0.1`/`admin` 차단 | IP 축약 `127.1` + 이중 인코딩 `%2561` |
| Open redirection bypass | 화이트리스트 | 허용 서버의 **오픈 리다이렉트** 경유 |
| Whitelist filter bypass | 호스트 화이트리스트 | URL 파싱 혼동 `@`, `#` |
| Shellshock exploitation | 결과 안 보임 | **Collaborator** + Shellshock |

### 2.1 Basic SSRF against local server
서버 자기 자신(`localhost`)에 접근. 앞 랩에서 직접 `/admin`은 차단되지만, 서버가 자기 자신에게 요청하면 "내부 요청"으로 통과됨.
```
stockApi=http://localhost/admin
stockApi=http://localhost/admin/delete?username=carlos
```
> **원리**: 당신의 `localhost`는 당신 PC지만, **서버의 `localhost`는 서버 자신**. `/admin`이 "내부 요청은 신뢰"하는 허점 때문에 서버 경유 시 통과.

### 2.2 Basic SSRF against another back-end
내부망의 **다른 서버**에 접근. IP를 모르므로 스캔.
```
stockApi=http://192.168.0.§1§:8080/admin   ← §1§에 1~255 대입 (Intruder Numbers)
```
- 대부분 IP는 연결 실패/404, 관리 서버만 다른 응답(200) → Length/Status로 식별
- `/24` = 앞 24비트 고정, 뒤 8비트(0~255) 자유 = 256개 주소

### 2.3 Blacklist filter bypass
`127.0.0.1`과 `admin` 단어를 차단.
```
127.0.0.1  →  127.1           (IP 축약: 시스템이 127.0.0.1로 복원)
admin      →  %2561dmin       (a를 이중 인코딩: %61→%2561)
```
최종:
```
stockApi=http://127.1/%2561dmin/delete?username=carlos
```
> IP 표현은 여러 가지: `127.0.0.1 = 127.1 = 2130706433(10진) = 0x7f000001(16진)`

### 2.4 Open redirection bypass
화이트리스트라 내부 주소 직접 입력 불가. 대신 **허용된 서버의 오픈 리다이렉트**를 경유.
```
stockApi=http://stock.weliketoshop.net/product/nextProduct?path=http://192.168.0.12:8080/admin
         └──── 허용 주소(필터 통과) ────┘└─ 오픈 리다이렉트 ─┘└── 리다이렉트 목적지 ──┘
```
- 서버: "허용된 stock 서버로 가네" → 통과
- stock 서버: `path`로 리다이렉트 → 서버가 따라가서 내부 관리 서버 도달
- **오픈 리다이렉트**: 사이트가 사용자가 준 주소로 검증 없이 이동시켜주는 취약점

### 2.5 Whitelist filter bypass (URL 파싱 혼동)
호스트가 허용 목록(`stock.weliketoshop.net`)에 있어야만 통과.
```
stockApi=http://localhost:80%2523@stock.weliketoshop.net/admin/delete?username=carlos
```
- **`@`**: 화이트리스트 통과용. `@` 앞=인증정보, 뒤=호스트. 필터는 `@` 뒤(`stock...`)를 호스트로 봐서 허용.
- **`#`(`%2523`)**: localhost 호출용. 실제 연결 시 `#` 앞(`localhost`)을 호스트로 인식.
- **공통 원리**: 필터의 URL 해석 ≠ 실제 연결의 URL 해석.

> URL 완전 구조: `http://user:password@host:port/path#fragment`
> 화이트리스트 우회의 핵심 무기: `@`, `#`, `?` — 호스트 판단을 헷갈리게 함.
> 정확한 바이트별 동작은 서버 URL 파서 구현에 의존(엣지 케이스) → 개념 이해 + 시행착오.

---

## 3. 따로 공부한 개념 하이라이트

### 🔹 localhost / 127.0.0.1
"자기 자신"을 가리킴. **말하는 주체 기준**이라, 서버가 `localhost`라고 하면 서버 자신. 그래서 외부에선 못 가는 서버 내부 자원에 서버 경유로 접근 가능.

### 🔹 CIDR 표기 (`/24`)
`192.168.0.0/24` = 앞 24비트 고정 + 뒤 8비트 자유 = `192.168.0.0`~`192.168.0.255` (256개).
- 주소 개수 = 2^(32 − prefix). `/24`=256, `/16`=65,536.
- 스캔 시 마지막 옥텟(1~255)만 대입.

### 🔹 IP 축약/대체 표현
`127.0.0.1`을 여러 형태로 표현 가능 → 블랙리스트 우회.
- `127.1` (축약), `2130706433` (10진), `0x7f000001` (16진), `017700000001` (8진)

### 🔹 오픈 리다이렉트 (Open Redirection)
사이트가 사용자 입력 주소로 검증 없이 이동시키는 취약점. 단독으론 피싱에 쓰이지만, **SSRF와 엮으면** 화이트리스트를 우회하는 경유지가 됨. (취약점 체이닝)

### 🔹 URL 파싱 혼동 (URL Parsing Confusion)
필터와 실제 요청 라이브러리가 **같은 URL의 호스트를 다르게 판단**하는 틈.
- `@`: 앞을 인증정보로, 뒤를 호스트로 (또는 그 반대로 혼동)
- `#`: 뒤를 프래그먼트로 잘라냄
- 이중 인코딩으로 검사 시점과 연결 시점의 해석을 다르게 만듦

### 🔹 이중 인코딩과 디코딩 타이밍 (복습)
인코딩 횟수 = 서버의 디코딩 횟수. "검사 시점엔 가려지고, 사용 시점엔 드러나게" 타이밍을 맞춤. (Path traversal `%252f`, 여기 `%2561`·`%2523`와 동일 원리)

---

## 4. OOB / Burp Collaborator (SSRF 맥락)

### 왜 SSRF에 OOB가 나오나
**Blind SSRF** = 서버가 요청은 보내지만 **결과가 응답에 안 보이는** 경우. 앞 랩들처럼 관리 페이지를 읽을 수 없음.

| | 일반 SSRF | Blind SSRF |
|---|---|---|
| 서버가 요청 보냄 | ✅ | ✅ |
| 결과가 응답에 보임 | ✅ | ❌ |
| 확인 방법 | 응답 내용 | **OOB (외부 신호)** |

### Collaborator로 확인하는 법
```
Referer(또는 파라미터)를 Collaborator 주소로 설정
→ 서버가 그 주소로 요청(DNS/HTTP)을 보냄
→ Collaborator에 요청 도착 → "서버가 내 URL로 진짜 요청했다" 확인
```

### Shellshock 랩 (심화)
Blind SSRF + **Shellshock 취약점**(Bash 환경변수를 통한 명령 실행)을 엮어, 내부 서버에서 명령을 실행하고 결과를 Collaborator로 받음. User-Agent 헤더에 Shellshock 페이로드를 넣는 형태.

### ⚠️ Community Edition 제약
- Collaborator는 **Burp Suite Professional 전용.** Community엔 없음.
- 무료 대안: Interactsh(projectdiscovery) 등. 단 랩 "Solved" 판정은 Collaborator 기준이라 배너가 안 켜질 수 있음.
- **BSCP 시험 시**: Burp Pro 무료 제공 → Collaborator 사용 가능.
- → Community에선 **개념 이해로 대체**하고, 나중에 Pro 체험판으로 OOB 랩 몰아서 실습 권장.

---

## 5. 개발자 관점 교훈

| 취약한 방어 | 왜 뚫리나 | 안전한 구현 |
|---|---|---|
| 사용자 URL로 서버가 검증 없이 요청 | SSRF 근본 원인 | URL을 **allowlist**로 제한 (허용 도메인만) |
| "내부에서 왔으니 신뢰" | 서버 경유로 내부 요청 위장 | 내부 요청도 **제대로 인증/인가** |
| 블랙리스트(127.0.0.1 등 차단) | IP 축약·진법·인코딩으로 우회 | 블랙리스트 대신 allowlist |
| 문자열로 호스트 "시작" 검사 | `@`, `#`로 파싱 혼동 | URL **완전 파싱 후 host 컴포넌트** 검증 |
| 허용 서버에 오픈 리다이렉트 존재 | 경유지로 악용 | 리다이렉트도 검증, 리다이렉트 **따라가지 않기** |

> **핵심 원칙**:
> 1. 사용자 입력 URL은 **allowlist + 완전 파싱 후 검증**. 문자열 부분 검사는 반드시 우회됨.
> 2. "출처가 내부냐"가 아니라 **"요청이 인가됐나"**로 접근제어.
> 3. 블랙리스트는 우회된다 (SQLi·Path traversal과 동일한 교훈).

---

## SSRF 진행 현황

- [x] Basic SSRF against the local server
- [x] Basic SSRF against another back-end system
- [x] SSRF with blacklist-based input filter bypass
- [x] SSRF with filter bypass via open redirection
- [x] SSRF with whitelist-based input filter bypass
- [ ] Blind SSRF with out-of-band detection (개념 이해, Collaborator 필요)
- [ ] Blind SSRF with Shellshock exploitation (개념 이해, Collaborator 필요)

**다음 주제**: XSS → XXE → JWT

---

## OOB(Collaborator) 실습 대기 목록 (나중에 Pro 체험판으로 일괄)

- [ ] Blind SQL injection with out-of-band interaction
- [ ] Blind SQL injection with out-of-band data exfiltration
- [ ] Blind OS command injection with out-of-band interaction
- [ ] Blind OS command injection with out-of-band data exfiltration
- [ ] Blind SSRF with out-of-band detection
- [ ] Blind SSRF with Shellshock exploitation

---

> ⚠️ 본 노트의 모든 기법은 PortSwigger Web Security Academy의 **허가된 실습 환경**에서만 사용함.
> 허가 없이 타 시스템에 테스트하는 것은 불법임.
