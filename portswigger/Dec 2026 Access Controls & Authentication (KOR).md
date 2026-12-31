# PortSwigger Web Security Academy 학습 노트

> 외국계 은행 IT 개발 10년차 → 애플리케이션 보안(AppSec) 전환 준비
> 학습 도구: Burp Suite Community Edition
> 대상 주제: **Access Control** / **Authentication**

---

## 목차

1. [Burp Suite 핵심 기능 정리](#1-burp-suite-핵심-기능-정리)
2. [Access Control (접근제어)](#2-access-control-접근제어)
3. [Authentication (인증)](#3-authentication-인증)
4. [따로 공부한 개념 하이라이트](#4-따로-공부한-개념-하이라이트)
5. [개발자 관점 교훈 모음](#5-개발자-관점-교훈-모음)

---

## 1. Burp Suite 핵심 기능 정리

실습하며 실제로 사용한 기능 위주.

### Proxy
- 브라우저와 서버 사이의 요청/응답을 가로채고 확인하는 핵심 도구.
- **Intercept on/off**: 요청을 중간에 멈춰서 보거나 수정. 켜져 있으면 페이지가 멈춘 것처럼 보임.
- **HTTP history**: 오간 모든 요청의 기록. 여기서 원하는 요청을 골라 Repeater/Intruder로 보냄.
- **응답(Response) 가로채기**: `Proxy settings → Response interception rules`에서 설정.
  - 요청을 가로챈 뒤 우클릭 → **Do intercept → Response to this request** 로 그 요청의 응답만 잡을 수 있음.
  - `Or | Request | Was intercepted` 규칙을 켜면, 가로챈 요청의 응답을 자동으로 잡음.

### Repeater
- 요청 **하나**를 손으로 수정해 반복 전송하는 도구. 접근제어 랩의 주력.
- 요청 우클릭 → **Send to Repeater** (단축키 `Ctrl+R`).
- `GET` 파라미터는 **첫 줄 URL의 `?` 뒤**, `POST` 파라미터는 **맨 아래 본문**에 위치.
- Repeater는 브라우저가 아니므로 페이지 이동은 안 함. 응답(Response)만 확인.
  - 실제 화면으로 보려면: 응답 우클릭 → **Show response in browser** → URL 복사 → 브라우저에서 열기.

### Intruder
- 같은 요청을 **값만 바꿔 자동으로 여러 번** 보내는 도구. 인증 랩의 주력.
- 공격 자리는 `§...§` 로 표시. **Add §** / **Clear §** 로 지정.
- **공격 유형(Attack type)**
  - **Sniper**: 자리 1개. 한 목록을 그 자리에 하나씩 대입.
  - **Pitchfork**: 자리 2개. 두 목록을 **나란히 짝지어** 대입 (목록1-1 ↔ 목록2-1).
  - **Cluster bomb**: 자리 2개. 두 목록의 **모든 조합**을 대입.
    - ⚠️ Payload 1이 안쪽(빨리), Payload 2가 바깥(천천히) 루프.
- **Payload type**
  - **Simple list**: 문자열 목록.
  - **Numbers**: 숫자 범위(From/To/Step). `Min integer digits`로 자릿수 고정(예: 4 → `0001`).
  - **Null payloads**: 빈 값을 N번 생성. "같은 요청을 N번 반복"시킬 때 사용.
- **Payload processing**: 각 payload를 전송 전 자동 가공. 규칙을 **순서대로** 적용.
  - 예: `Hash: MD5` → `Add prefix: carlos:` → `Encode: Base64-encode`
- **Grep - Extract**: 응답에서 특정 영역(에러 메시지 등)을 뽑아 결과 표에 열로 표시.
- **Grep - Match**: 특정 문자열 포함 여부를 플래그로 표시.
- **Resource pool → Maximum concurrent requests**: 동시 전송 개수.
  - **1로 설정**하면 요청이 순서대로 나감. "연속 시도"가 중요한 랩(계정 잠금 등)에서 필수.
  - 새 공격마다 기본값으로 돌아가므로 매번 확인 필요.

### Decoder
- Base64/MD5 등 인코딩·디코딩. (최신 버전은 `Recipe → Add step` 방식)
- Base64 쿠키 디코딩, 문자열 해시 확인 등에 사용.

### Inspector
- 요청/응답의 쿠키·파라미터를 분석해서 보여주는 패널 (Base64 자동 디코딩 등).

### Community Edition 제약
- **Intruder throttle**: 요청마다 강제 대기(수백 ms~초). 대량 공격 시 매우 느림.
- **동시 요청 수 제한**, **결과 필터(Pro only)** 등 일부 기능 제한.
- 2FA 코드 brute-force(1만 개)처럼 대량 요청 랩은 Community로는 비현실적으로 느림 → 원리 이해로 대체 가능.

---

## 2. Access Control (접근제어)

> 핵심 원칙: **접근제어는 서버가, 모든 경로에서, 데이터를 다루기 전에 검사해야 한다.**

접근제어 취약점은 "같은 원칙이 깨진 서로 다른 방식"의 모음이다.

### 2.1 수평 vs 수직 권한 상승

| 종류 | 의미 | 은행 예시 |
|---|---|---|
| **수평적(horizontal)** | 같은 등급의 **다른 사용자**가 됨 | 고객 A가 고객 B의 계좌 조회 |
| **수직적(vertical)** | **더 높은 등급**이 됨 | 고객이 관리자 기능 사용 |

### 2.2 푼 랩 정리

| 랩 | 깨진 지점 | 사용 기법 |
|---|---|---|
| Unprotected admin functionality | 관리자 페이지에 접근 통제 없음 | 주소창 `/admin` 직접 접근 |
| User role controlled by request parameter | 권한을 **쿠키**(`Admin=false`)에 저장 | 응답의 Set-Cookie를 `true`로 수정 |
| User role can be modified in user profile | 클라이언트가 보낸 `roleid`를 그대로 저장 | Repeater로 `{"roleid":2}` 주입 (Mass Assignment) |
| User ID controlled by request parameter | 요청자가 본인인지 미검증 (IDOR) | `id=wiener` → `id=carlos` |
| …with unpredictable user IDs (GUID) | ID를 추측 불가로 만든 것으로 통제 대신함 | 블로그 글에서 carlos의 GUID 수집 후 사용 |
| …with data leakage in redirect | 302 리다이렉트인데 **본문에 데이터 유출** | Repeater에서 302 응답 본문 확인 |
| …with password disclosure | 비밀번호가 masked input에 평문으로 prefill | 응답에서 `value=` 확인 |
| URL-based access control can be circumvented | 앞단 URL 차단만 믿음 | `X-Original-URL: /admin` 헤더 주입 |
| Method-based access control can be circumvented | **특정 메서드에만** 권한 검사 | `POST` → `GET`으로 메서드 변경 |
| Referer-based access control | 위조 가능한 **Referer 헤더**로 통제 | Referer를 `/admin`으로 유지하며 요청 |

### 2.3 핵심 패턴

- **IDOR (Insecure Direct Object Reference)**: 요청의 ID만 바꿔 남의 리소스 접근. 서버가 소유권을 검증하지 않을 때 발생.
- **헤더 신뢰 금지**: `X-Original-URL`, `Referer`, `X-Forwarded-Host` 등 클라이언트가 조작 가능한 헤더를 통제 근거로 쓰면 안 됨.
- **단계 건너뛰기**: 다음 단계가 앞 단계를 거쳤는지 서버가 확인해야 함.

---

## 3. Authentication (인증)

> 핵심 원칙: 인증은 **열거(enumeration) 방지 + 무차별 대입(brute-force) 방지 + 토큰 안전성**이 함께 가야 한다.

### 3.1 Username enumeration (사용자 열거)

존재하는 아이디와 없는 아이디의 **응답 차이**를 이용해 유효한 계정을 알아냄.

| 랩 | 구분 단서 | 사용 기능 |
|---|---|---|
| via different responses | 메시지가 다름 (`Invalid username` vs `Incorrect password`) | Intruder Sniper, Length 비교 |
| via subtly different responses | 메시지 끝의 **미세한 차이** (마침표 vs 공백 오타) | Grep - Extract로 메시지 추출·정렬 |
| via response timing | **응답 시간** (유효 아이디는 긴 비번 해시 대조로 느려짐) | Pitchfork + `X-Forwarded-For` + 긴 비번 |
| via account lock | 특정 아이디만 5회 후 **잠금 메시지** | Cluster bomb + Null payload 5개 |

### 3.2 Brute-force 및 보호 우회

| 랩 | 결함 | 핵심 |
|---|---|---|
| Broken brute-force protection, IP block | 로그인 **성공 시 실패 카운터 리셋** | Pitchfork로 carlos 실패 사이에 wiener 성공 끼워넣기 |
| Broken brute-force, multiple credentials per request (Expert) | 요청 하나에 비밀번호 **배열** 허용 | JSON `"password":["a","b",...]` 한 번에 전송 |

### 3.3 2FA 및 로직 결함

| 랩 | 결함 | 핵심 |
|---|---|---|
| 2FA simple bypass | 코드 검증 단계를 건너뛰어도 로그인 상태 유지 | 2FA 화면에서 주소창에 `/my-account` 직접 입력 |
| Password reset broken logic | 재설정 토큰을 비우면 검증 우회 | 토큰 값 삭제 + `username=carlos` |
| Password reset poisoning via middleware | 메일 링크 도메인을 `X-Forwarded-Host`로 결정 | 헤더를 exploit server로 조작 → 피해자 클릭 시 토큰 탈취 |

### 3.4 쿠키/해시 관련

| 랩 | 결함 | 핵심 |
|---|---|---|
| Brute-forcing a stay-logged-in cookie | 쿠키 = `base64(username:md5(password))` 구조 | Payload processing(MD5→prefix→Base64)으로 쿠키 위조 |
| Offline password cracking | 비밀번호 해시를 **쿠키에 저장** + 댓글 XSS | XSS로 피해자 쿠키 탈취 → 해시를 검색엔진으로 크래킹 |

---

## 4. 따로 공부한 개념 하이라이트

실습 중 별도로 질문하고 정리한 개념들.

### 🔹 HTTP 메서드 (GET vs POST)
- **GET**: 정보 조회. 파라미터가 **URL 첫 줄 `?` 뒤**에 위치.
- **POST**: 정보 전송/변경. 파라미터가 **본문(맨 아래)**에 위치.
- 많은 접근제어 결함이 이 둘을 바꾸는 것만으로 우회됨.

### 🔹 HTTP 헤더
- **Referer**: 요청을 어느 페이지에서 보냈는지 알려줌. 위조 가능 → 통제 근거로 쓰면 안 됨.
- **X-Original-URL**: 실제 처리할 경로를 지정. 일부 서버가 이를 신뢰 → URL 차단 우회.
- **X-Forwarded-For**: 사용자의 원래 IP를 알려줌. 위조 가능 → IP 기반 차단 우회.
- **X-Forwarded-Host**: 프록시가 원본 도메인을 뒤쪽 서버에 알려주는 헤더. 위조 가능 → 메일 링크 도메인 조작(reset poisoning).
- **공통 교훈**: 이들은 모두 **클라이언트가 조작 가능**하므로 보안 판단 근거로 쓰면 안 됨.

### 🔹 IDOR (Insecure Direct Object Reference)
- 요청의 식별자(id)만 바꿔 남의 리소스에 접근하는 수평 권한 상승.
- ID를 추측 불가(GUID)로 만드는 것은 **통제가 아님** — ID는 다른 화면에서 새어나갈 수 있음.

### 🔹 Mass Assignment
- 클라이언트가 보낸 JSON을 서버 객체에 그대로 바인딩할 때, 허용하지 않은 필드(`roleid` 등)까지 설정되는 결함.
- **대응**: 변경 허용 필드만 담은 DTO로 받기.

### 🔹 MD5 해시
- **단방향 함수**: 비밀번호 → 해시는 되지만, 해시 → 비밀번호는 **불가능(복호화 안 됨)**.
- **같은 입력은 항상 같은 해시** → 후보를 해시해서 **대조**하는 방식으로 공격.
- 흔한 비밀번호는 미리 계산된 대응표(rainbow table)가 있어 **검색엔진으로도 크래킹** 가능.
- 32자리 16진수면 MD5일 가능성이 높음.

### 🔹 Online vs Offline 크래킹
- **Online**: 서버에 요청을 계속 보내 확인. 서버의 횟수 제한에 걸림.
- **Offline**: 해시를 손에 넣은 뒤 **내 컴퓨터에서** 후보 대조. 서버 제한과 무관.

### 🔹 XSS (Cross-Site Scripting)
- 사용자 입력을 검증 없이 출력해, **다른 사용자의 브라우저에서 악성 스크립트가 실행**되는 취약점.
- `<script>alert(1)</script>`로 팝업이 뜨면 취약.
- 쿠키 탈취(`document.cookie`를 공격자 서버로 전송) 등 **다른 취약점과 연결(chaining)** 시 강력.

### 🔹 exploit server (PortSwigger 제공)
- 랩이 제공하는 "공격자 역할" 서버. 별도 설치 불필요.
- **Access log**로 피해자(봇)가 보낸 요청/쿠키 확인.
- 랩의 가상 피해자(carlos)는 봇으로 동작하여 스스로 페이지를 방문 → 쿠키를 흘림.

### 🔹 2FA (Two-Factor Authentication)
- 비밀번호(1단계) + 코드(2단계)로 이중 보호.
- 코드가 짧은 숫자(4자리)이고 **시도 제한이 없으면** brute-force로 무력화됨.

---

## 5. 개발자 관점 교훈 모음

은행 시스템 개발 경험과 연결해 정리한 "어떻게 막을 것인가".

| 취약점 | 안전한 구현 |
|---|---|
| 쿠키/파라미터로 권한 판단 | 권한은 **서버 세션/DB**에서 검증 |
| 클라이언트 값 그대로 신뢰 (roleid) | 변경 허용 필드만 받는 **DTO** 사용 |
| IDOR | 조회 대상을 세션 사용자로 한정하거나 **소유권 서버 검증** |
| 특정 메서드/URL에만 권한 검사 | 기능 자체에 검사 (예: `@PreAuthorize`) |
| Host 헤더로 링크 도메인 생성 | **고정 도메인** 사용 또는 allowlist 대조 |
| username/password 응답 차이 | 실패 시 **동일한 메시지** 반환 |
| brute-force | 계정별·성공 무관하게 실패 카운트, 적절한 잠금/지연 |
| 예측 가능한 remember-me 토큰 | 서버만 아는 **랜덤 토큰** 발급 후 DB 대조 |
| 비밀번호를 MD5로 저장 | **bcrypt 등 느린 해시 + salt** 사용 |
| 민감정보를 클라이언트(쿠키)에 저장 | 서버에 보관, 클라이언트에는 불투명 토큰만 |
| 비밀번호를 응답에 포함 | 비밀번호는 **절대 응답에 넣지 않음** |

---

## 다음 학습 계획

- [ ] SQL injection
- [ ] SSRF (Server-Side Request Forgery)
- [ ] XXE injection
- [ ] OS command injection
- [ ] Path traversal
- [ ] JWT
- [ ] OAuth authentication
- [ ] XSS / CSRF (클라이언트사이드)

**목표**: PortSwigger 핵심 주제 완주 → 무료 모의시험 통과 → **BSCP** 취득 → PentesterLab(코드 리뷰) → **OSWE**

---

> ⚠️ 본 노트의 모든 기법은 PortSwigger Web Security Academy의 **허가된 실습 환경**에서만 사용함.
> 허가 없이 타 시스템에 테스트하는 것은 불법임.
