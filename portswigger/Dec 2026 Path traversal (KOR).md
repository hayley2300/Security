# PortSwigger — Path Traversal 학습 노트

> 외국계 은행 IT 개발 10년차 → 애플리케이션 보안(AppSec) 전환 준비
> 학습 도구: Burp Suite Community Edition
> 대상 주제: **Path Traversal (Directory Traversal)**

---

## 1. Path Traversal 개요

사용자 입력이 **파일 경로에 그대로 사용될 때**, `../`(상위 폴더 이동)로 경로를 거슬러 올라가 원래 접근 불가한 서버 파일을 읽는 공격.

```
정상:  /image?filename=cat.jpg      → /var/www/images/cat.jpg
공격:  /image?filename=../../../etc/passwd
                                     → /var/www/images/../../../etc/passwd
                                     → /etc/passwd 읽힘
```

- `../` = 상위 디렉터리로 이동
- `/etc/passwd` = 리눅스 사용자 목록 파일. "읽기 성공" 증명용 단골 타깃
- 윈도우 타깃이면 `..\` 와 `C:\windows\win.ini` 등 사용

---

## 2. 랩별 방어와 우회 기법

핵심은 **"방어 방식마다 다른 우회법"**이다. 모든 우회는 "검사하는 쪽"과 "실제 파일을 쓰는 쪽"이 입력을 **다르게 해석**하는 틈을 노린다.

| 랩 | 서버의 방어 | 우회 페이로드 |
|---|---|---|
| simple case | 없음 | `../../../etc/passwd` |
| stripped non-recursively | `../`를 **1회** 제거 | `....//....//....//etc/passwd` |
| superfluous URL-decode | `../` 차단 + **추가 URL 디코드** | `..%252f..%252f..%252fetc/passwd` |
| validation of start | 경로가 **특정 폴더로 시작**해야 함 | `/var/www/images/../../../etc/passwd` |
| validation of file extension (null byte) | **`.png`로 끝나야** 함 | `../../../etc/passwd%00.png` |

### 2.1 Simple case
방어 없음. 기본 페이로드로 바로 성공.
```
filename=../../../etc/passwd
```
> `../` 개수는 폴더 깊이에 따라 조절. 많이 넣어도 루트에서 멈추므로 보통 무방.

### 2.2 Stripped non-recursively (`../` 1회 제거)
서버가 `../`를 찾아 **한 번만** 제거(비재귀적).
```
....//  →  서버가 가운데 ../ 제거  →  ../  (오히려 생성됨!)
```
```
filename=....//....//....//etc/passwd
```
> 재귀적으로(반복) 제거했다면 안 통함. "한 번만 제거"하는 허점을 역이용.

### 2.3 Superfluous URL-decode (이중 인코딩)
서버가 `../` 차단 후, 입력을 **URL 디코드를 한 번 더** 수행.
```
입력:  ..%252f..        (차단 검사 통과 — ../ 안 보임)
 ↓ 1차 디코드: %25 → %
       ..%2f..
 ↓ 2차 디코드: %2f → /
       ../..            (../ 완성!)
```
```
filename=..%252f..%252f..%252fetc/passwd
```
> **왜 `%`만 추가 인코딩?** URL 디코딩은 `%`를 기준으로 동작. `%`만 `%25`로 숨기면 디코드 타이밍이 한 단계 미뤄져, 2차 디코드에서 비로소 `/`가 복원됨. (`%2f`의 `2f`까지 인코딩해도 되나 과함)

### 2.4 Validation of start (시작 경로 검사)
서버가 "경로가 `/var/www/images/`로 **시작**해야 한다"고 검사.
```
/var/www/images/../../../etc/passwd
       │ 검사: "시작이 맞음" → 통과
       │ 파일시스템: ../ 를 실제로 처리
       ▼  /var/www/images/ → /var/www/ → /var/ → / → /etc/passwd
```
> 검사는 **시작 문자열만** 보고, 파일시스템은 중간의 `../`를 처리하는 틈.
> 기준 경로(`/var/www/images/`)는 실전에선 **에러 메시지**나 흔한 기본 경로 추측으로 알아냄.

### 2.5 Null byte bypass (확장자 검사 우회)
서버가 "`.png`로 **끝나야** 한다"고 검사.
```
../../../etc/passwd%00.png
                   │   └─ 확장자 검사용 미끼 (검사는 이걸 봄)
                   └─ %00(널 바이트)에서 문자열 종료 (파일 열 땐 여기까지만)
```
```
filename=../../../etc/passwd%00.png
```
> `%00` = 널 바이트 = 문자열 강제 종료 문자.
> **확장자 검사**는 끝의 `.png`를 보고 통과, **파일 열기**는 `%00`에서 끊어 `/etc/passwd`만 염.
> 주로 옛 PHP/C 기반 시스템에서 통함. 최신 언어는 널 바이트를 걸러내는 경우가 많음.

---

## 3. 따로 공부한 개념 하이라이트

### 🔹 재귀 vs 비재귀 제거
- **비재귀(non-recursive)**: `../`를 한 번만 찾아 지움 → `....//` 우회 가능
- **재귀(recursive)**: 더 이상 없을 때까지 반복 제거 → `....//` 우회 불가
- 이 랩이 뚫리는 건 "한 번만 지우기" 때문.

### 🔹 이중 URL 인코딩과 디코딩 타이밍
- 디코딩은 `%`를 방아쇠로 동작.
- `%` 하나만 `%25`로 감싸면 "디코드를 한 단계 미루는" 효과.
- 서버가 N번 디코드하면, 페이로드도 N겹 인코딩해야 최종 복원됨 (역순 추적).

### 🔹 검사 로직 vs 실제 처리의 차이 (공통 원리)
Path traversal 우회의 핵심 패턴:
- **validation of start**: 검사(시작 문자열) ≠ 파일시스템(`../` 처리)
- **null byte**: 검사(전체 `.png`) ≠ 파일 열기(`%00`에서 끊음)
- 같은 입력을 두 로직이 다르게 해석하는 틈을 노림.

### 🔹 기준 경로를 알아내는 법 (실전)
랩은 경로를 알려주지만, 실전에선:
1. 에러 메시지에서 경로 노출 (가장 흔함)
2. 흔한 기본 경로 추측 (`/var/www/html/`, `C:\inetpub\wwwroot\`)
3. 다른 취약점(디렉터리 리스팅 등)으로 파악

---

## 4. 개발자 관점 교훈

| 취약한 방어 | 왜 뚫리나 | 안전한 구현 |
|---|---|---|
| `../` 1회 제거 | `....//` 로 재생성 | — |
| `../` 블랙리스트 차단 | 인코딩으로 우회 | — |
| 시작 경로만 검사 | 중간 `../` 미처리 | — |
| 확장자만 검사 | 널 바이트로 우회 | — |
| 상세 에러 노출 | 기준 경로 유출 | 일반 메시지만, 상세는 로그에 |

**근본 방어**:
1. **경로 정규화(canonicalize) 후 검증** — `../`를 모두 처리한 **최종 경로**를 구한 뒤, 허용 디렉터리 안(`startsWith`)인지 확인. (Java: `getCanonicalPath()`)
2. **사용자 입력을 파일 경로에 직접 쓰지 않기** — 내부 **ID로 매핑** (예: `id=3` → 서버가 실제 파일명 결정)
3. 널 바이트 등 특수문자 입력 거부

> **핵심 원칙**: "검사 후 사용"이 아니라 "**정규화 후 검사**". 블랙리스트/부분 검사는 반드시 우회된다. (SQLi의 "블랙리스트는 우회된다"와 동일한 교훈)

---

## Path Traversal 진행 현황

- [x] Simple case
- [x] Traversal sequences stripped non-recursively
- [x] Traversal sequences stripped with superfluous URL-decode
- [x] Validation of start of path
- [x] Validation of file extension with null byte bypass

**다음 주제**: OS command injection → SSRF → XSS → XXE → JWT

---

> ⚠️ 본 노트의 모든 기법은 PortSwigger Web Security Academy의 **허가된 실습 환경**에서만 사용함.
> 허가 없이 타 시스템에 테스트하는 것은 불법임.
