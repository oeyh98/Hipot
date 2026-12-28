# 테스트 빌드와 브라우저 및 외부 전송

[사용 설명서 목차](../README.md)

## 테스트 빌드의 전달 경로 검사

**바로 체험하기** · Codex는 `$hipot:scan demo build`, Claude Code는 `/hipot:scan demo build`를 사용한다. 임시 폴더에서 만든 JS, 지연 로딩 파일과 소스맵을 실제로 읽는다. 공개용 표식은 기본 JS에 있고 서버용 1번은 소스맵에만 남는다. 이 예시의 기대 결과는 **차단 권고**다. 작업 폴더를 검사하거나 Gitleaks를 실행하지 않는다.

**프로젝트에 연결하기** · 테스트 담당자가 운영 비밀값이 없는 별도 빌드를 준비한다. 웹 앱 하나를 대상으로 `development` 또는 `preview` 환경에서 실행한다. 빌드 명령을 hipot이 임의로 실행하지 않는다. 준비한 폴더를 작업 위치로 열고 `$hipot:scan build` 또는 `/hipot:scan build`를 호출한다.

```text
테스트 실행 폴더/
├── dist/                          공개 예정 테스트 파일만 저장
└── security-reports/
    ├── deployment.json            배포 담당자가 지정한 대상과 파일 목록
    └── build-probe.json           빌드가 남긴 입력 확인과 출력 파일 정보
```

터미널에서는 다음 명령 중 하나를 사용한다. `--preview`는 두 JSON의 연결만 확인한다.

```sh
python3 -I -B /path/to/hipot/scripts/scan.py --demo-build
python3 -I -B /path/to/hipot/scripts/scan.py --build --preview
python3 -I -B /path/to/hipot/scripts/scan.py --build
python3 -I -B /path/to/hipot/scripts/scan.py --build --json
```

### 테스트 빌드 연동 규칙

1. 신뢰하는 테스트 빌드에서 [hipot_build.py](../scripts/hipot_build.py)의 `new_probe(n)`을 호출한다. 실행마다 새로 만든 `probe.values[0]`은 공개용 대조값이다. 1번부터는 서버 전용 입력마다 다른 표식이다. 최대 32개를 지원한다. 실제 키를 받거나 환경변수를 그대로 상속하지 않는다.
2. 대조값은 기본 JS처럼 정상적으로 공개되는 위치에 전달한다. 서버용 표식은 점검할 서버 설정에 각각 넣는다. 별도 프로세스라면 `probe_for_run(run, n)`으로 기대값을 다시 만들고 실제로 받은 입력과 대조한다. 실습 산출물은 외부에 배포하지 않는다.
3. 빌드 시점에 `probe.receipt(identity, observed, outputs, control="entry")`로 반환한 객체를 새 `build-probe.json`으로 기록한다. `identity`는 빌드 자체의 `project`, `app`, `environment`, `build`, `artifact`, `source`다. `observed`는 실제 빌드가 받은 대조값과 서버용 입력을 번호순으로 나열한 것이다. 누락이나 순서 불일치 시 기록을 만들 수 없다. `outputs`는 파일 ID별로 `(dist 기준 상대 경로, 원본 바이트)`를 연결한 사전이다. `control`에는 대조값이 반드시 있어야 할 파일 ID를 지정한다. 기록에는 표식 개수, 실행 번호, 파일별 상대 경로·SHA-256 등이 들어간다.
4. [배포 목록](keys.md#웹-파일-검사-범위-확인)은 별도 기준에서 준비한다. 대상은 한 개이며 `run`은 이번 `probe.run`, `rule_version`은 1이다. 프로젝트·앱·환경·빌드·산출물·출처·실행 번호·기준 판본·파일 ID 집합이 빌드 기록과 일치해야 한다. 불일치하면 파일을 열지 않는다. 기록 작성자의 신원이나 실제 운영 빌드와의 동등성은 검증하지 않는다.

### 빌드 판정 읽기

| 판정 | 관찰 사실 |
|---|---|
| `block` | 기록과 일치하는 공개 예정 파일에서 이번 실행의 서버용 표식을 확인했다. 다른 파일이 누락돼도 차단 권고를 유지한다. |
| `hold` | 지정한 파일의 공개 대조값 누락, 다른 실행의 표식, 목록 외 항목, 파일 변경·읽기 실패 등으로 확인을 마치지 못했다. |
| `clear` | 검사 대상 전체가 일치하고 지정한 파일에서 대조값을 찾았다. 이번 검사에서 서버용 표식은 발견되지 않았다. |
| `preview` | 목록과 기록이 일치한다. 실제 파일 상태는 확인하지 않았다. |

종료 코드는 정상 미발견 또는 미리보기 완료 0, 서버용 표식 발견 1, 미완료 2다. 차단과 미완료가 함께 있으면 판정은 `block`, 종료 코드는 2다. JSON의 `files`는 배포 목록 순서다. 파일별 `server`의 `null`은 미검사, 빈 배열은 해당 파일에서 일치한 번호가 없다는 뜻이다. `gaps`와 파일 상태도 함께 확인한다. 콘솔과 JSON에는 키·표식 원문, 실행 번호, 파일 경로를 싣지 않는다. `review` 원장과 실제 배포 증빙에 이 실습 결과를 합치지 않는다.

**검사 한계** · 목록에 지정한 UTF-8 텍스트와 gzip(`.gz`) 안에서 연속된 표식 바이트를 찾는다. 잘리거나 변환·분할된 값, 브라우저 실행 시점에만 조합되는 값, 실제 키의 적정 권한은 별도 검사가 필요하다. 최대 512개, 파일당 8 MiB, 전체 64 MiB이며 압축본과 해제본을 모두 합산한다. 상대 경로는 최대 16단계·512자이고 경로 요소는 영문·숫자와 `_ @ + - .`을 지원한다. 점 또는 더하기로 시작하는 이름, 링크, 중복 경로, 지원하지 않는 압축 형식은 검사를 완료할 수 없다.

## 브라우저 전달 경로 검사

**바로 체험하기** · Codex는 `$hipot:scan demo browser`, Claude Code는 `/hipot:scan demo browser`를 호출한다. [내장 합계 화면](../browser/counter.js)의 JS 파일에는 공개용 대조값만 있다. 정상 응답에서는 서버용 표식이 없고, 503 오류에서는 같은 서버용 1번이 API 응답·세션 저장소·오류 보고에 나타난다. 세 위치에서 본 한 가지 값이다. 기대 판정은 차단 권고, 종료 코드 1이다.

**예시 실행 준비** · 배포 ZIP에는 브라우저와 의존성이 포함되지 않는다. macOS 또는 Linux에서 Node.js 20 이상과 pnpm을 준비한다. 아래 명령은 압축을 푼 `hipot/` 폴더에서 실행한다. Codex에서 예시를 쓸 경우 플러그인 등록·설치 전에 준비한다. 이미 설치했다면 설치된 플러그인의 `browser/` 폴더에서 의존성을 준비한다. Playwright 1.62.1을 사용한다.

```sh
cd browser
pnpm install --frozen-lockfile --ignore-scripts
pnpm exec playwright-core install chromium
cd ..
python3 -I -B scripts/scan.py --demo-browser
```

예시는 Node.js를 `/opt/homebrew/bin`, `/usr/local/bin`, `/usr/bin`, `/home/linuxbrew/.linuxbrew/bin`에서 찾는다. 실행할 수 없으면 미완료로 남긴다. 브라우저를 시작할 때 기존 사용자 프로필과 계정을 사용하지 않는다. **사이트 주소를 입력받지 않는다.** 페이지의 요청은 정해진 로컬 경로에만 메모리로 응답한다. 실제 서버나 외부 분석 도구로 보내지 않는다.

### 다른 앱의 테스트에 연결하기

1. [테스트 빌드](#테스트-빌드의-전달-경로-검사)를 준비한다. 개발팀이 관리하는 격리된 테스트에서 [공통 수집기](../browser/probe.cjs)의 `collect(browser, receipt, fixture)`를 호출한다. `browser`는 테스트가 연 Playwright Chromium, `receipt`는 이번 `build-probe.json`의 원본 바이트다. 예시는 [합계 화면 실행 코드](../browser/demo.cjs)를 참고한다.
2. 앱별 `fixture({control, failure})` 함수는 신뢰하는 테스트 코드로 작성한다. `responses`는 경로별 메모리 응답 Map, `assets`는 JS 등 정적 응답 경로와 파일 ID를 연결한 Map이다. 초기 JSON 스크립트의 `initialId`, API 경로 `api`, 두 CustomEvent 이름 `events.analytics`와 `events.errors`, 정상 동작을 수행할 `act(page, failure)`를 지정한다. 이벤트 확인 뒤 필요한 검사에는 `after(page, failure)`를 사용할 수 있다. 실제 인증 정보나 고객 데이터를 넣지 않는다.
3. 네 번의 실행에 각각 독립된 브라우저 컨텍스트를 사용한다. `failure`가 거짓이면 200, 참이면 503 응답을 준비한다. `control`이 참인 두 실행에서는 각 관찰 위치에 공개용 0번을 전달해 수집 여부를 검증한다. 대조 실험의 값은 실제 관찰 결과에 합치지 않는다. 응답 목록은 첫 화면 `/`, API 하나와 빌드 파일로 구성하며 각 경로를 GET으로 한 번씩 사용한다. 정적 응답은 빌드 기록의 SHA-256과 대조한다.
4. 반환된 객체를 빌드와 같은 폴더의 `security-reports/browser-probe.json`으로 새로 저장한다. 원시 페이지나 이벤트 본문은 저장하지 않는다. 실행 폴더에서 `$hipot:scan browser` 또는 `/hipot:scan browser`를 호출한다. 이 명령은 저장된 관찰 결과와 파일을 대조한다. 프로젝트 코드나 브라우저를 다시 실행하지 않는다.

```sh
python3 -I -B /path/to/hipot/scripts/scan.py --browser --preview
python3 -I -B /path/to/hipot/scripts/scan.py --browser --json
```

| 관찰 위치 | 완료 기준 |
|---|---|
| 서버 렌더링·초기 데이터 | 원본 HTML에서 지정한 JSON 스크립트 하나를 분리해 각각 대조한다. |
| API 응답 | 200과 503의 실제 브라우저 응답 본문을 구분한다. |
| 브라우저 저장소 | LocalStorage와 SessionStorage의 대조값을 모두 확인한다. |
| 캐시 | Cache Storage의 이름, 요청 URL과 응답 본문을 확인한다. |
| 오류 보고·분석 이벤트 | 페이지에서 발생한 오류 경로와 정상 경로의 이벤트를 각각 관찰한다. |

**결과 해석** · `surfaces`의 각 위치에 `complete`, 경로별 `phases`, 서버용 번호 목록 `server`가 있다. 실행 실패나 관찰 누락은 빈 결과와 구분한다. 다른 위치의 관찰 결과는 보존한다. 빌드와 브라우저 어느 한쪽에서 서버용 표식을 확인하면 차단 권고다. 종료 코드는 미발견 또는 미리보기 완료 0, 발견 1, 미완료 2다. 미완료와 발견이 겹치면 차단 권고와 코드 2를 함께 반환한다.

**한계** · 이 검사는 앱의 테스트가 선택한 화면과 동작만 대상으로 한다. 실제 브라우저 HTTP 캐시·쿠키, 임의의 외부 분석 SDK와 전송 완료 여부를 확인하지 않는다. 테스트 프로그램과 입력의 신뢰성은 담당자가 관리한다. 해시는 빌드 기록과 측정의 연결을 확인하며 작성자 신원이나 운영 배포 상태는 보증하지 않는다.

## 외부 전송 검사

**내장 예시** · [브라우저 예시 실행 준비](#브라우저-전달-경로-검사)를 마친 뒤 `hipot/`에서 아래 명령을 실행한다. 실제 키와 계정, 대상 주소를 받지 않는다.

```sh
python3 -I -B scripts/scan.py --demo-egress
```

정상 응답에서는 서버용 표식이 없다. 503 오류에서는 합계 화면의 오류 보고 요청과 **메모리 모의 수신기**에서 서버용 1번이 확인된다. 종료 코드 1이 정상적인 예시 결과다. 브라우저는 오프라인이며 실제 외부 통신을 하지 않는다.

| 검사 결과 | 해석 |
|---|---|
| 요청·수신에 공개용 0번만 있음 | 대조값은 허용한다. 실제 키 권한은 이 실험의 범위 밖이다. |
| 서버용 번호가 든 요청을 전송 전에 차단 | 요청을 만들 때 이미 서버용 값이 들어가 배포 차단을 권고한다. 수신으로 세지 않는다. |
| 테스트 수신기에서 서버용 번호 확인 | 해당 테스트에서 수신한 사실을 표시하고 배포 차단을 권고한다. |
| 요청 누락, 미차단 요청의 수신 누락, 대조값 누락, 기록 충돌 | 미완료로 표시한다. 유효한 발견은 유지한다. |

**기록 연결** · 신뢰하는 합성 테스트에서 [수집기](../browser/probe.cjs)의 `collect(browser, receipt, fixture, { egress: true })`를 호출한다. [합계 화면 코드](../browser/demo.cjs)가 예시다. 기본 브라우저 검사의 네 컨텍스트에서 정상은 `/__hipot/analytics`, 503 오류는 `/__hipot/errors`로 같은 테스트 출처의 POST를 한 번씩 만들고 처리가 끝날 때까지 기다린다. 본문은 16 KiB 이하 UTF-8 JSON 객체를 사용한다. 대조 실험에서는 양쪽 모두 공개용 0번만 포함한다. 일반 실험에서 `flow.blockTelemetry`가 참이면 요청을 중단한다. 나머지 전송은 메모리 수신 함수가 JSON을 읽는다. 허용 목록 밖 요청과 중복 요청은 중단하고 해당 실행은 미완료로 남긴다.

반환된 `browser` 문자열을 그대로 UTF-8로 저장하고 `egress` 객체를 JSON으로 저장한다. 두 파일의 위치는 같은 실행 폴더의 `security-reports/browser-probe.json`, `security-reports/egress-probe.json`이다. 브라우저 2판은 매번 새 측정 번호를 사용한다. 원본 바이트의 SHA-256으로 직전 기록과 연결하므로 브라우저 문자열을 다시 직렬화하지 않는다. 브라우저 1판은 기존 `scan browser`로 확인할 수 있다.

```sh
python3 -I -B "$HIPOT/scripts/scan.py" --egress --preview
python3 -I -B "$HIPOT/scripts/scan.py" --egress --json
python3 -I -B "$HIPOT/scripts/scan.py" --parallel
```

`egress.phases`는 정상과 오류 각각에 대해 `request`와 `receiver`의 표식 번호, 차단 여부 `blocked`, 미확인 사유 `gaps`를 표시한다. 빈 목록은 검사 후 표식 미발견, `null`은 관찰 없음이다. 빌드·브라우저 결과는 별도로 표시한다. 세 검사 중 하나라도 서버용 번호를 확인하면 차단 권고다. 종료 코드는 미발견 0, 발견 1, 하나라도 미완료면 2다. 미리보기는 자료 연결만 확인한다.

**선택 사항인 Wireshark 연동** · 테스트 담당자가 해당 실행에서 관찰한 목적지별 [TShark 필드 출력](https://www.wireshark.org/docs/man-pages/tshark.html)을 집계하는 방식이다. [tshark_summary](../scripts/hipot_egress.py)에 전송 기록의 원본 바이트와 `analytics`, `errors`별 `frame.number` 단일 열의 바이트를 넘긴다. 대조 실험과 다른 통신은 제외하고 관찰한 프레임이 없는 열은 빈 바이트로 넘긴다. 관찰을 생략했으면 집계를 제출하지 않는다. 열마다 최대 4,096행, 64 KiB다. 반환된 개수와 연결 정보만 `security-reports/egress-tshark.json`에 저장한다.

내장 수신 방식(`memory`)은 두 목적지 모두 프레임이 없어야 한다. 별도 격리 실습의 수신 기록(`isolated`)에서는 차단한 목적지에는 통신이 없고 차단하지 않은 목적지에는 통신이 있었는지만 대조한다. 프레임 개수로 요청 수, 본문이나 수신 여부를 판정하지 않는다. hipot은 TShark를 실행하거나 원본 패킷을 열지 않는다. 선택 집계가 없으면 앱 확인은 계속한다. 제출한 집계가 맞지 않으면 미완료다. 원본 요청, URL, 응답 본문과 인증정보는 제출하지 않는다.
