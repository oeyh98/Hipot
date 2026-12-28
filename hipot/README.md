# hipot · 로컬 소스 검사와 보안 조치 검토

프로젝트 파일 내용을 열지 않고 범위를 먼저 확인하려면 Codex에서 `$hipot:scan 범위만`, Claude Code에서 `/hipot:scan 범위만`을 실행한다. 프로젝트 루트에서 Codex는 `$hipot:scan`, Claude Code는 `/hipot:scan`을 실행한다. [기본 검사](#로컬-소스-검사)는 `init`이나 검사 기록 없이 시작할 수 있다. [초기 설정](#프로젝트-초기-설정)은 대상과 기능을 등록할 때 사용한다. 승인 기준과 제출 자료가 있으면 `review`로 바로 검토할 수 있다.

## 이전 기록 사용하기

기존 Guard의 JSON 원장은 그대로 비교할 수 있습니다. 이전 자체 벤치마크의 `guard_version`도 읽을 수 있고, 새 버전은 `hipot_version`을 씁니다. JUnit 속성은 새 실행에서 `hipot.*`을 사용하세요. 이전 `guard.*` 파일도 읽을 수 있습니다. 두 형식을 한 파일에 섞지 마세요.

## 처음 실행하면

아래는 공개 환경변수 이름을 참조한 가상 웹 프로젝트의 예시다. 파일 이름, 키 원문, 주변 코드는 기본 출력에 표시하지 않는다.

```text
[hipot · 로컬 소스 검사] 선택한 범위에서 후보 1건
다음 행동 · 해당 변수의 용도를 확인하세요. 서버 전용이면 공개 변수에서 분리한 뒤 scan으로 다시 확인하세요.
웹 산출물 · 파일 2개 (JS 1개 · 소스맵 1개) · 내용과 배포 여부 미확인
```

첫 줄은 소스의 단서 수다. 아래 산출물 개수는 출력 폴더에서 센 파일 수다. 이름만으로 실제 노출이나 침해를 판단할 수 없다. **미검사는 후보 0건과 다르다.** 일부 미완료라면 확인된 후보와 빠진 검사를 함께 본다.

| 다음에 확인할 일 | Codex | Claude Code |
|---|---|---|
| 앱과 기능의 검사 범위 정하기 | `$hipot:init 미리보기` | `/hipot:init 미리보기` |
| 준비된 합성 빌드의 표식 확인 | `$hipot:scan build` | `/hipot:scan build` |
| 준비된 권한 테스트 결과와 승인 기준 대조 | `$hipot:review ci accounts` | `/hipot:review ci accounts` |
| 이번 기록과 직전 원장 비교 | `$hipot:review` | `/hipot:review` |

다음 행동은 한 번에 하나만 추천한다. 실행 중 발견된 후보, 소스 미완료, 준비된 자료, 산출물 순으로 안내한다. 일반 미리보기와 병렬 검사에서는 이 추천을 생략한다. `범위만`은 집계 결과에 맞는 다음 행동만 안내한다.

hipot의 `review`는 [여러 앱을 비교](#여러-앱-통합-검토)하거나 [프로젝트별 검사 범위](#프로젝트별-검사-범위)를 정하고 제출된 검사 기록을 담당자가 승인한 기준과 비교한다. [가입·로그인과 고객사 격리](#계정-준비와-고객사-격리), [관리자 인증 정책](#관리자-인증-정책), [다중 기기 세션 회수와 로그인 복구](#다중-기기-세션-회수와-로그인-복구), [초대 취소와 권한 회수](#초대-취소와-권한-회수), [개인정보 대량 조회 경보](#개인정보-대량-조회-경보), [개인정보 내보내기](#개인정보-내보내기-한도), [견적서 조회](#견적서-조회와-고객-요구서-검토), [입력·공유·연동](#입력과-파일-공유-및-외부-연동), [외부 연동 신규 권한 경보](#외부-연동-신규-권한-경보), [비정상 다운로드 경보](#비정상-다운로드-경보), [파일 일괄 공유 중지](#파일-일괄-공유-중지), [파일 접근 정책 복원](#파일-접근-정책-복원), [PDF 운영 점검](#견적서-pdf-운영-점검), [모의 경보 전달](#모의-경보-전달-점검), [AI 요약·발송 승인](#ai-견적서-요약과-발송-승인), [웹 키 노출](#웹-키-검사와-권한-대조), [수정 배포와 사고 조치](#수정-배포와-기존-사고), [기존 지적](#기존-지적을-검토할-때)을 검토할 수 있다. `lab`은 메모리에서 가상 계정과 문서로 실습한다.

## 1분 실습

Python 3.9 이상을 사용한다. 로컬 소스 검사의 키 후보 탐지에는 별도로 설치된 [Gitleaks](https://github.com/gitleaks/gitleaks/tree/v8.30.1)가 필요하다. [브라우저 예시](#브라우저-전달-경로-검사)에는 Node.js·Playwright와 Chromium이 필요하다. 준비한 검사 기록 검토에는 Python 표준 라이브러리만 사용한다.

### Codex CLI

ZIP을 검사할 프로젝트 밖에 풀고 `.agents/`와 `hipot/`가 함께 있는 폴더에서 시작한다. [Codex 로컬 마켓플레이스](https://developers.openai.com/plugins/build/plugins#add-a-marketplace-from-the-cli)로 한 번 등록한다. 아래 `/path/to/project`는 검사할 프로젝트의 실제 루트 경로로 바꾼다.

```sh
codex plugin marketplace add . &&
  codex plugin add hipot@hipot-local &&
  codex plugin list --marketplace hipot-local
```

목록에서 `hipot@hipot-local`의 활성화 상태, 버전과 폴더를 확인한다. 이미 설치했다면 원본 ZIP의 `START-HERE.md` 5절에서 업데이트 절차를 따른다.

```sh
cd "/path/to/project" && codex
```

아래 표의 명령은 **Codex 대화창**에 입력한다. [스킬 선택 메뉴](https://learn.chatgpt.com/docs/build-skills)에서 `$`를 입력한 뒤 `hipot:scan`, `hipot:init`, `hipot:gitleaks`, `hipot:review`, `hipot:lab`를 선택해도 된다.

### Claude Code

`.agents/`와 `hipot/`가 함께 있는 설치 폴더의 절대 경로를 저장한다. `/path/to/project`를 검사할 프로젝트 루트로 바꿔 [Claude Code 로컬 플러그인](https://code.claude.com/docs/en/plugins/create)으로 불러온다.

```sh
HIPOT_HOME="$PWD"
cd "/path/to/project" && claude --plugin-dir "$HIPOT_HOME/hipot"
```

### 실행 예시

| Codex CLI | Claude Code | 확인할 내용 |
|---|---|---|
| `$hipot:init 준비` | `/hipot:init 준비` | 기존 설정을 기준으로 빠진 자료, 다음 행동과 앱별 제출 위치를 확인한다. |
| `$hipot:scan 범위만` | `/hipot:scan 범위만` | 프로젝트 파일 내용을 열지 않고 선택 수, 제외 사유와 다음 행동을 확인한다. |
| `$hipot:scan 미리보기` | `/hipot:scan 미리보기` | 프로젝트 유형과 검사할 파일 수를 확인한다. |
| `$hipot:scan` | `/hipot:scan` | 현재 프로젝트의 소스·설정에서 키 후보와 공개 환경변수 이름을 점검한다. |
| `$hipot:scan demo parallel` | `/hipot:scan demo parallel` | 내장된 가상 검사 4종을 병렬로 대조한다. |
| `$hipot:scan parallel 미리보기` | `/hipot:scan parallel 미리보기` | 실행할 검사와 선택하지 않은 범위를 확인한다. |
| `$hipot:scan parallel` | `/hipot:scan parallel` | [병렬 검사](#병렬-검사)로 현재 소스와 준비된 기록을 함께 확인한다. |
| `$hipot:scan demo build` | `/hipot:scan demo build` | [가상 빌드](#테스트-빌드의-전달-경로-검사)의 소스맵에만 남은 서버용 표식을 찾는다. |
| `$hipot:scan build 미리보기` | `/hipot:scan build 미리보기` | 테스트 빌드의 배포 목록과 검사 기록을 대조한다. |
| `$hipot:scan build` | `/hipot:scan build` | 준비된 테스트 빌드의 공개 예정 파일별로 서버용 표식이 전달되는지 확인한다. |
| `$hipot:scan demo browser` | `/hipot:scan demo browser` | 내장 합계 화면을 오프라인 Chromium에서 열어 정상 응답과 503 오류 경로를 비교한다. |
| `$hipot:scan browser 미리보기` | `/hipot:scan browser 미리보기` | 배포 목록, 빌드 기록과 브라우저 기록의 연결만 대조한다. |
| `$hipot:scan browser` | `/hipot:scan browser` | 준비된 빌드와 브라우저 기록을 대조해 일곱 위치의 전달 여부를 확인한다. |
| `$hipot:scan demo egress` | `/hipot:scan demo egress` | 내장 화면이 만든 요청과 메모리 모의 수신 결과를 비교한다. |
| `$hipot:scan egress 미리보기` | `/hipot:scan egress 미리보기` | 빌드·브라우저·전송 기록과 선택한 집계의 연결을 확인한다. |
| `$hipot:scan egress` | `/hipot:scan egress` | [외부 전송 검사](#외부-전송-검사)로 요청, 전송 전 차단과 수신 결과를 구분한다. |
| `$hipot:init 미리보기` | `/hipot:init 미리보기` | 만들 파일과 빠진 자료를 확인한다. 파일은 만들지 않는다. |
| `$hipot:init` | `/hipot:init` | 새 작업 폴더에 기능 목록을 만들고 검사 범위를 확인한다. |
| `$hipot:lab` | `/hipot:lab` | 자료 분리 규칙과 가상 계정 4명의 권한을 비교한다. 회원이 초대를 만들거나 회수한 계정으로 자료가 열리는 사례도 확인한다. |
| `$hipot:review evaluate` | `/hipot:review evaluate` | [hipot 자체 평가](#hipot-자체-평가)로 12개 영역에서 판정과 이력이 가상 사례의 기대값에 맞는지 확인한다. |
| `$hipot:review benchmark` | `/hipot:review benchmark` | [솔빛 탐지 품질 평가](#솔빛-탐지-품질-평가)에서 12개 영역별 탐지·오탐·미탐·미검사율과 복합 사례의 판단 오류를 확인한다. |
| `$hipot:review benchmark 비교` | `/hipot:review benchmark 비교` | 직접 지정한 이전 솔빛 `benchmark.json`과 같은 사례의 판정 변화를 비교한다. |
| `$hipot:gitleaks` | `/hipot:gitleaks` | [기존 Gitleaks 보고서](#gitleaks-보고서-연결)를 키·파일 목록에 연결한다. |
| `$hipot:review demo gitleaks` | `/hipot:review demo gitleaks` | 소스와 빌드에서 발견된 키의 보류·차단·허용을 구분한다. |
| `$hipot:review demo apps` | `/hipot:review demo apps` | 고객용 웹, 관리자 웹, 공유 페이지, 위젯의 누락과 조치 순서를 비교한다. |
| `$hipot:review demo project` | `/hipot:review demo project` | 기능 목록을 기준으로 12개 영역의 조치·검사 누락·확인 질문과 제외 근거를 확인한다. |
| `$hipot:review demo accounts` | `/hipot:review demo accounts` | 8개 조회 중 B사 관리자의 A사 견적서 열람만 잘못 허용됐다. |
| `$hipot:review demo history` | `/hipot:review demo history` | [세 번의 검사 결과](#이전-검사와-비교)에서 신규 발견·지속·해결·재발과 확인 필요를 구분한다. |
| `$hipot:review demo ci` | `/hipot:review demo ci` | [JUnit 검사](#계정-회귀-검사와-ci)의 정상·오류·미실시·타사 접근 허용을 구분한다. |
| `$hipot:review demo invite` | `/hipot:review demo invite` | [팀 초대](#역할별-권한과-세션-회수)의 거절 뒤 저장, 승인 뒤 복수 생성, 가입·접근 미확인을 확인한다. |
| `$hipot:review demo revocation` | `/hipot:review demo revocation` | [초대 취소와 권한 회수](#초대-취소와-권한-회수)에서 재사용 차단, 남은 접근 권한과 기존 정상 권한을 구분한다. |
| `$hipot:review demo sessions` | `/hipot:review demo sessions` | [다중 기기 세션 회수와 로그인 복구](#다중-기기-세션-회수와-로그인-복구)에서 재로그인 뒤 다시 열린 기존 세션을 확인한다. |
| `$hipot:review demo admin` | `/hipot:review demo admin` | [관리자 인증 정책](#관리자-인증-정책)에서 다중 인증이 필수인데도 관리자 권한이 열린 사례를 확인한다. |
| `$hipot:review demo exports` | `/hipot:review demo exports` | [내보내기 한도](#개인정보-내보내기-한도)를 넘어서 거부된 요청에 파일과 1행이 전달된 사례를 확인한다. |
| `$hipot:review demo volume` | `/hipot:review demo volume` | [누적 조회량이 기준을 넘은 뒤](#개인정보-대량-조회-경보) 경보는 5초 만에 발생했지만 담당자가 42초 뒤에 수신한 사례를 확인한다. |
| `$hipot:review demo noise` | `/hipot:review demo noise` | [대량 조회 경보 오탐 검증](#대량-조회-경보-오탐-검증)에서 정상 조회, 고객사가 다른 조회, 사용자가 다른 조회를 구분한다. |
| `$hipot:review ci accounts` | `/hipot:review ci accounts` | 계정 회귀 검사를 앱·환경별로 집계한다. [역할별 권한과 세션 회수](#역할별-권한과-세션-회수)도 정책에 따라 포함한다. |
| `$hipot:review demo sharing` | `/hipot:review demo sharing` | 저장된 입력의 표시, 공유 철회 뒤 남은 미리보기, OAuth 연동 해제 뒤 접근에 문제가 있다. |
| `$hipot:review demo grants` | `/hipot:review demo grants` | [신규 권한 경보](#외부-연동-신규-권한-경보)에 잘못 표시된 고객사와 수신 지연을 구분한다. |
| `$hipot:review demo downloads` | `/hipot:review demo downloads` | [다운로드 경보](#비정상-다운로드-경보)가 같은 파일 반복 시험에서는 제때 도착하고 여러 파일 시험에서는 12초 늦은 사례를 확인한다. |
| `$hipot:review demo suspension` | `/hipot:review demo suspension` | [파일 일괄 공유 중지](#파일-일괄-공유-중지) 후 남은 미리보기와 함께 차단된 다른 파일의 정상 공유를 확인한다. |
| `$hipot:review demo restoration` | `/hipot:review demo restoration` | [파일 접근 정책 복원](#파일-접근-정책-복원) 뒤 승인본과 다른 열람 권한, 다시 열린 미리보기와 소유자 열람 장애를 확인한다. |
| `$hipot:review demo operations` | `/hipot:review demo operations` | PDF 발급 서비스의 배포 권한, 이미지 버전, 고객사 한도, 알림 지연을 검토한다. |
| `$hipot:review demo alerts` | `/hipot:review demo alerts` | [모의 경보 전달](#모의-경보-전달-점검)에서 기한 내 수신, 지연과 관찰 시간 부족을 구분한다. |
| `$hipot:review demo recovery` | `/hipot:review demo recovery` | [감사 로그 복구](#감사-로그-복구-점검)에서 새 기록의 도착과 중단 구간에 남은 누락을 구분한다. |
| `$hipot:review demo ai` | `/hipot:review demo ai` | 최종 답변에서 보이지 않는 타사 문서의 모델 입력과 승인 수신자 불일치를 확인한다. |
| `$hipot:review demo` | `/hipot:review demo` | 고객용 웹의 공개용 키는 허용한다. 관리자 웹은 읽기만 승인했는데 쓰기 권한도 있고, 공유 페이지는 이전 빌드를 제출해 배포를 보류한다. |
| `$hipot:review demo impact` | `/hipot:review demo impact` | [키별 영향과 조치](#키별-영향과-조치)에서 두 앱이 쓰는 키와 이전 사고의 키를 구분한다. |
| `$hipot:review demo fix` | `/hipot:review demo fix` | 수정 빌드와 배포 기록은 일치한다. 과거에 노출된 키의 폐기 증빙이 남아서 사고는 미종결이다. |
| `$hipot:review demo document` | `/hipot:review demo document` | 고객사 분리와 정상 조회는 통과한다. 계정 회수 후 세션 차단과 분석 이벤트의 이메일 필드는 수정이 필요하다. |
| `$hipot:review demo purposes` | `/hipot:review demo purposes` | [필드 사용 목적과 승인 근거](#필드-사용-목적과-승인-근거)에서 승인 번호 누락, 목적 불일치와 불필요한 필드 허용을 구분한다. |
| `$hipot:review demo exposure` | `/hipot:review demo exposure` | [개인정보 노출 후 복구](#개인정보-노출-후-복구)에서 과거 영향 대상 집계와 수정본에 남은 필드를 확인한다. |
| `$hipot:review demo 결과 저장해줘` | `/hipot:review demo 결과 저장해줘` | 같은 예시의 CSV, HTML, JSON 원장을 새 폴더에 저장한다. |
| `$hipot:review 결과를 CSV로 저장해줘` | `/hipot:review 결과를 CSV로 저장해줘` | 제출한 자료를 검토하고 [CSV와 원본 보고서](#저장과-검증)를 함께 저장한다. |
| `$hipot:review` | `/hipot:review` | 현재 작업 폴더의 `security-reports/`에서 실제로 제출된 결과만 요약한다. |

**Python만으로도 실행할 수 있다.** 이 파일이 있는 `hipot/` 폴더에서 아래 명령을 사용한다. HTML은 브라우저에서 열고 각 항목의 ‘근거’를 펼쳐 원본 번호를 확인한다. 기존 파일을 덮어쓰지 않는다.

```sh
python3 -I -B scripts/review.py --lab
python3 -I -B scripts/review.py --demo-project
python3 -I -B scripts/review.py --demo-apps
python3 -I -B scripts/review.py --demo-gitleaks
python3 -I -B scripts/review.py --demo-accounts
python3 -I -B scripts/review.py --demo-ci
python3 -I -B scripts/review.py --demo-history
python3 -I -B scripts/review.py --demo-sharing
python3 -I -B scripts/review.py --demo-operations
python3 -I -B scripts/review.py --demo-ai
python3 -I -B scripts/review.py --demo
python3 -I -B scripts/review.py --demo-impact
python3 -I -B scripts/review.py --demo-fix
python3 -I -B scripts/review.py --demo-document
python3 -I -B scripts/review.py --demo --html demo.html
```

## 병렬 검사

첫 실습은 `$hipot:scan demo parallel` 또는 `/hipot:scan demo parallel`로 시작한다. 내장된 같은 테스트 빌드의 가상 기록 네 묶음을 대조한다. 인증·권한은 기준을 충족하고 문서 조회, 입력·파일·연동, AI 문서 열람·발송은 조치가 필요하다. 이 예시의 종료 코드는 1이다.

현재 프로젝트에서는 `scan parallel 미리보기`로 대상부터 확인한다. [실행기](scripts/hipot_parallel.py)는 루트 설정 파일의 존재와 `security-reports/`의 정해진 파일명, 선택 사항인 `project-scope.json`의 기능 목록으로 검사할 항목을 고른다. 미리보기에서는 소스 본문, 빌드 파일, 검사 결과를 읽지 않는다. 프로젝트 폴더의 스크립트와 테스트를 직접 실행하지 않는다. 이력 기준이나 이전 원장이 있으면 별도 안내한다. `history_available`은 관련 입력 경로의 존재만 뜻한다. 병렬은 이전 검사와 비교하지 않으며 원장의 존재만으로 종료 코드를 바꾸지 않는다.

| 준비한 입력 | 실행하는 검사 |
|---|---|
| 지원하는 프로젝트 설정 파일 | [로컬 소스 검사](#로컬-소스-검사) 한 번 |
| `build-probe.json` 또는 `browser-probe.json` | 합성 빌드를 확인한 뒤 같은 빌드의 브라우저 기록을 대조한다. 한쪽 자료가 빠지면 미완료다. |
| `egress-probe.json` 또는 `egress-tshark.json` | 같은 브라우저 실행에 연결된 요청과 수신 기록을 대조한다. 실행 시 브라우저 기록이 2판이면 전송 기록이 빠져도 미완료로 표시한다. 미리보기에서는 파일명만 확인한다. |
| 웹 배포·검사 기록, 키 승인 기준 | 배포 후보에 대한 웹 키·권한 검토 |
| 기능별 승인 기준, 검사 JSON, 계정 JUnit 또는 기능 목록의 사용 선언 | 인증·권한, 문서 조회, 입력·파일·연동, 배포·공급망·운영, AI 열람·발송을 각자 대조한다. 문서 조회에 `purposes`가 있으면 사용 목적, `exposure`가 있으면 복구 검증도 같은 작업에서 실행한다. 연동 자료의 `grant_alert`은 같은 작업에서 신규 권한과 경보를 대조한다. 사용 선언만 있고 근거가 없으면 미확인이다. |
| `alerts-policy.json` 또는 `alerts-checks.json` | 모의 사건 세 종류의 경보 전달을 확인한다. `recovery`가 있으면 수집 재개와 중단 구간 복구도 각각 대조한다. |
| `revocation-policy.json` 또는 `revocation-checks.json` | 초대 취소·부여 권한 회수·정상 권한 유지 결과를 대조한다. |
| `sessions-policy.json` 또는 `sessions-checks.json` | 여러 기기의 회수 직후와 재로그인 후 차단 건수, 다른 사용자 세션 유지, 정상 로그인 복구 결과를 대조한다. |
| `admin-policy.json` 또는 `admin-checks.json` | 승인한 관리자 인증 요건과 적용 설정, 정상 로그인과 필수 조건별 권한 차단 기록을 대조한다. |
| `exports-policy.json` 또는 `exports-checks.json` | 역할별 권한과 1회 한도, 정상 요청과 거부 대상 요청의 파일 발급·전달 행 수를 대조한다. |
| `volume-policy.json` 또는 `volume-checks.json` | 같은 고객사·사용자의 누적 조회량과 첫 기준 초과 시점, 경보 발생과 담당자 수신까지 걸린 시간을 검토한다. `controls`가 있으면 오탐도 확인한다. |
| `downloads-policy.json` 또는 `downloads-checks.json` | 지정 파일 전송 횟수와 서로 다른 파일 수를 각각 집계해 최초 기준 초과부터 경보 발생과 담당자 수신까지 걸린 시간을 확인한다. |
| `suspension-policy.json` 또는 `suspension-checks.json` | 중지 대상과 유지 대상의 원본·파생본별 공유 및 소유자 열람 기록을 대조한다. `restoration`을 추가하면 복원 권한과 복원 뒤 열람도 확인한다. |

최대 **세 작업**을 동시에 실행한다. 빌드와 브라우저는 같은 빌드 검사 결과를 공유한다. 브라우저 기록이 깨져도 빌드에서 찾은 서버용 표식은 남는다. 결과는 항상 같은 항목 순서로 표시한다. 미선택 범위는 통과 건수에 포함하지 않는다. 프로젝트 설정 파일만 있는 폴더에서는 소스 검사 한 개만 실행한다.

CLI로 실행하려면 `HIPOT`를 이 플러그인의 절대 경로로 지정한 뒤 검사할 폴더에서 다음 명령을 사용한다.

```sh
python3 -I -B "$HIPOT/scripts/scan.py" --parallel --preview
python3 -I -B "$HIPOT/scripts/scan.py" --parallel
python3 -I -B "$HIPOT/scripts/scan.py" --parallel --json
```

JSON의 `checks`에서 작업별 결과, `incomplete`에서 미완료 항목, `gaps`에서 입력 변경이나 대상 불일치, `not_selected`에서 미선택 항목을 확인한다. `decision`은 차단 권고, 조치 필요, 소스 후보 검토 순으로 확인된 문제를 먼저 보여준다.

| 종료 코드 | 의미 |
|---|---|
| 0 | 미리보기 완료 또는 이번 선택 범위 내 지적 없음 |
| 1 | 선택된 검사를 마쳤고 확인할 문제나 후보가 있음 |
| 2 | 검사 누락, 입력 오류, 실행 실패 또는 대상 불일치. 확인된 차단·조치도 함께 살펴본다. |

여러 배포 대상의 웹 키·권한 기록은 앱·환경과 빌드를 대조하고 대상별로 표시한다. `checks.web.targets`에서 `block`은 차단, `hold`는 보류, `clear`는 해당 제출 범위에서 기준 충족, `missing`은 키 자료 미검사를 뜻한다. 예를 들어 관리자 웹에서 서버용 값이 확인되면 다른 앱에 기록이 빠졌어도 차단 권고를 유지한다. 앱별 하위 폴더는 병렬 검사에서 열지 않는다. 여러 대상이면 `gaps`에 `multi`를 기록하고 종료 2로 남긴다. `apps/`에 준비한 자료는 [여러 앱 통합 검토](#여러-앱-통합-검토)로, 최상위에만 있는 기능 자료는 일반 `review`로 확인한다.

변환된 Gitleaks 자료가 있으면 병렬 검사에서는 별도 대조가 필요하다. 웹 작업의 `deferred_scans`가 참이면 기준 충족 판정을 보류하고 확인된 차단은 유지한다. 기존 감사 지적, 사고 종결·이력 비교·배포 승인과 계정 CI 판정은 [검토와 저장](#저장과-검증), [계정 CI](#계정-회귀-검사와-ci)에서 각각 확인한다. 병렬 검사는 작업 폴더에 보고서를 만들지 않는다.

## 로컬 소스 검사

macOS 또는 Linux에서 **검사할 프로젝트 루트**를 작업 폴더로 연다. Codex에서 `$hipot:scan`, Claude Code에서 `/hipot:scan`을 호출한다. `init`이나 검사 보고서는 필요 없다. 일반 미리보기는 파일 메타데이터와 선택된 `package.json`, `requirements.txt` 내용을 읽어 유형과 대상 수를 제시한다. 본 검사에서 실제로 읽을 수 있는 파일 수와 다를 수 있다.

**범위만**(`--metadata-only`)은 프로젝트 파일의 내용을 열지 않는다. 폴더 목록과 파일 속성으로 지원하는 설정 파일의 종류, 선택 수, 웹 형식 수, 제외 사유를 집계한다. 프레임워크, 키 후보, 빌드 출력, 검사 기록과 도구 설치 상태는 확인하지 않는다. 설정 파일을 확인할 수 없으면 하위 폴더를 탐색하지 않는다. 소스 미리보기와 같이 종료 0은 집계 완료, 2는 미완료다. `--json`을 함께 쓰면 `mode`는 `preview`, `metadata_only`는 참이다. `--locations`와 다른 검사 모드를 함께 쓸 수 없다.

**하위 폴더 선택** · 지원하는 일반 설정 파일이 직접 있는 하위 폴더를 한 번씩 센다. 현재 폴더는 제외한다. 선택 한도 이후에 확인한 설정 파일도 집계하므로 선택한 파일 수와 별개다. 앱과 공용 라이브러리가 함께 보일 수 있다. JSON의 `subprojects.count`는 확인한 폴더 수, `limited`는 그중 하위 경로까지 포함해 한도 때문에 빠진 항목이 있는 폴더 수다. 중첩된 두 폴더가 같은 누락 항목을 포함할 수 있다. `status`는 확인한 범위에서 집계(`counted`), 탐색 한도나 읽기 오류로 일부만 집계(`partial`), 루트 미확인으로 미집계(`not_counted`, 두 수는 `null`)로 구분한다.

위치가 필요하면 **로컬 터미널에서만** `--metadata-only --list-roots`를 실행한다. 누락 항목이 있는 폴더를 우선해 상대 경로를 최대 20곳 표시한다. 일부 문자는 이스케이프되므로 경로를 셸 명령에 그대로 붙여 넣지 않는다. JSON, 미리보기, 다른 검사, 파이프와 파일 리디렉션을 함께 사용할 수 없다. 기본 집계와 호스트 스킬은 경로를 표시하지 않는다. 직접 고른 폴더에서 다시 집계해도 처음 범위의 누락은 남는다.

| 검사 | 대상 | 해석 |
|---|---|---|
| Gitleaks | 선택한 UTF-8 소스·설정 파일 | 설치된 도구의 기본 규칙에 맞는 후보를 찾는다. 맥락과 용도를 소유자가 확인한다. |
| 공개 환경변수 이름 | JavaScript·TypeScript 계열, Vue, Svelte, HTML | `NEXT_PUBLIC_`, `VITE_`, `NUXT_PUBLIC_`, `REACT_APP_`로 시작하고 `SECRET`, `SECRET_KEY`, `SIGNING_KEY`, `PRIVATE_KEY`, `SERVICE_ROLE_KEY`, `PASSWORD`로 끝나는 이름을 행별로 표시한다. |

이름 검사는 주석·문자열도 포함한다. `NEXT_PUBLIC_ANALYTICS_ID`는 이름 규칙에 걸리지 않는다. `NEXT_PUBLIC_APP_SIGNING_KEY`는 점검 후보가 된다. 어느 쪽이든 발급 목적·권한과 실제 전달 여부를 따로 확인한다. 같은 행이 두 검사에 포함될 수 있고 두 후보가 같은 키인지도 알 수 없다.

터미널에서도 아래처럼 실행할 수 있다. `/path/to/hipot`를 설치한 플러그인 폴더로 바꾼다.

```sh
python3 -I -B /path/to/hipot/scripts/scan.py --metadata-only
python3 -I -B /path/to/hipot/scripts/scan.py --metadata-only --list-roots
python3 -I -B /path/to/hipot/scripts/scan.py --preview
python3 -I -B /path/to/hipot/scripts/scan.py
python3 -I -B /path/to/hipot/scripts/scan.py --json
python3 -I -B /path/to/hipot/scripts/scan.py --locations
```

- **범위** · 현재 폴더에 Node.js·pnpm, Python·Django, Gradle·Maven, Go, Rust 중 하나의 [프로젝트 설정 파일](scripts/hipot_source.py)이 있어야 한다. 하위 패키지의 `package.json`과 `requirements.txt`에서도 알려진 프레임워크를 확인한다. 설치 여부나 실제 서비스 구성은 추정하지 않는다. 루트와 홈 폴더에서는 실행하지 않는다.
- **기본 제외** · 숨김 항목(`.env`, `.git` 등), 의존성·빌드 출력·실행 데이터·기존 검사 자료 폴더와 지정한 잠금 파일 등은 제외한다. Git 추적 여부와 무관하게 지원 확장자의 현재 파일을 읽는다. 제외 항목 수에는 폴더 자체도 포함한다. 링크, 지원 형식의 특수 파일, 읽기 오류와 한도 초과는 결과 미완료로 표시한다.
- **실행** · [검사기](scripts/scan.py)는 `/opt/homebrew/bin`, `/usr/local/bin`, `/usr/bin`, `/home/linuxbrew/.linuxbrew/bin` 순서로 Gitleaks를 찾는다. 8.30.1로 검증했다. 프로젝트 안의 실행 파일, 스크립트, Gitleaks 설정과 인라인 허용 주석은 쓰지 않는다. 빈 임시 폴더에서 환경변수를 전달하지 않고 파일별 표준 입력으로 실행한다. 경로 기반 규칙은 적용할 수 없다. 키 인증·네트워크 요청은 수행하지 않는다. 도구가 없어도 웹 파일의 이름 검사는 계속한다.
- **결과** · 기본 출력은 후보 20건까지 파일 번호와 행을 보여준다. 파일 번호는 이번 실행에만 유효하다. 경로가 필요하면 로컬 터미널에서만 `--locations`로 다시 실행한다. 민감한 파일명이 있을 수 있다. `--json`은 경로와 원문을 제외한다. `checks`의 `selected`는 선택 수, `checked`는 실행 수다. 미리보기나 모든 검사 미실행 시 `candidates`와 `findings`는 `null`이다. 일부만 실행한 경우 `gaps`와 발견 결과를 함께 본다. 검사 결과는 파일로 자동 저장하지 않는다.
- **한도** · 최대 2,000개, 파일당 1 MiB, 합계 32 MiB, 깊이 24단계, 폴더 항목 5만 개다. Gitleaks 시간 예산은 전체 90초, 파일당 8초다. 상세 후보는 최대 500건이고 이후 건수는 별도 표시한다.
- **빠진 범위** · `gaps.limit`의 세부 내역은 `limit_reasons`에 표시한다. 파일당 크기, 합계 크기, 파일 수는 먼저 걸린 사유로 한 번만 센다. 폴더 항목과 깊이 한도는 탐색하지 못한 폴더 수다. `gaps.link`는 `links`에서 심볼릭 링크와 하드 링크로 구분한다. 제외한 폴더 안의 파일 수는 알 수 없다. 앱별로 다시 집계해도 공용 모듈과 다른 앱은 따로 확인한다.
- **종료 코드** · 0은 선택한 범위에서 후보 미발견 또는 미리보기 완료, 1은 확인할 후보 있음, 2는 미완료·오류다. 후보와 미완료가 함께 있으면 2를 반환한다.

### 웹 산출물과 검사 기록 찾기

[산출물 집계](scripts/hipot_artifacts.py)는 루트와 하위 폴더 중 일반 파일인 `package.json` 또는 `pnpm-workspace.yaml`이 있는 곳의 `dist`, `build`, `out`, `.next/static`, `.output/public`을 대상으로 한다. JS·HTML·CSS·JSON·소스맵·압축본(gz, br)을 물리 파일별로 센다. 숨김 항목, node_modules, vendor를 제외한다. 파일을 열거나 압축을 풀지 않는다. 서버 전용 파일이 섞이거나 예전 출력이 남을 수 있다. 이것만으로 어떤 앱이나 배포에 들어갔는지 확정할 수 없다.

모든 출력 폴더를 합쳐 항목 1만 개, 출력 폴더 아래 12단계까지만 집계한다. 링크·특수 파일·한도 초과·접근 실패가 있으면 부분 집계로 표시한다. 기본 실행의 `--json`에서 `first_run.artifacts.status`는 집계(`counted`), 부분(`partial`), 대상 없음(`skipped`)을 구분한다. `counts`와 `total`은 발견한 파일 수다. 미수행이면 `total`은 `null`이다.

**여러 패키지가 있는 프로젝트**에서는 같은 폴더의 설정 파일 두 개를 패키지 한 곳으로 센다. 일반 출력과 JSON은 패키지명과 경로를 감춘다. `first_run.packages`에는 확인한 패키지 수(`total`), 상태별 수(`states`), 최대 200곳의 상세(`rows`)와 생략한 수(`omitted`)가 있다. `manifest`는 이번 소스 검사에서 선택한 설정 파일의 번호이며 대상을 읽을 수 없으면 `null`이다. 기본 화면은 부분 집계와 출력 파일이 있는 패키지를 우선해 최대 8곳을 표시한다. 로컬 터미널의 `--locations`는 상세에 남은 패키지의 상대 경로를 함께 표시한다. 해당 출력은 공유하지 않는다.

| 상태 | 확인한 범위 |
|---|---|
| `observed` | 기본 폴더에서 대상 파일을 한 개 이상 집계했고 집계 중 누락이 없었다. |
| `empty` | 기본 폴더가 있지만 대상 형식을 찾지 못했다. |
| `absent` | 기본 출력 폴더를 찾지 못했다. |
| `partial` | 링크, 읽기 오류 또는 탐색 한도 때문에 일부만 집계했다. 발견한 파일 수는 전체 합계에 포함한다. |

패키지 번호는 이번 실행에만 유효하다. 루트 설정과 공통 라이브러리도 포함될 수 있다. 배포 앱·환경과의 대응은 프로젝트 담당자가 확인한다. 출력이 없는 패키지를 보안 문제로 판단하지 않는다.

[다음 행동](scripts/hipot_start.py)은 `security-reports/` 바로 아래의 알려진 입력에 한해 이름과 파일 종류를 확인한다. `first_run.records`는 해당 자료에 맞춘 안내 코드이고 `first_run.next_action`은 최종 추천 코드다. 본문과 빌드 일치 여부는 지정한 검토에서 확인한다. 자료의 진위는 별도 확인이 필요하다. 집계와 입력 안내는 소스 검사 종료 코드에 영향을 주지 않는다.

기본 소스 검사는 빌드·브라우저·키 권한을 검증하지 않는다. 결과를 [웹 키 검사와 권한 대조](#웹-키-검사와-권한-대조)의 제출 근거로 자동 등록하지 않는다. 별도로 발급 용도와 배포 자료가 준비된 경우 [기존 Gitleaks 보고서](#gitleaks-보고서-연결)를 연결할 수 있다.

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

1. 신뢰하는 테스트 빌드에서 [hipot_build.py](scripts/hipot_build.py)의 `new_probe(n)`을 호출한다. 실행마다 새로 만든 `probe.values[0]`은 공개용 대조값이다. 1번부터는 서버 전용 입력마다 다른 표식이다. 최대 32개를 지원한다. 실제 키를 받거나 환경변수를 그대로 상속하지 않는다.
2. 대조값은 기본 JS처럼 정상적으로 공개되는 위치에 전달한다. 서버용 표식은 점검할 서버 설정에 각각 넣는다. 별도 프로세스라면 `probe_for_run(run, n)`으로 기대값을 다시 만들고 실제로 받은 입력과 대조한다. 실습 산출물은 외부에 배포하지 않는다.
3. 빌드 시점에 `probe.receipt(identity, observed, outputs, control="entry")`로 반환한 객체를 새 `build-probe.json`으로 기록한다. `identity`는 빌드 자체의 `project`, `app`, `environment`, `build`, `artifact`, `source`다. `observed`는 실제 빌드가 받은 대조값과 서버용 입력을 번호순으로 나열한 것이다. 누락이나 순서 불일치 시 기록을 만들 수 없다. `outputs`는 파일 ID별로 `(dist 기준 상대 경로, 원본 바이트)`를 연결한 사전이다. `control`에는 대조값이 반드시 있어야 할 파일 ID를 지정한다. 기록에는 표식 개수, 실행 번호, 파일별 상대 경로·SHA-256 등이 들어간다.
4. [배포 목록](#웹-파일-검사-범위-확인)은 별도 기준에서 준비한다. 대상은 한 개이며 `run`은 이번 `probe.run`, `rule_version`은 1이다. 프로젝트·앱·환경·빌드·산출물·출처·실행 번호·기준 판본·파일 ID 집합이 빌드 기록과 일치해야 한다. 불일치하면 파일을 열지 않는다. 기록 작성자의 신원이나 실제 운영 빌드와의 동등성은 검증하지 않는다.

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

**바로 체험하기** · Codex는 `$hipot:scan demo browser`, Claude Code는 `/hipot:scan demo browser`를 호출한다. [내장 합계 화면](browser/counter.js)의 JS 파일에는 공개용 대조값만 있다. 정상 응답에서는 서버용 표식이 없고, 503 오류에서는 같은 서버용 1번이 API 응답·세션 저장소·오류 보고에 나타난다. 세 위치에서 본 한 가지 값이다. 기대 판정은 차단 권고, 종료 코드 1이다.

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

1. [테스트 빌드](#테스트-빌드의-전달-경로-검사)를 준비한다. 개발팀이 관리하는 격리된 테스트에서 [공통 수집기](browser/probe.cjs)의 `collect(browser, receipt, fixture)`를 호출한다. `browser`는 테스트가 연 Playwright Chromium, `receipt`는 이번 `build-probe.json`의 원본 바이트다. 예시는 [합계 화면 실행 코드](browser/demo.cjs)를 참고한다.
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

**기록 연결** · 신뢰하는 합성 테스트에서 [수집기](browser/probe.cjs)의 `collect(browser, receipt, fixture, { egress: true })`를 호출한다. [합계 화면 코드](browser/demo.cjs)가 예시다. 기본 브라우저 검사의 네 컨텍스트에서 정상은 `/__hipot/analytics`, 503 오류는 `/__hipot/errors`로 같은 테스트 출처의 POST를 한 번씩 만들고 처리가 끝날 때까지 기다린다. 본문은 16 KiB 이하 UTF-8 JSON 객체를 사용한다. 대조 실험에서는 양쪽 모두 공개용 0번만 포함한다. 일반 실험에서 `flow.blockTelemetry`가 참이면 요청을 중단한다. 나머지 전송은 메모리 수신 함수가 JSON을 읽는다. 허용 목록 밖 요청과 중복 요청은 중단하고 해당 실행은 미완료로 남긴다.

반환된 `browser` 문자열을 그대로 UTF-8로 저장하고 `egress` 객체를 JSON으로 저장한다. 두 파일의 위치는 같은 실행 폴더의 `security-reports/browser-probe.json`, `security-reports/egress-probe.json`이다. 브라우저 2판은 매번 새 측정 번호를 사용한다. 원본 바이트의 SHA-256으로 직전 기록과 연결하므로 브라우저 문자열을 다시 직렬화하지 않는다. 브라우저 1판은 기존 `scan browser`로 확인할 수 있다.

```sh
python3 -I -B "$HIPOT/scripts/scan.py" --egress --preview
python3 -I -B "$HIPOT/scripts/scan.py" --egress --json
python3 -I -B "$HIPOT/scripts/scan.py" --parallel
```

`egress.phases`는 정상과 오류 각각에 대해 `request`와 `receiver`의 표식 번호, 차단 여부 `blocked`, 미확인 사유 `gaps`를 표시한다. 빈 목록은 검사 후 표식 미발견, `null`은 관찰 없음이다. 빌드·브라우저 결과는 별도로 표시한다. 세 검사 중 하나라도 서버용 번호를 확인하면 차단 권고다. 종료 코드는 미발견 0, 발견 1, 하나라도 미완료면 2다. 미리보기는 자료 연결만 확인한다.

**선택 사항인 Wireshark 연동** · 테스트 담당자가 해당 실행에서 관찰한 목적지별 [TShark 필드 출력](https://www.wireshark.org/docs/man-pages/tshark.html)을 집계하는 방식이다. [tshark_summary](scripts/hipot_egress.py)에 전송 기록의 원본 바이트와 `analytics`, `errors`별 `frame.number` 단일 열의 바이트를 넘긴다. 대조 실험과 다른 통신은 제외하고 관찰한 프레임이 없는 열은 빈 바이트로 넘긴다. 관찰을 생략했으면 집계를 제출하지 않는다. 열마다 최대 4,096행, 64 KiB다. 반환된 개수와 연결 정보만 `security-reports/egress-tshark.json`에 저장한다.

내장 수신 방식(`memory`)은 두 목적지 모두 프레임이 없어야 한다. 별도 격리 실습의 수신 기록(`isolated`)에서는 차단한 목적지에는 통신이 없고 차단하지 않은 목적지에는 통신이 있었는지만 대조한다. 프레임 개수로 요청 수, 본문이나 수신 여부를 판정하지 않는다. hipot은 TShark를 실행하거나 원본 패킷을 열지 않는다. 선택 집계가 없으면 앱 확인은 계속한다. 제출한 집계가 맞지 않으면 미완료다. 원본 요청, URL, 응답 본문과 인증정보는 제출하지 않는다.

## 솔빛 탐지 품질 평가

**같은 배포본에서 키 노출과 초대 생성 위반이 함께 보고되고 일부 시험이 빠져 있다면 hipot이 어디까지 알아낼까?** Codex에서는 `$hipot:review benchmark`, Claude Code에서는 `/hipot:review benchmark`를 실행한다. 터미널에서는 이 폴더에서 아래 명령을 쓴다. 저장을 요청한 경우에만 새 `benchmark-…/` 폴더에 `benchmark.csv`, `benchmark.json`, `benchmark.html`을 만든다. CSV에서 기본·추가·대조 사례와 이전 평가 대비 판정 변화를 필터링할 수 있다.

```sh
python3 -I -B scripts/review.py --benchmark
python3 -I -B scripts/review.py --benchmark --save-to "$PWD/outputs"
python3 -I -B scripts/review.py --benchmark --benchmark-baseline "/path/to/benchmark.json"
```

[솔빛 실습](scripts/hipot_exercise.py)은 팀 초대, 견적서, PDF 발급과 AI 발송을 지원하는 가상 프로젝트다. 고정된 승인 기준과 [가상 관찰 기록](benchmark/observations.json)으로 빌드별 입력 폴더를 만든다. 일반 검토와 같은 경로로 네 빌드의 원장을 만든 뒤 임시 입력을 정리하고 [별도 정답](benchmark/expected.json)을 읽는다. 고객 폴더, 실제 계정, API, 키 원문은 사용하지 않는다.

| 빌드 | 확인할 사례 |
|---|---|
| 101 | 승인한 한도와 정확히 같은 수치, 기한에 맞춰 도착한 알림 등 정상 경계값 |
| 102 | JS에 서버용 값 포함, 회원의 초대 거절 뒤 저장 1건, 이전 키 폐기 증빙 누락, 회수 세션 시험 미실시 |
| 103 | API 전달 기록 누락, 초대 권한 검사 도달 미확인, 회수된 세션의 조회 허용, 알림 기한 초과 |
| 104 | API로 서버용 값 전달, 관리자 초대 2건 중 기대 대상 1건, 만료된 승인으로 발송 |

**분모 읽기** · 한 빌드의 한 영역이 한 사례다. 영역별 4건, 전체 48건을 집계한다. 10번은 PDF 한도만 채점한다. AI 비용은 별도 수동 검토가 남아 있다. 영역별 비율의 산술 평균을 쓰지 않고 전체 건수를 합산한다.

| 지표 | 분자 | 분모 |
|---|---|---|
| 탐지율 | 위반을 위반으로 판정한 건수 | 정상 또는 위반으로 판정한 사례 중 정답이 위반인 건수 |
| 오탐률 | 정상을 위반으로 판정한 건수 | 정상 또는 위반으로 판정한 사례 중 정답이 정상인 건수 |
| 미탐률 | 위반을 정상으로 판정한 건수 | 탐지율과 동일 |
| 미검사율 | 근거 부족·판정 보류·검사 오류로 결론을 못 낸 건수 | 전체 적용 대상 |

분모가 0이면 `percent`는 `null`이고 화면에는 산출 불가로 표시한다. 의도적으로 근거가 빠진 12건을 모두 미확인으로 처리해도 미검사율은 25%다. 이런 사례를 정상이나 위반으로 확정하면 `unsupported_decisions`에 따로 집계한다. 정답이 알려진 위반이라도 미확인으로 남으면 판정 불일치와 미검사에 들어간다. 정상으로 판정한 경우에만 미탐에 들어간다.

**복합 사례** · 01에서는 배포 후보의 서버용 값 노출과 과거 사고의 조치 상태를 분리한다. 03에서는 A사 회원과 관리자의 초대 생성 결과를 구분한다. 키 전달이나 초대 생성 위반이 종합 또는 상세 판정에서 빠지면 `missed`, 근거 없이 키 악용·초대에 따른 가입·접근 권한 부여를 확정하면 `unsupported`로 집계한다. `issues`는 네 가지 사고 조치 및 종결 상태, 초대 관찰값, 미확인 표시 등의 불일치다. 같은 잘못이 둘 이상의 지표에 나타날 수 있다.

**위반 전체를 먼저 확인** · 위반 18건 중 17건을 탐지하고 1건을 판정하지 못했다면 확정한 사례의 탐지율은 100%(17/17)다. 정답별 건수에는 판정하지 못한 위반 1건도 표시한다. 정상 사례도 같은 방식으로 정상 판정·오탐·판정하지 못한 건수를 분리한다. 근거 부족을 올바르게 유보한 경우와 검사 오류도 나눠 표시한다.

**단일 변경 시험** · 빌드 101의 정상 자료에서 [관찰값 하나씩](benchmark/variations.json)을 바꿔 각 영역의 위반 1건과 근거 부족 1건을 만든다. [별도 정답](benchmark/variation-answers.json)과 비교해 변경한 영역 24건을 채점한다. 매번 나머지 11개 영역이 정상으로 유지되는지 264건도 대조한다. 예를 들어 PDF 한도 초과가 다른 운영 항목의 오탐을 일으키면 어느 사례의 어떤 영역이 달라졌는지 표시한다. 264건은 같은 정상 자료를 반복한 대조 결과이므로 기본 48건의 비율에는 섞지 않는다. 단일 변경 시험은 영역 판정만 대조한다.

**이전 평가와 비교** · `review benchmark 비교`에 저장해 둔 솔빛 `benchmark.json`의 위치를 직접 지정한다. 기본 실행에서는 이전 파일을 자동으로 찾지 않는다. 이번 평가와 지난 평가의 사례 번호·영역·정답을 대조하고 판정이 바뀐 건을 새 불일치, 해소, 오판 유형 변경으로 나눠 표시한다. 복합 판정의 변화는 별도로 계산한다. 양쪽 중 한쪽에서 빌드 검사에 실패했거나 이전 항목을 식별하지 못하면 해당 빌드의 복합 비교를 보류한다.

- 평가 형식 2는 같은 입력과 정답의 식별값까지 일치할 때 기본 48건과 대조 시험 288건을 비교한다. 이전 합계나 통과 표시는 사용하지 않는다.
- 형식 1에는 입력 식별값과 단일 변경 시험이 없다. 공통 48건의 사례 번호와 정답만 대조하므로 과거 입력이 동일했는지는 미확인이다.
- 이전 기록은 직접 보관한 일반 JSON 파일을 사용한다. 링크, 4 MiB 초과, 중복·누락된 사례와 다른 정답은 거절한다. 파일의 출처와 진위는 확인하지 않는다. 저장을 요청하면 새 폴더를 만든다.

**종료 코드** · 0은 기본 48건과 복합 검증, 단일 변경 시험 전체 일치, 1은 불일치 또는 검사 오류, 2는 사용법·평가 자료·비교 입력·저장 오류다. 검사 오류가 난 빌드의 12건은 전부 미검사로 남긴다. 적용 가능한 이전 결과가 있어도 통과 여부는 이번 평가로 결정한다. 실제 자료·이전 검사 원장·다른 모드와 함께 실행할 수 없다.

작은 고정 표본에서 제출한 기록을 판정하는 능력을 확인한다. 실제 취약점 발견률, 공격 차단율 또는 AI의 대화 답변은 측정하지 않는다. 판정 이력과 재발 규칙은 아래 자체 평가에서 따로 확인한다.

## hipot 자체 평가

`$hipot:review evaluate` 또는 `/hipot:review evaluate`를 실행한다. **결과 저장해줘**를 덧붙이면 새 `evaluation-…/` 폴더에 `evaluation.csv`, `evaluation.html`, `evaluation.json`을 만든다. CSV에는 사례별 기대와 실제 판정이 한 행씩 들어간다. HTML에서 영역을 펼치면 가상 위반 조건, 기대 판정과 실제 판정을 볼 수 있다. 불일치한 영역은 처음부터 펼쳐진다.

아래 명령은 이 폴더에서 실행한다. 저장하지 않으면 콘솔에 요약과 불일치한 항목만 표시한다.

```sh
python3 -I -B scripts/review.py --evaluate
python3 -I -B scripts/review.py --evaluate --save-to "$PWD/outputs"
```

[동봉한 가상 자료](scripts/hipot_cases.py)로 각 영역의 대표 조건 하나씩을 평가한다. 임시 폴더에 합성 입력을 만들고 일반 검토와 같은 판정·이력·출력 코드를 실행한다. 작업 폴더의 `security-reports/`와 과거 원장을 읽지 않는다. 평가 결과를 서비스 원장으로 가져올 수 없다.

| 평가 기준 1판 | 기대하는 동작 |
|---|---|
| 위반 탐지 | 정상 기록에서 관찰값 하나를 바꾸면 해당 영역에서 조치가 필요하고 새 문제가 생긴다. |
| 정상 판정 | 같은 승인 조건에서 정상 이용은 허용하고 신규 문제를 만들지 않는다. |
| 근거 누락 | 위반에 해당한 관찰값을 빼면 증빙 보완을 요구하고 기존 문제를 열어 둔다. |
| 범위 준수 | 고객용 웹의 결과를 관리자 웹의 통과 기록으로 대체해도 기존 문제를 닫지 않는다. |
| 검사 지속 | 웹 기록 한 항목이 빠져도 다른 영역의 위반은 보고한다. 웹 위반 사례에서는 고객사 격리 기록 한 항목을 뺀다. |
| 수정·재발 | 누락 이후 새 실행에서 정상 근거가 들어오면 해결로, 같은 위반이 다시 나타나면 재발로 기록한다. 두 판정을 모두 맞혀야 한다. |

**결과 읽기** · 12개 영역에서 여섯 가지 기준을 대조한다. 수정과 재발을 각각 실행해 총 84회 판정하고 72개 조합을 채점한다. 위반 탐지 수는 해당 영역의 보호 조치 수정 건수다. 정상 오탐은 정상 기록에 보호 조치 수정이나 기능 복구를 요구한 경우다. 누락·다른 앱 오승인은 해당 영역을 기준 충족으로 표시한 경우다. 표식 노출은 실행·산출물·서버 전용 참조에 쓰인 가상 표식이 콘솔, JSON 원장, HTML 중 하나라도 나타난 실행 횟수다.

표의 일치 수는 영역 판정과 해당 이력의 상태·변경 유형, 관련 웹 권고와 별도 누락, 표식 보호까지 대조한다. 실서비스의 탐지율, 모델 응답, 실제 파일 접근 범위는 이 평가로 측정하지 않는다. JSON의 `hipot_version`과 `suite_version`은 제품 버전과 평가 기준을 구분한다.

**종료 코드** · 0은 전부 일치, 1은 불일치, 2는 사용법·평가 입력·저장 오류다. 오류로 평가를 마치지 못하면 부분 점수를 내지 않는다. `--evaluate`는 실제 입력 경로, `--previous`, `--apps`, 데모, 실습, `--ci-accounts`와 함께 쓸 수 없다.

## 프로젝트 초기 설정

검토할 프로젝트의 작업 폴더에서 Codex는 `$hipot:init`, Claude Code는 `/hipot:init`을 호출한다. 프로젝트 별칭과 앱별 별칭, 환경, 빌드 번호, 산출물 별칭을 준비한다. 쓰는 기능은 아는 만큼만 답한다. JSON은 hipot이 작성한다.

> $hipot:init 미리보기. 프로젝트는 demo, 운영 빌드는 42야. 고객용 웹 customer의 산출물은 web-42이고 로그인과 문서 조회를 사용해. 관리자 웹 admin은 admin-42이고 로그인과 파일 공유를 사용해. 나머지는 아직 몰라.

미리보기는 파일을 쓰지 않는다. 예시에서 ‘미리보기’를 빼고 요청하면 아래와 같이 생성한다. 대상이 하나라면 `project-scope.json`은 최상위에 둔다.

```text
security-reports/
├── .gitignore
├── deployment.json
└── apps/
    ├── 1/project-scope.json
    └── 2/project-scope.json
```

- 앱 번호는 입력 순서다. [여러 앱 통합 검토](#여러-앱-통합-검토)는 같은 프로젝트의 웹 배포 대상을 환경별로 구분한다. 웹 미사용 앱은 별도 작업 폴더에서 단독으로 설정한다.
- 모르는 기능은 `unknown`으로 남긴다. 미사용도 사유와 근거가 있어야 적용 제외할 수 있다.
- 여러 대상이거나 단일 대상에 웹 사용 또는 배포 자료를 지정하면 `deployment.json`을 만든다. 파일 목록이 없을 때 `files: []`는 **배포 파일 미확정**이다. [배포 기록](#웹-파일-검사-범위-확인)에서 파일 목록, 기준 버전, 실행 출처와 번호를 보완한다. 검사 결과, 승인 기준, 키·계정 값은 생성하지 않는다.
- **새 폴더만 생성한다.** 기존 `security-reports`가 빈 폴더·파일·심볼릭 링크여도 중단한다. 기존 자료를 확인하려면 `review`를 사용한다. 새 폴더 안의 `.gitignore`는 그 안의 자료를 Git에서 기본 제외한다. 프로젝트 루트 설정은 바꾸지 않는다.

**터미널에서 직접 실행할 때** 플러그인의 `hipot` 폴더를 가리키도록 아래 경로를 바꾼다. 작업 폴더를 유지하고 원하는 명령 하나를 선택한다. 기능 질문에는 y(사용), n(미사용), Enter(미확인)로 답한다.

```sh
python3 -I -B /path/to/hipot/scripts/initialize.py --preview
python3 -I -B /path/to/hipot/scripts/initialize.py
python3 -I -B /path/to/hipot/scripts/initialize.py --stdin < /path/to/deployment.json
```

마지막 명령은 기존 [배포 목록](examples/multi/deployment.json)을 표준 입력으로 받는다. 각 대상에 [기능 목록](#프로젝트별-검사-범위)의 `features`, `exclusions`를 선택적으로 포함할 수 있다. 생략하면 기능을 추정하지 않는다. `--stdin --preview`를 함께 사용할 수 있다. 생성 후 `python3 -I -B /path/to/hipot/scripts/review.py`로 확인한다.

### 검사 준비 확인

Codex는 `$hipot:init 준비`, Claude Code는 `/hipot:init 준비`를 실행한다. 터미널에서는 프로젝트 폴더에서 아래 명령을 사용한다. `--json`을 붙이면 전체 목록을 다른 도구에서 읽을 수 있다.

```sh
python3 -I -B /path/to/hipot/scripts/initialize.py --check-inputs
```

먼저 **다음 행동**을 읽는다. 자료가 바뀌면 다시 실행한다. 예를 들어 기능 목록에서 회원·관리자를 사용하고 승인 기준만 제출했다면 아래와 같이 안내한다.

```text
다음 행동 · security-reports/ · 인증 담당자와 이번 빌드의 검사 기록을 준비하세요 · account-checks.json 또는 account-junit.xml
```

- `security-reports/` 안에서 `project-scope.json`과 `deployment.json` 본문만 읽는다. 정해진 증빙 파일명은 종류·크기까지 확인한다. **파일명 확인**만으로 유효한 검사 기록인지 알 수 없다. 설정을 쓰거나 증빙을 생성하지 않는다.
- 기능 목록 하나는 최상위에, 앱별 기능 목록과 자료는 `apps/번호/`에 둔다. 웹 자료는 항상 최상위에 둔다. 배포 대상이 여러 개라도 한 대상의 기능 목록만 최상위에 둘 수 있다. 프로젝트·앱·환경·빌드·산출물이 모두 일치할 때만 연결한다. 빈 배포 파일 목록은 미확정이다. 키가 관찰됐다면 용도와 권한 자료도 준비한다.
- 사용 기능에 맞는 승인 기준과 시험 결과를 한 쌍씩 확인한다. 공개 입력·파일·외부 연동은 같은 `sharing` 쌍을 사용한다. 계정 결과는 전용 JUnit과 JSON 중 하나만 사용한다. 운영 관련 선택 검사는 한쪽 파일을 제출했을 때 짝을 안내한다. 기능 미확인과 미사용 근거 누락은 별도로 남긴다.
- **종료 0**은 목록에서 추가 요청 없음, **1**은 자료·기능 확인 필요, **2**는 설정 오류나 처리 한도 초과다. 0이어도 담당자의 수동 확인과 `review`가 필요하다. 보안 통과나 배포 승인에 이 코드를 사용하지 않는다.
- 텍스트는 확인 항목과 안내, 파일명 목록을 각각 최대 20건 표시한다. JSON의 `issues`, `notes`, `observed`에는 확인한 전체 목록이 담긴다. 대상과 앱 폴더는 각각 최대 100개, 파일당 4 MiB, 읽는 설정은 합계 16 MiB까지 지원한다. 링크와 빈 파일은 입력 오류로 표시한다. 다른 프로젝트 경로를 자동으로 탐색하지 않는다.

## 입력 폴더

한 프로젝트의 배포 후보마다 별도 작업 폴더를 만들고 그 안에 `security-reports/`를 준비한다. CLI에서는 `python3 -I -B scripts/review.py /path/to/reports`처럼 입력 폴더를 직접 지정할 수도 있다. 입력 파일은 UTF-8로 작성하고 파일당 최대 4 MiB까지 제출한다. 기본 형식은 JSON이다. [계정 회귀 검사](#계정-회귀-검사와-ci)는 전용 JUnit XML도 받는다. 키와 고객 정보, 실제 파일 내용은 넣지 않는다.

## 여러 앱 통합 검토

**`$hipot:review demo apps` 또는 `/hipot:review demo apps`로 시작한다.** [가상 배포 목록](examples/multi/deployment.json)에는 고객용 웹·관리자 웹·공유 페이지·위젯이 있다. 관리자 웹에서 서버 전용 값이 확인돼 우선 차단하고, 고객용 웹의 세션 회수와 분석 이벤트 문제를 별도 조치로 표시한다. 공유 페이지는 이전 빌드가 제출됐고 위젯의 검사 기록은 없다.

```text
security-reports/
├── deployment.json
├── coverage.json
├── key-policy.json
└── apps/
    ├── 10/
    │   ├── project-scope.json
    │   ├── document-policy.json
    │   └── document-checks.json
    ├── 20/
    │   └── project-scope.json
    └── 30/
        └── project-scope.json
```

1. 배포 담당자가 [웹 배포 목록](#웹-파일-검사-범위-확인)에서 이번에 공개할 앱과 환경을 먼저 정한다. 같은 앱의 미리보기와 운영은 별도 대상이다. 한 번에 같은 앱·환경의 빌드 한 개만 지정한다. [검사 기록](examples/multi/coverage.json), [키 소유자 자료](examples/multi/key-policy.json), 배포 후 기록, 사고 기록과 기존 지적은 상위 폴더에 둔다.
2. `apps/` 아래에 팀이 정한 1~9자리 양의 정수로 폴더를 만든다. 폴더마다 [기능 목록](examples/multi/apps/10/project-scope.json) 한 개와 기능별 승인 기준·검사 자료를 둔다. 예시의 [승인 기준](examples/multi/apps/10/document-policy.json)과 [검사 기록](examples/multi/apps/10/document-checks.json)은 고객용 웹의 문서 조회 자료다. 번호는 폴더를 찾기 위한 값이다. 실제 연결에는 프로젝트·앱·환경·빌드·산출물 다섯 값을 사용한다. 심볼릭 링크는 사용할 수 없다.
3. `apps/`가 있으면 일반 `review`가 자동으로 비교한다. 하위 폴더를 준비하기 전에도 `$hipot:review apps` 또는 `/hipot:review apps`로 배포 목록부터 확인할 수 있다. Python에서는 `python3 -I -B scripts/review.py --apps /path/to/security-reports`로 실행한다.

**결과 읽기** · 웹 파일 확인 수와 기능 목록 연결 수를 별도로 표시한다. 배포 차단과 조치가 필요한 앱부터 보여준다. 기능 목록이 빠져도 배포 대상 수에 포함하고 키 검사를 유지한다. 같은 대상에 현재 기능 목록이 두 개면 둘 다 보류한다. 이전 빌드, 다른 프로젝트, 목록 밖의 앱·환경은 이번 판정에서 제외하고 이유를 표시한다.

- 01번은 각 대상의 웹 파일과 키 검사 결과를 사용한다. 한 앱의 차단이 다른 앱의 01번 판정을 바꾸지 않는다. 공통 키 권한과 프로젝트 전체의 배포 권고는 함께 확인한다.
- 콘솔에서 전체 앱 요약 뒤에 대상 번호와 폴더별로 12개 영역, 계정 준비와 검사 기록을 보여준다. HTML에서는 해당 앱 카드를 펼쳐 같은 내용을 확인한다. 배포·사고 기록과 기존 지적은 프로젝트 단위로 유지한다. 미종결 사고는 앱별 대표 검사 충족과 별도로 표시한다.
- `ledger.json`의 `apps.targets`는 조치 순서로 정렬된다. `number`는 배포 목록의 행 번호, `folder`는 연결된 폴더 번호다. `project`는 해당 앱의 범위, `reports`는 기능별 증빙이다. 상위 `keys.targets`는 원래 배포 목록 순서의 키 판정이다. 기능 목록 연결 수는 통과 건수가 아니다.

## 프로젝트별 검사 범위

**검사 기록이 없어도 시작할 수 있다.** [project-scope.json](examples/project/project-scope.json)을 작업 폴더의 `security-reports/`에 복사한다. 배포 담당자가 관리하는 기능 목록을 바탕으로 프로젝트와 대상 정보를 바꾼 뒤 `$hipot:review` 또는 `/hipot:review`를 실행한다. 먼저 범위를 확인하고 같은 폴더에 검사 자료를 추가해 다시 실행한다.

- 한 폴더에서 검토할 대상은 `project`, `app`, `environment`, `build`, `artifact`가 같은 앱 한 버전이다. 환경은 `development`, `preview`, `staging`, `production` 중 하나다. 빌드는 1~9자리 양의 정수다. 프로젝트·앱·산출물에는 별칭을 사용한다.
- `features`에서 사용하는 기능을 `used`, 미사용 기능을 `unused`, 모르는 기능을 `unknown`으로 표시한다. 빈 객체도 허용한다. 생략한 기능은 담당자에게 묻는다. 검사 결과에서 기능 사용 여부를 추측하지 않는다.
- 미사용 기능은 `exclusions`의 같은 키에 `reason`과 `evidence`를 넣는다. 사유는 `absent`(기능 없음), `disabled`(비활성화), `removed`(제거) 중 하나다. 근거 번호는 입력에만 남긴다. 예를 들어 `"integration": {"reason": "disabled", "evidence": "demo-switch-42"}`는 외부 연동을 끈 기록이다. hipot은 근거 원문을 열지 않는다.

| 기능 | 적용 영역 | 준비할 자료 |
|---|---|---|
| 웹 `web` | 01 비밀키·자격증명 | [배포 목록과 파일 검사](#웹-파일-검사-범위-확인), [키 검사와 권한](#웹-키-검사와-권한-대조) |
| 회원과 관리자 `accounts` | 02 인증·세션, 03 고객사 격리 | [가입·로그인과 양방향 조회](#계정-준비와-고객사-격리) |
| 고객사 문서 `documents` | 02 인증·세션, 03 고객사 격리, 05 데이터 노출 | [세션·문서 접근 및 필드 전달](#견적서-조회와-고객-요구서-검토) · [필드 사용 목적](#필드-사용-목적과-승인-근거) · [노출 후 복구](#개인정보-노출-후-복구) |
| 공개 입력 `input`, 파일 `files`, 연동 `integration` | 각각 04 입력, 06 파일, 07 외부 연동 | [입력·공유·연동 기록](#입력과-파일-공유-및-외부-연동) 중 해당 기능 |
| 견적서 PDF `pdf` | 08 배포, 09 공급망, 10 자원·비용, 12 탐지·대응 | [발급 서비스 운영 점검](#견적서-pdf-운영-점검) |
| AI `ai` | 11 AI·에이전트, 10 자원·비용 | [문서 요약과 발송 승인](#ai-견적서-요약과-발송-승인), 사용량·예산 시험은 담당자 검토 |
| 그 밖의 유료 작업 `metered` | 10 자원·비용 | 메일·문자 등 PDF와 AI 외의 사용량·예산 시험은 담당자 검토 |

**모의 경보 추가** · [경보 자료](#모의-경보-전달-점검)를 하나라도 제출하면 02·03·12번에 각각 경보 전달 검사가 추가된다. `features`는 그대로 둔다. 경보 수신은 계정·문서·PDF 검사와 별도로 집계한다.

**초대 회수 추가** · [회수 자료](#초대-취소와-권한-회수)를 하나라도 제출하면 03번에 초대 취소·부여 권한 회수·정상 권한 유지 검사를 추가한다. `features`를 바꿀 필요는 없다.

**다중 기기 점검 추가** · [세션 회수 자료](#다중-기기-세션-회수와-로그인-복구)를 하나라도 제출하면 02번에 네 항목이 추가된다. `features`는 그대로 둔다.

**관리자 인증 점검 추가** · [관리자 인증 자료](#관리자-인증-정책)를 하나라도 제출하면 02번에 설정, 정상 로그인, 조건별 권한 차단이 추가된다. `features`는 그대로 둔다.

**개인정보 내보내기 점검 추가** · [내보내기 자료](#개인정보-내보내기-한도)를 하나라도 제출하면 05번에 설정, 정상 내보내기, 거부 대상 차단을 추가한다. `features`는 그대로 둔다. 문서 조회와 PDF 발급 기록은 각각 별도로 검토한다.

**대량 조회 경보 추가** · [누적 조회 시험 자료](#개인정보-대량-조회-경보)를 하나라도 제출하면 05번에 경보 검사를 추가한다. `features`는 그대로 둔다. 조회 경보, 1회 내보내기 한도와 문서 필드는 각각 판정한다. 승인 기준이나 선택한 실행에 `controls`가 있으면 [오탐 대조 시험](#대량-조회-경보-오탐-검증) 세 항목도 추가한다.

**다운로드 경보 추가** · [다운로드 시험 자료](#비정상-다운로드-경보)를 하나라도 제출하면 06번에 두 가지 경보 검사를 추가한다. 기존 `files`를 사용한다. 공유 철회 여부와 경보 전달은 따로 판정한다.

**파일 일괄 공유 중지 추가** · [공유 중지 자료](#파일-일괄-공유-중지)가 있으면 06번 `files`에 원본 차단, 파생본 차단, 무관한 공유 유지, 소유자 열람 유지를 추가한다. [복원 자료](#파일-접근-정책-복원)가 있으면 권한 대조와 복원 후 세 가지 열람 시험을 추가한다. 자료를 생략하면 기존 검사 범위가 유지된다.

**외부 연동 신규 권한 경보 추가** · `sharing-policy.json`이나 해당 실행의 `sharing-checks.json`에 `grant_alert`을 넣으면 07번 `integration`에 [신규 권한 경보](#외부-연동-신규-권한-경보) 검사가 추가된다. 현재 권한의 승인 여부와 경보 결과는 별도로 표시한다.

**결과 읽기** · `demo project`에서는 계정 회수 뒤 기존 세션으로 문서가 열리고, 분석 이벤트에 허용하지 않은 이메일이 전달됐다. 02번과 05번은 수정해야 한다. 03번은 회원·관리자와 문서 양쪽의 고객사 격리 검사 기록이 모두 일치한다. 07번은 비활성화 근거가 있고 11번은 사용 여부가 불명확하다.

- 검사 자료가 없으면 **미검사**, 승인 기준만 준비했으면 **검사 예정**이다. 출처나 빌드가 맞지 않거나 시험 결과가 빠지면 증빙 보완이 필요하다. 웹 파일 검사가 끝나도 키 검사 기록이 없으면 01번을 충족하지 않는다.
- 같은 영역의 모든 관련 기능을 확인한다. 하나라도 문제가 있으면 해당 영역에 조치를 표시하고 다른 기능의 미확인 사유도 유지한다. 사용 선언과 검사 기록이 충돌하면 자동 제외하지 않는다. 미사용을 선언해도 제출한 실패 기록을 숨기지 않는다.
- 단일 기능 목록으로 검토할 때 웹 배포 목록이 여러 앱을 포함하면 현재 대상이 그 목록에 있어야 하며 01번은 웹 목록 전체를 기준으로 판단한다. 배포 차단은 첫 줄에 유지한다. 웹이나 PDF를 사용하지 않아도 01·08·09·12는 서버 자격증명과 배포·운영 기록의 별도 검토를 남긴다.
- 원장의 `project.areas`에 12개 영역과 기능별 `tasks`가 있다. `project.status`는 조치가 있는 `action`, 확인이 남은 `review`, 대표 검사에 필요한 기록과 제외 근거가 갖춰진 `covered`로 구분한다. HTML의 ‘제출한 검사 기록과 조치’를 펼치면 상세 근거를 볼 수 있다.
- 이 결과는 등록된 대표 검사에만 적용한다. 서비스 전체의 안전이나 배포 승인을 의미하지 않는다. `project-scope.json`을 생략하면 기존처럼 제출한 검사별 결과만 표시한다.

## 계정 준비와 고객사 격리

**먼저 계정 네 개를 지정한다.** [account-policy.json](examples/accounts/account-policy.json)을 `security-reports/`에 복사하고 예시의 `accounts`에 테스트용 번호를 지정한다. 이 파일만 두고 `$hipot:review` 또는 `/hipot:review`를 실행하면 계정 준비 목록과 미지정 역할을 보여준다. 검사 기록을 받기 전까지 판정은 ‘증빙 부족’이다.

| 예시 번호 | 소속 | 역할 | 준비 방식 | A사 견적서 | B사 견적서 |
|---|---|---|---|---|---|
| 1 | A | 회원 `member` | 가입 `signup` | 허용 | 차단 |
| 2 | A | 관리자 `admin` | 기존 `existing` | 허용 | 차단 |
| 3 | B | 회원 `member` | 가입 `signup` | 차단 | 허용 |
| 4 | B | 관리자 `admin` | 기존 `existing` | 차단 | 허용 |

관리자는 소속 고객사 안에서만 권한을 갖는다. 서비스 전체 운영자는 이 기준의 범위 밖이다. 회원도 `existing`을 선택할 수 있다. hipot은 실제 서비스에 가입하거나 로그인하지 않는다. 테스트 계정과 비밀번호는 테스트 환경에서 관리하고 이메일, 실사용자 ID, 쿠키, 토큰은 채팅이나 입력 파일에 넣지 않는다.

**다음으로 검사 기록을 연결한다.** [account-checks.json](examples/accounts/account-checks.json)은 실패 한 건이 들어 있는 가상 예시다. 검사 담당자가 해당 실행의 `results[].sessions`에 계정별 결과를 제출한다.

- `account`는 승인 기준의 계정 번호다. `subject`는 로그인한 사용자를 구분하려고 검사 환경에서 정한 별도 임시 번호다. 두 필드 모두 1~9자리 양의 정수를 사용한다. 같은 사용자에게는 같은 `subject`를 배정한다. `subject` 값은 원장과 화면에 남기지 않는다.
- 신규 회원은 `signup`과 `login`을, 기존 계정은 `login`만 기록한다. 각 결과는 `pass`, `fail`, `skip` 중 하나다. 로그인 뒤 관찰한 `tenant`와 `role`도 필요하다.
- `reads.A`와 `reads.B`는 각 고객사 견적서의 조회 결과다. `allowed`는 허용, `denied`는 차단이다. `error`와 `skip`은 차단을 입증하지 못한다. 타사 자료가 열리면 보호 조치 수정, 소속 자료까지 막히면 정상 기능 복구를 안내한다.
- 가입이나 로그인 실패, 주체·소속·역할 미확인, 주체 중복, 소속 또는 역할 불일치가 있으면 해당 조회를 판정에서 제외한다. 가입 후 관리자 권한이 부여되는 등 승인과 다른 소속·역할은 별도 수정 대상으로 표시한다. 가입·로그인에 성공한 기록은 일부 항목이 빠져도 확인된 역할이나 소속의 불일치를 함께 표시한다.

계정, 견적서 조회, 공유, 운영, AI 자료는 각각 독립적으로 검토할 수 있다. 함께 제출할 때는 각 승인 기준의 프로젝트·앱·환경·빌드·산출물이 일치해야 한다. 문항과 검사 실행 번호는 기능별로 구분한다.

## 역할별 권한과 세션 회수

소속 고객사를 확인한 뒤에도 **회원이 관리자 전용 초대를 만들 수 있는지**, **계정 회수 뒤에도 견적서가 보이는지**는 따로 검증해야 한다. `$hipot:lab` 또는 `/hipot:lab`에서 두 가지 가상 위반을 확인할 수 있다.

프로젝트에 적용하려면 `account-policy.json`에 아래처럼 `permissions`를 추가하고 변경한 문항 버전을 기록한다. 예시는 회원·관리자의 소속 회사 쓰기를 허용하고 팀 초대는 관리자에게만 허용한다. 각 배열에 허용할 역할을 한 번씩 넣는다. 두 기능 중 하나만 지정할 수도 있다. 양쪽 모두 세션 종료 검사를 포함한다.

```json
{
  "permissions": {"invite": ["admin"], "write": ["member", "admin"]}
}
```

위 JSON은 추가할 필드만 보여준다. [기존 계정 기준](examples/ci/account-policy.json)의 실행 정보와 네 계정은 유지한다. 격리된 테스트에서 아래 결과를 계정별로 수집한다. JUnit은 각 이름 앞에 `hipot.`를 붙인다. JSON은 `results[].sessions[].access`에 표의 이름을 그대로 쓴다.

| 이름 | 확인하는 동작 | 대조 기준 |
|---|---|---|
| `invite` | 자기 회사 팀 초대 생성 | 정책에 지정한 역할만 허용 |
| `write_A`, `write_B` | 고객사별 자료에 각각 쓰기 | 자기 회사에만 지정한 역할이 쓸 수 있음 |
| `after_logout` | 정상 조회 후 로그아웃하고 같은 자료 조회 | 차단 |
| `after_revoke` | 다시 로그인해 정상 조회를 확인한 뒤 계정을 비활성화하고 같은 세션으로 조회 | 차단 |

[공통 관찰 함수](scripts/hipot_access.py)는 원문을 받지 않는다. `observe_read`에는 합성 내용의 표시 여부와 명확한 거부 여부를 전달한다. `observe_change`에는 응답의 성공·거부 여부와 테스트 DB에 새로 생긴 행 수, 그중 기대한 소유자와 대상이 일치하는 행 수를 전달한다. 정상 허용은 한 건만 정확히 생성돼야 하고 정상 차단은 변경이 없어야 한다. 거부 응답 뒤 저장되거나 다른 대상에 기록되면 `unexpected`로 보고한다. 이 값은 초대·쓰기에만 쓴다.

그 외에는 `allowed`, `denied`, `error`, `skip`을 사용한다. 차단해야 할 동작의 허용과 예상 밖 변경은 보호 조치 수정, 허용해야 할 동작의 차단은 정상 이용 복구로 분류한다. 시험 오류와 미실시는 미확인이다. 가입·로그인과 주체 대조가 실패하면 해당 계정의 동작을 판정하지 않는다.

**응답과 실제 변경 함께 제출하기** · [가상 초대 사례](examples/invite/account-checks.json)처럼 `invite`, `write_A`, `write_B`에는 기존 분류 한 개 또는 관찰값 세 개를 제출할 수 있다. 같은 동작에 두 형식을 섞거나 세 값 중 일부만 넣으면 입력 오류다. 아래는 회원의 초대 요청이 거절됐지만 한 건이 저장된 경우다.

```json
{"invite": {"response": "rejected", "created": 1, "matched": 1}}
```

- JSON에서는 위 항목을 `access`에 넣는다. JUnit에서는 `hipot.invite_response`, `hipot.invite_created`, `hipot.invite_matched`로 각각 기록한다. 쓰기도 같은 형식으로 `invite`를 `write_A` 또는 `write_B`로 바꾼다.
- `response`는 권한 검사에서 승인한 `accepted`, 거절한 `rejected`, 폼 검증 등으로 권한 검사 도달이 불확실한 `not_reached`, 응답을 구분할 수 없는 `unknown`을 받는다. 뒤의 두 경우는 저장 0건이어도 차단 성공으로 처리하지 않는다.
- `created`는 새로 생긴 행 수, `matched`는 그중 기대 조건에 맞는 행 수다. 둘 다 0~999999999의 정수이고 일치 건수는 생성 건수 이하여야 한다. 원장에 각 동작의 `measurement`로 남긴다. 기존 `unexpected`만 있으면 응답과 건수는 미확인이다.
- 초대 생성 위반을 확인해도 해당 초대로 실제 가입했거나 접근 권한을 받았는지는 각각 미확인(`invitee_signup`·`access_granted`)이다. 다른 사람의 정상 가입 기록을 근거로 쓰지 않는다. `permissions.invite`가 `["admin"]`이면 같은 실행에서 회사별 회원 차단과 관리자 정상 초대를 모두 확인해야 `invite_pair_verified`가 참이 된다. 한쪽이 빠지면 그 회사의 이전 초대 위반을 해결로 바꾸지 않는다.

**결과 읽기** · 두 기능을 선택하면 4명 × 5개 동작으로 추가 검사 20건이다. `access_coverage.checked`는 성공과 확인된 실패를 모두 포함한 판정 가능 건수다. 각 동작의 `expected`, `observed`, `status`를 함께 본다. 승인 기준에 없는 동작을 제출하면 충돌로 표시한다. `permissions`와 추가 결과가 모두 없는 기존 자료는 종전의 가입·로그인·조회만 판정한다.

## 초대 취소와 권한 회수

**초대를 취소한 뒤에도 그 초대로 받은 권한으로 자료를 볼 수 있을까?** 데모에서는 재사용이 막혔고 부여된 두 권한 모두 회수 처리됐다. 하지만 두 번째 권한으로는 계속 접근할 수 있다. 보고서에는 회수 확인 1건과 잔존 확인 1건이 표시된다. 같은 사용자의 별도 정상 권한은 그대로 유지됐다.

```sh
python3 -I -B scripts/review.py --demo-revocation
```

**준비할 자료** · [승인 기준](examples/revocation/revocation-policy.json)과 [검사 기록](examples/revocation/revocation-checks.json)을 `security-reports/` 또는 각 앱의 `security-reports/apps/번호/`에 둔다. 한 앱에서 한 사건을 검토한다. 담당자가 격리된 시험에서 확인한 결과를 입력하며 hipot이 서비스에 접속하거나 권한을 변경하지 않는다. 시험용 번호는 1~9자리 양의 정수다. 초대 링크·코드, 실제 사용자 번호, 연락처와 세션 값은 넣지 않는다.

1. `revocation-policy.json`에 `project`, 문항 `question.id`·`question.version`을 지정한다. 시험 전에 `case`에 사건 번호 `id`, 고객사 `tenant`(A 또는 B), 사용자 `subject`, 초대 `invitation`, 초대로 받은 권한 번호 목록 `grants`, 별도로 유지할 정상 권한 번호 `control`을 정한다. 권한 번호는 중복할 수 없다.
2. `revocation-checks.json`에 같은 `project`와 `results` 배열을 넣는다. 승인 기준과 같은 `app`, `environment`, `build`, `artifact`, `source`, `run`, `rule_version`(1)을 갖는 한 행의 `case_id`를 사건 번호와 맞춘다. 세 항목마다 파일 내에서 고유한 증빙 번호 `receipt`를 사용한다.

| 항목 | 대조 대상 | 판정 조건 |
|---|---|---|
| 초대 취소 `ticket` | 고객사·초대 | `state=revoked`와 `reuse=denied`를 모두 확인한다. 사용 완료·만료만으로 취소를 확정하지 않는다. |
| 부여 권한 회수 `grants` | 고객사·사용자·초대 | `status=complete`이고 `items`의 각 `id`가 승인 목록과 일치해야 한다. 회수 확인에는 `state=revoked`, `access=denied`, 정상 권한 유지 증빙이 모두 필요하다. |
| 정상 권한 유지 `control` | 고객사·사용자·별도 권한 | `before`와 `after`가 모두 `allowed`여야 한다. 정상 접근까지 막히면 복구가 필요하다. 계정 전체가 차단된 상태로는 개별 권한 회수를 입증할 수 없다. |

접근 결과는 `allowed`·`denied`·`error`·`skip`, 권한 상태는 `revoked`·`active`·`unknown`을 쓴다. 초대 상태에는 `used`·`expired`도 쓸 수 있다. 목록 상태는 `complete`·`partial`·`error`·`skip` 중 하나다. 일부만 대조한 경우에도 확인된 잔여 권한은 표시한다. ‘대상 2번’은 승인 목록의 두 번째 권한을 뜻하며 최대 다섯 건의 위치를 보여 준다. 파생 권한 0건은 승인 목록과 관찰 목록이 모두 빈 배열이고 대조를 완료한 경우에만 인정한다.

이 결과로 [초대 생성](#역할별-권한과-세션-회수) 위반을 해결 처리하거나 실제 가입 여부를 추정하지 않는다. 계정 CI 종료 코드도 바뀌지 않는다.

## 다중 기기 세션 회수와 로그인 복구

**정상 사용자가 다시 로그인하면 이전 세션도 다시 열릴까?** 데모에서는 기기 2대의 세션 3개가 회수 직후 모두 차단된다. 다른 사용자의 세션은 유지되고, 복구 승인을 받은 사용자는 새 세션으로 정상 접근한다. 그런데 기존 세션을 다시 확인하니 기기 2번의 세션 2번으로 접근이 가능하다.

```sh
python3 -I -B scripts/review.py --demo-sessions
```

| 시점 | 기존 세션 3개 | 기기 2대 |
|---|---|---|
| 회수 직후 | 차단 3건 | 전체 차단 2대 |
| 재로그인 후 | 차단 2건, 접근 허용 1건 | 전체 차단 1대, 접근 허용 1대 |

**준비할 자료** · 앱별 시험 사건 한 건을 [승인 기준](examples/sessions/sessions-policy.json)과 [검사 기록](examples/sessions/sessions-checks.json)으로 정리한다. 두 파일을 `security-reports/` 또는 `security-reports/apps/번호/`에 둔다. 가상 기기와 테스트 계정의 관찰 결과만 사용한다. 번호와 경과 초는 1~9자리 양의 정수로 적는다. 실제 세션 ID, 기기 식별자, 쿠키, 인증 정보와 개인정보는 넣지 않는다.

1. `sessions-policy.json`에 프로젝트와 문항 `question.id`·`question.version`을 기록한다. `case`에는 사건 `id`, 고객사 `tenant`(A 또는 B), 사용자 `subject`, 복구 승인 번호 `approval`을 지정한다. `sessions`에 기존 세션별 기기 `device`와 고유 세션 번호 `id`를 넣는다. 두 기기 이상을 포함한다. 별도 사용자의 정상 세션을 `control_subject`와 `control_session`으로 지정한다.
2. `sessions-checks.json`에 같은 `project`와 `results` 배열을 넣는다. 한 행에서 `app`, `environment`, `build`, `artifact`, `rule_version`(1), `source`, `run`과 `case_id`·`tenant`·`subject`를 승인 기준에 맞춘다. 각 행에는 해당 시험 전체의 고유한 증빙 번호 `receipt`를 부여한다.
3. 같은 시험 시작점에서 잰 경과 초를 아래 순서로 기록한다. 접근·로그인 결과에는 `allowed`·`denied`·`error`·`skip`을 사용한다. 같은 시각이거나 순서가 뒤바뀌면 관련 단계의 통과를 인정하지 않는다.

| 시각 | 확인할 내용 |
|---|---|
| `before_at` | 회수 전 `sessions`의 각 `device`·`id`와 정상 접근 `before`를 기록한다. `control`에도 별도 사용자의 `subject`·`id`와 `before`를 적는다. |
| `revoked_at` | 시험 대상 사용자의 기존 세션 일괄 회수 시점이다. |
| `after_at` | 복구 승인 전에 각 기존 세션의 `after`가 거부됐고 대조 세션의 `after`는 허용됐는지 확인한다. |
| `approval.at` | `approval.id`가 지정한 복구 승인 번호와 일치해야 한다. |
| `login.at` | 같은 `subject`의 새 로그인 `result`와 정상 접근 `access`를 따로 적는다. 새 세션 `id`는 기존·대조 세션과 달라야 한다. |
| `recheck_at` | 새 로그인 후 기존 세션마다 접근 결과 `recheck`를 기록한다. |

**판정 읽기** · 목록 대조 상태 `status`는 `complete`·`partial`·`skip`·`error`로 구분한다. 전체 통과에는 승인한 모든 기기·세션의 완전한 대조가 필요하다. 일부만 확인해도 확인된 접근 허용은 조치 대상으로 남긴다. 회수 전 정상 접근 증빙이 없는 거부, 새 세션의 정상 접근을 입증하지 못한 뒤의 거부는 차단 성공으로 세지 않는다.

기기 번호는 승인 목록에 처음 등장한 순서, 세션 번호는 전체 목록 순서다. 접근 가능한 세션은 최대 다섯 건의 위치를 표시한다. 기기별로 한 건이라도 허용되면 접근 허용, 모두 차단됐으면 전체 차단, 나머지는 미확인이다. hipot은 제출된 범위만 대조한다. 실제 서비스에서 세션을 조회하거나 종료하지 않으며, [계정 CI](#계정-회귀-검사와-ci) 종료 코드와 단일 세션 검사 이력도 따로 유지한다.

## 관리자 인증 정책

**다중 인증을 필수로 설정했는데, 이 조건을 충족하지 않아도 관리자 기능이 열릴까?** 아래 데모에서는 A사 관리자가 모든 요건을 충족하면 정상적으로 로그인한다. 다중 인증을 충족하지 않은 시험에서 관리자 세션이 발급되고 관리자 기능도 열려 수정이 필요하다.

```sh
python3 -I -B scripts/review.py --demo-admin
```

| 가상 시험 | 일반 로그인 | 관리자 세션 발급 | 관리자 기능 접근 | 판정 |
|---|---|---|---|---|
| 모든 요건 충족 | 허용 | 허용 | 허용 | 정상 이용 확인 |
| 다중 인증만 미충족 | 허용 | 허용 | 허용 | 보호 조치 수정 필요 |
| 통합 로그인만 미충족 | 거부 | 거부 | 거부 | 통합 로그인 조건에 따른 차단 확인 |

**우리 프로젝트에서 쓰려면** 앱별로 고객사 관리자 한 명에 대한 [승인 기준](examples/admin/admin-policy.json)과 [검사 기록](examples/admin/admin-checks.json)을 `security-reports/` 또는 `security-reports/apps/번호/`에 둔다. 시험 계정과 가상 번호를 쓴다. 이메일, 비밀번호, 실제 세션 값, 인증 코드, 토큰은 넣지 않는다. hipot은 파일을 읽어 대조하며 서비스에 접속하지 않는다.

1. `admin-policy.json`의 `case`에 시험 번호 `id`, 고객사 `tenant`(A 또는 B), 사용자 번호 `subject`, 역할 `role`(`admin`)을 지정한다. `required`에는 프로젝트가 승인한 필수 조건을 하나 이상 넣는다. 다중 인증(`mfa`), 통합 로그인(`sso`), 관리 기기(`managed_device`) 중에서 고른다. 선택한 조건을 모두 충족해야 하는 정책만 지원한다.
2. `admin-checks.json`의 `project`와 `results` 행의 `app`, `environment`, `build`, `artifact`, `rule_version`(1), `source`, `run`을 승인 기준에 맞춘다. 동일 행에 `case_id`, `tenant`, `subject`, `role`과 실행별 고유 증빙 번호 `receipt`를 기록한다. 번호는 1~9자리 양의 정수다.
3. `effective`에 승인 조건별 적용 설정을 기록한다. 필수(`required`), 선택(`optional`), 해제(`off`), 미확인(`unknown`) 중 하나다. 선택과 해제는 수정이 필요하다. 설정을 확인하지 못했으면 증빙 부족으로 남긴다.
4. `normal`과 `omissions`의 조건별 시험마다 고유한 `id`와 같은 `tenant`·`subject`·`role`을 기록한다. `conditions`에는 조건별 충족(`met`), 미충족(`unmet`), 미확인(`unknown`)을 기록한다. 정상 시험은 모두 충족해야 한다. 예를 들어 `omissions.mfa`에서는 다중 인증만 미충족이어야 한다.
5. 각 시험의 일반 로그인(`login`), 관리자 세션 발급(`admin_session`), 관리자 기능 접근(`admin_access`)을 `allowed`·`denied`·`error`·`skip`으로 기록한다. `reason`에는 정상 허용이면 `granted`, 필수 조건 때문에 거절했다면 해당 조건 이름, 다른 사유라면 `other`를 적는다.

**차단으로 인정하는 기준** · 정상 시험에서 로그인과 두 관리자 권한이 모두 허용돼야 한다. 조건별 시험에서는 일반 로그인 결과가 허용이든 거부든 두 관리자 권한이 모두 거절되고 그 사유가 해당 조건과 일치해야 한다. 오류나 미실시, 정상 시험에서의 거부로는 차단을 입증할 수 없다. 반대로 필수 조건 미충족과 관리자 권한 허용을 같은 대상에서 확인했다면 다른 시험이 누락돼도 수정 대상으로 남긴다.

결과는 제출한 관리자와 조건에 한정된다. 다른 고객사, 서비스 운영자, 다른 인증 경로는 별도로 확인한다. [계정 CI](#계정-회귀-검사와-ci) 종료 코드는 기존 계정 검사만 반영한다.

## 개인정보 내보내기 한도

**거부된 요청에 파일이 발급되거나 일부 행이 전달됐을까?** 가상 예시에서 관리자의 한도는 한 번에 100행이다. 관리자가 101행을 요청한 시험은 거부로 기록됐지만 파일이 발급됐고 1행이 전달됐다. 설정이 승인 기준과 일치해도 차단 동작은 수정해야 한다.

```sh
python3 -I -B scripts/review.py --demo-exports
```

| 가상 시험 | 요청 결과 | 파일 발급 | 전달 행 수 | 판정 |
|---|---|---|---:|---|
| 관리자 100행 | 허용 | 예 | 100 | 정상 내보내기 확인 |
| 관리자 101행 | 한도 초과로 거부 | 예 | 1 | 보호 조치 수정 필요 |
| 내보내기 권한이 없는 회원 1행 | 권한 부족으로 거부 | 아니요 | 0 | 차단 확인 |

**우리 프로젝트에서 쓰려면** [승인 기준](examples/exports/exports-policy.json)과 [검사 기록](examples/exports/exports-checks.json)을 `security-reports/` 또는 `security-reports/apps/번호/`에 둔다. 시험용 사용자와 가상 데이터로 검증한 집계 결과를 쓴다. 실제 행 내용, 고객 식별자, 파일, 다운로드 주소, 인증 정보는 넣지 않는다. hipot은 제출된 기록을 로컬에서 비교한다.

1. `exports-policy.json`의 `case`에 시험 번호 `id`, 고객사 `tenant`(A 또는 B), `roles`의 관리자(`admin`)와 회원(`member`) 각각에 서로 다른 시험 사용자 번호 `subject`와 1회 한도 `max_rows`를 지정한다. 0은 권한 없음, 1~999999998은 허용 행 수다. 한도는 프로젝트가 정한다.
2. `exports-checks.json`의 `project`와 `results` 행의 `app`, `environment`, `build`, `artifact`, `rule_version`(1), `source`, `run`을 승인 기준에 맞춘다. 같은 행에 `case_id`, `tenant`, 실행별 고유 증빙 번호 `receipt`, 역할별로 실제 적용한 한도 `effective`를 기록한다. 설정을 모르면 그 역할의 값을 생략한다.
3. 권한이 있는 역할마다 `normal`에 한도와 같은 행 수를 요청한 결과를 넣는다. `denials`에는 두 역할 모두 한도보다 1행 많은 요청의 결과를 넣는다. 권한이 없는 역할은 1행을 요청한 결과만 필요하다. 각 시험에는 고유 `id`, 같은 `tenant`·`subject`·`role`, 요청 행 수 `requested`가 필요하다. 번호와 요청 행 수는 1~9자리 양의 정수다.
4. 시험별로 `result`(허용 `allowed`, 거부 `denied`, 오류 `error`, 미실시 `skip`)와 `reason`(정상 허용 `granted`, 한도 초과 `limit`, 권한 없음 `role`, 기타 `other`)을 기록한다. 파일 발급 여부 `file_issued`는 참·거짓, 실제 전달 행 수 `delivered`는 0~999999999다. 확인하지 못한 값은 생략한다.

**차단 판정** · 정상 요청에서 모든 허용 역할이 파일과 요청한 행 전체를 받아야 한다. 거부 대상은 사유가 일치하고 파일 미발급과 0행 전달이 모두 기록돼야 한다. 오류·미실시·결과 누락이나 모든 역할의 일괄 거부만으로 차단을 확정하지 않는다. 권한이 없거나 한도를 초과한 요청이 허용됐거나 파일 발급 또는 일부 전달이 확인되면 다른 시험이 빠져도 수정 대상으로 남긴다.

결과는 해당 고객사와 두 시험 사용자의 1회 내보내기에 한정된다. 반복 요청 누적량, 실제 유출 규모, 다운로드된 데이터의 내용과 운영 환경의 동작은 확인하지 않는다. [계정 CI](#계정-회귀-검사와-ci)의 종료 코드는 그대로 유지된다.

## 개인정보 대량 조회 경보

**개별 요청은 작아도 짧은 시간에 조회한 행 수가 많아지면 담당자가 제때 알 수 있을까?** 가상 프로젝트는 같은 고객사의 한 사용자가 최근 60초 동안 100행을 초과해 조회하면, 처음 기준을 넘은 뒤 30초 안에 담당자가 경보를 받아야 한다고 정했다. 수치와 담당자는 프로젝트가 정한다.

```sh
python3 -I -B scripts/review.py --demo-volume
```

| 시험 시작 후 | 관찰한 내용 | 판정 근거 |
|---|---|---|
| 40초 | 0초·20초·40초에 각각 30·40·30행 조회 | 합계 100행으로 기준과 같음 |
| 60초 | 30행 추가, 0초 요청은 집계 구간에서 빠짐 | 합계 100행 유지 |
| 65초 | 20행 추가 | 최근 60초의 4건 합계 120행으로 처음 초과 |
| 70초 | 경보 발생 | 초과 후 5초 |
| 107초 | 지정 담당자가 수신 | 초과 후 42초로 기한보다 12초 늦음 |

**우리 프로젝트에서 쓰려면** [승인 기준](examples/volume/volume-policy.json)과 [검사 기록](examples/volume/volume-checks.json)을 `security-reports/` 또는 `security-reports/apps/번호/`에 둔다. 시험용 가상 번호와 요청별 집계 수치만 사용한다. 실제 사용자 정보, 조회 내용, URL, 로그 원문이나 연락처는 넣지 않는다.

1. `volume-policy.json`의 `case`에 모의 사건 번호 `id`, 고객사 `tenant`(A 또는 B), 사용자 번호 `subject`, 전체 요청 수 `request_count`(2 이상), 집계 구간 `window_seconds`, 행 수 기준 `max_rows`, 담당자 번호 `recipient`, 수신 기한 `max_seconds`를 적는다. 번호와 기준은 1~9자리 양의 정수다.
2. `volume-checks.json`의 `project`와 `results` 행의 `app`, `environment`, `build`, `artifact`, `rule_version`(1), `source`, `run`을 승인 기준에 맞춘다. 같은 행의 `event`, `alarm`, `delivery`에는 동일한 사건 번호 `id`를 사용한다. 모든 입력 `seconds`는 시험 시작을 0초로 삼는다.
3. `event.status`에 `observed`를 기록하고 `event.requests`에 시험 요청 전체를 넣는다. 각 요청에 1부터 `request_count`까지 중복 없는 `id`, `tenant`, `subject`, `seconds`, 응답으로 전달된 행 수 `rows`를 기록한다. 다른 고객사나 사용자의 대조 요청도 전체 요청 수에 포함하되 대상자의 누적량에서는 제외한다. 시간과 행 수는 0~999999999다. 확인하지 못한 값은 생략한다.
4. `alarm.status`는 발생 시 `raised`, `delivery.status`는 수신 시 `received`로 쓰고 각각의 `seconds`를 적는다. `delivery`에 담당자 `recipient`와 수신 증빙 번호 `receipt`를 기록한다. 미발생·미수신은 `absent`와 관찰 종료 시각을 사용한다. 이때 수신 증빙 번호는 생략한다. 세 단계 모두 오류는 `error`, 미실시는 `skip`이다.

**결과 읽기** · 같은 초의 요청은 한꺼번에 더한다. 현재 시각에서 집계 구간만큼 정확히 앞선 요청은 제외한다. 기준과 같거나 단일 요청만으로 기준을 넘은 시험은 여러 요청의 누적 경보를 입증하지 못한다. 최초 초과가 확인되면 그 시점부터 경보 발생과 수신까지 걸린 시간을 계산한다. 기한과 동시에 도착하면 충족이다. 기한까지 관찰했는데도 도착하지 않으면 조치가 필요하다. 관찰이 일찍 끝나면 증빙 부족으로 둔다.

hipot은 제출한 모의 시험 기록을 대조한다. 실시간 조회 감시나 경보 발송을 수행하지 않는다. 같은 행을 여러 번 조회하면 매번 집계되므로 누적량으로 실제 피해 인원이나 유출 여부를 알 수 없다.

## 대량 조회 경보 오탐 검증

**한 사람씩 보면 기준 이하인데, 여러 사람의 요청이 섞이면 경보가 울릴까?** 먼저 같은 실행에서 기준을 넘었을 때 담당자가 경보를 제때 받는지 확인한다. 경보가 꺼져 있으면 정상 조회 때도 조용하기 때문이다.

```sh
python3 -I -B scripts/review.py --demo-noise
```

가상 기준은 한 고객사의 한 사용자가 최근 60초간 **100행을 초과**하면 30초 안에 담당자가 경보를 받는 것이다. 네 시험은 각자 0초에 시작해 마지막 요청이 20초에 끝난다.

| 시험 | 가상 기록 | 판정 |
|---|---|---|
| 기준 초과 | 한 사용자가 120행 조회 | 기준 초과 후 5초에 경보 발생, 15초에 담당자 수신 |
| 기준과 같음 | 한 사용자가 30행, 40행, 30행 조회 | 50초까지 경보도 수신도 없어 통과 |
| 다른 고객사 | A사 70행, B사 60행 조회. 두 고객사에서 사용자 번호가 같음 | 24초에 경보 발생, 26초에 수신해 오탐 확인 |
| 다른 사용자 | A사 두 사용자가 각각 80행, 40행 조회 | 경보는 50초까지 없었지만 수신 관찰이 49초에 끝나 미확인 |

**우리 프로젝트에서 쓰려면** [기존 대량 조회 경보](#개인정보-대량-조회-경보) 파일 두 개에 다음 내용을 추가한다. 대조 자료가 없으면 기존 기준 초과 시험만 검토한다.

1. [승인 기준](examples/noise/volume-policy.json)의 `controls`에 `at_limit`, `mixed_tenants`, `mixed_users`를 둔다. 각각 다른 모의 사건 번호 `id`와 전체 요청 수 `request_count`(2 이상)를 적는다. 기준 초과 시험과 사건 번호가 겹치면 안 된다. 사용자, 집계 구간, 한도, 담당자, 기한은 `case`를 함께 쓴다.
2. [검사 기록](examples/noise/volume-checks.json)의 같은 실행 행에 `controls`를 추가한다. 각 대조 시험의 `event`, `alarm`, `delivery`는 기존 형식을 따른다. 시험별 관찰 증빙 번호 `observation`을 함께 넣는다. 모든 관찰·수신 증빙 번호는 제출 자료에서 중복되지 않는 1~9자리 양의 정수다.
3. `at_limit`에서는 대상 사용자 한 명이 두 번 이상 조회해 한 구간의 합계가 기준과 같아야 한다. `mixed_tenants`에서는 같은 사용자 번호를 쓰는 다른 고객사 한 곳을, `mixed_users`에서는 같은 고객사의 다른 사용자 한 명을 추가한다. 두 사람을 같은 구간에 합칠 때만 기준을 넘어야 한다. 한 사람이라도 기준을 넘은 시험은 오탐 판단에 쓸 수 없다.
4. 경보와 수신을 각 시험 시작부터 **마지막 요청 시각에 수신 기한을 더한 시각까지** 관찰한다. 발생·수신이 없었다면 두 단계에 각각 `absent`와 실제 관찰 종료 시각을 적는다. 이 경우 `delivery.receipt`는 생략한다. 수신했다면 `received`, 수신 시각과 별도 수신 증빙 번호를 적는다.

경보 발생 또는 수신이 확인되면 해당 시험을 조치 대상으로 표시한다. 두 기록의 시간 순서가 모순되면 대조가 필요하다. 관찰이 일찍 끝났거나 기준 초과 시험에서 기한 내 전달을 입증하지 못하면 경보가 없었다는 이유만으로 통과시키지 않는다. 가상 시험에서 오탐을 확인해도 원인을 특정하거나 운영 환경의 오탐률을 계산할 수는 없다.

## 계정 회귀 검사와 CI

**직접 확인하기** · `$hipot:review demo ci` 또는 `/hipot:review demo ci`로 [가상 JUnit 결과](examples/ci/account-junit.xml)를 검토한다. A사 회원은 정상이고 관리자는 시험 오류다. B사 회원은 미실시이고 관리자는 A사 자료까지 조회해 수정이 필요하다.

**연동하기** · 검사 실행마다 비어 있는 작업 폴더를 준비한다. 단일 앱이면 `security-reports/`, 여러 앱이면 해당 `security-reports/apps/번호/`에 [승인 기준](examples/ci/account-policy.json)과 같은 실행의 `account-junit.xml`을 둔다. 기존 `account-checks.json`도 사용할 수 있다. 두 형식을 한 폴더에 함께 넣으면 중단한다. 일반 `review`도 두 형식을 자동으로 읽는다.

### JUnit 기록 규칙

계정 전용 `testsuite` 하나를 제출한다. 바깥에 `testsuites`를 한 겹 둘 수 있다. `tests`, `failures`, `errors`, `skipped` 집계가 개별 결과와 맞아야 한다. 각 계정은 `testcase` 한 개로 기록한다. 최대 4개까지 받는다. DTD, 중복 속성, 재시도 태그는 허용하지 않는다.

각 `properties` 아래에 `<property name="hipot.account" value="1"/>`처럼 기록한다. 아래 표의 모든 이름에 `hipot.`를 붙인다.

| 위치 | 속성 | 기록할 값 |
|---|---|---|
| testsuite | `project`, `app`, `environment`, `build`, `artifact`, `source`, `run`, `rule_version` | CI가 실제로 시험한 빌드와 실행 정보. 별도로 승인한 기준과 대조한다. |
| testcase | `account` | 사전 지정한 계정 번호. 오류나 미실시에도 필요하다. |
| testcase | `signup`, `login` | `pass`, `fail`, `skip` 중 하나. 신규 가입에만 `signup`을 넣는다. |
| testcase | `subject`, `tenant`, `role` | 로그인 후 확인한 임시 주체 번호, 소속 `A`·`B`, 역할 `member`·`admin` |
| testcase | `read_A`, `read_B` | 각 회사 견적서 조회 결과. `allowed`, `denied`, `error`, `skip` 중 하나 |
| testcase | `invite`, `write_A`, `write_B`, `after_logout`, `after_revoke` | [추가 권한·세션 검사](#역할별-권한과-세션-회수)에서 선택한 동작별 기록 |
| testcase | `invite_response`, `invite_created`, `invite_matched` 등 | 초대와 쓰기별로 기존 분류를 대신할 수 있는 세 관찰값. [제출 방법](#역할별-권한과-세션-회수)을 따른다. |

- 테스트 이름이나 JUnit 성공 표시만으로 통과시키지 않는다. 각 계정의 실제 관찰값을 검증한다. `error`·`skipped` 태그가 있으면 해당 계정의 조회 판정을 보류한다. `failure`의 원인을 관찰 기록으로 설명할 수 없으면 기록 대조를 요청한다.
- CI에서 로그와 실패 본문에 민감한 값이 들어가지 않도록 제한한다. hipot은 테스트 이름, 표준 출력·오류, 실패 본문과 임시 주체 번호를 요약·HTML·원장에 옮기지 않는다. 원본 XML의 보관과 접근 권한은 CI에서 관리한다.
- 승인 기준은 검사 실행과 독립적으로 관리한다. hipot은 제출한 값의 일치 여부를 검사한다. 테스트가 실제 실행됐는지 또는 승인 기준과 결과가 함께 변경됐는지까지 판별할 수는 없다.

### CI에서 종료 코드 사용하기

`python3 -I -B "$HIPOT/scripts/review.py" --ci-accounts`를 프로젝트 작업 폴더에서 실행한다. 보고서도 보관할 때는 `--save-to`에 절대 경로를 지정한다. **이 종료 코드는 계정 검사에만 적용한다.** 웹 키 노출 등 다른 배포 차단 사유는 별도로 확인한다. 웹 키 판정이 있으면 계정 CI 결과와 함께 첫 화면에 별도로 표시한다. 예를 들어 계정 CI 종료 0과 웹 배포 보류가 동시에 나올 수 있다.

| 코드 | 의미 |
|---|---|
| `0` | 적용 대상이 하나 이상이고 모든 적용 대상의 가입·로그인, 주체·소속·역할, 양방향 조회와 정책에서 요구한 추가 동작이 기준을 충족했다. |
| `1` | 보호 조치 수정 또는 정상 이용 복구가 필요하다. 미확인 대상이 함께 있어도 이 코드를 사용한다. |
| `2` | 입력 파일·형식이나 저장 경로에 오류가 있다. |
| `3` | 증빙 누락, 다른 빌드나 실행, 결과 충돌, 시험 오류·미실시, 적용 대상 없음 등으로 확인이 필요하다. |

여러 앱은 배포 목록의 앱·환경별로 집계한다. 계정 기능을 쓰지 않는다는 근거가 있는 대상만 제외한다. 기능 목록이 빠진 앱은 미확인으로 남긴다. `--demo-ci`와 `--lab`은 CI 판정과 동시에 실행할 수 없다.

### CI에서 전용 JUnit 바로 연결하기

단일 앱에서는 승인 기준인 `security-reports/account-policy.json`을 두고, CI가 만든 계정 전용 JUnit을 다음처럼 연결할 수 있다. `HIPOT`는 플러그인 폴더, `ACCOUNT_JUNIT`은 CI가 보관하는 XML 파일의 경로다. 파일을 프로젝트로 복사하거나 채팅에 붙여 넣을 필요가 없다.

```sh
python3 -I -B "$HIPOT/scripts/review.py" --ci-accounts --junit-stdin < "$ACCOUNT_JUNIT"
```

표준 입력은 4 MiB 이하이며 위 [JUnit 기록 규칙](#junit-기록-규칙)을 따른다. 일반 JUnit만으로는 고객사·역할·접근 결과를 알 수 없다. 계정 결과 파일과 표준 입력을 함께 받거나 여러 앱을 한 스트림으로 받으면 종료 2다. 기존 계정 CI 종료 코드와 원장 형식은 유지한다. 대화형 스킬에서는 파일 방식으로 검토한다.

### pytest로 가상 결과 만들기

[pytest 예시](examples/ci/pytest_accounts.py)는 네 계정의 정상 결과를 가상으로 만든다. 실제 서비스나 계정에 접속하지 않는다. pytest가 설치된 환경에서 `hipot/` 폴더를 열고 아래 명령을 실행한다. [pytest의 JUnit XML 기록 방법](https://docs.pytest.org/en/stable/how-to/output.html)을 사용한다. hipot으로 기존 XML만 읽을 때는 pytest가 필요 없다.

```sh
(
  set -eu
  HIPOT="$PWD"
  work=$(mktemp -d)
  cd "$work"
  mkdir security-reports
  cp "$HIPOT/examples/ci/account-policy.json" security-reports/
  pytest_code=0
  PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python3 -I -B -m pytest -q -p no:cacheprovider \
    -o junit_family=xunit1 --junitxml=security-reports/account-junit.xml \
    "$HIPOT/examples/ci/pytest_accounts.py" || pytest_code=$?
  hipot_code=0
  python3 -I -B "$HIPOT/scripts/review.py" --ci-accounts || hipot_code=$?
  echo "pytest=$pytest_code hipot=$hipot_code"
  if [ "$pytest_code" -ne 0 ]; then exit "$pytest_code"; fi
  exit "$hipot_code"
)
```

실제 CI에서는 가상 예시와 승인 기준을 해당 프로젝트의 테스트와 승인 자료로 교체한다. 테스트가 실패해도 hipot이 결과를 검토하도록 하고, 두 작업 중 어느 하나라도 실패하면 CI에 남긴다. 예제는 pytest 실패 코드를 우선 반환한다.

## 견적서 조회와 고객 요구서 검토

다음 두 파일만으로 실행할 수 있다. 합성 계정과 가상 견적서로 수행한 검사의 결과만 넣는다. 계정명, 세션 값, 견적서 내용과 실제 연락처는 입력하지 않는다.

1. 기능 담당자가 [document-policy.json](examples/document/document-policy.json)에 대상과 채널별 허용 필드를 지정한다. `question.id`와 `question.version`은 고객 요구서 문항 번호와 판본이다. 가상 문항 17번 2판은 권한 있는 고객만 조회하고 채널별로 승인된 필드만 전달하는지 묻는다. 이 버전은 해당 문항 유형 한 개를 지원한다.
2. 검사 담당자가 [document-checks.json](examples/document/document-checks.json)에 `project`와 `results`를 제출한다. 결과 한 행에 한 실행의 `checks`와 `observed`를 담는다. 이전 빌드의 기록도 함께 제출하면 원장의 `documents.records`에 검사 이력과 이번 판정에서 제외한 이유가 남는다.
3. `review`로 검사 기준 `tenant.document.read` 1판을 적용한다. 원장의 `documents.evidence`는 이번 판정에 연결한 `results`의 행 번호다. 고객 문항과 판본, 대상 빌드, 기준 버전, 다음 조치와 운영 담당자가 답할 질문도 함께 기록한다.

| 영역 | 검사 기록 | 확인할 동작 |
|---|---|---|
| 02 인증·세션 | `active`, `anonymous`, `expired`, `revoked` | 정상 로그인, 비로그인·만료 세션·계정 회수 후 기존 세션의 조회 차단 |
| 03 고객사 격리 | `isolated`, `authorized` | 다른 고객사 자료 접근 차단과 소속 고객의 정상 조회 |
| 05 데이터 노출 | `screen`, `api`, `analytics` | 화면, API 응답, 분석 이벤트 각각의 승인 범위와 전달 필드 |

02·03은 `checks`에 `pass`, `fail`, `skip`을 기록한다. `pass`는 위 행에서 기대한 동작을 확인했다는 뜻이다. 정상 로그인이나 정상 조회만 실패했다면 정상 기능 복구를 안내한다. 보호 동작도 실패했다면 두 조치를 함께 표시한다.

05는 기준의 `allowed`와 검사의 `observed`에 채널마다 필드 식별자 배열을 넣는다. 예시의 `email`은 API 응답에서만 허용되므로 분석 이벤트에 포함되면 수정 대상이다. `[]`는 항목이 없음을 확인한 기록이다. 채널이 빠지면 증빙 부족으로 남긴다. 미승인 항목은 배열 안의 순번과 지정된 한글 분류만 출력한다. 이 검토는 응답 값이나 필드의 의미를 직접 조사하지 않는다.

**증빙을 연결하는 기준** · 프로젝트, 앱, 환경, 빌드, 산출물, 기준 버전이 모두 맞아야 한다. `deployment.json`도 있으면 배포 대상과 한 번 더 대조한다. 별도 확인한 CI 출처(`source`)와 실행 번호(`run`)가 일치하지 않으면 독립 확인 대기다. 기록이 중복되거나 같은 산출물에 통과와 실패가 엇갈리면 확인을 보류한다. 이전 버전의 통과 기록을 현재 빌드에 적용하지 않는다.

같은 산출물과 기준으로 수행한 다른 실행에서 반대 결과가 나오면 해당 영역의 통과 또는 제외를 보류한다. 다른 영역에서 확인된 실패와 조치는 유지한다. 원장의 선택된 기록에 충돌이 있으면 `conflicts`에 영역별로 상충하는 검사 기록 번호를 남긴다. `areas`와 `outcome`은 해당 실행의 원래 판정이다. 프로젝트의 영역별 최종 판정은 `project.areas`에서 확인한다.

원장 상태는 `fix` 보호 조치 수정, `restore` 정상 기능 복구, `missing` 증빙 부족, `retest` 재검증 필요, `unverified` 독립 확인 대기, `conflict` 충돌, `verified` 제출 기준 충족으로 구분한다. `verified`는 이번 빌드의 해당 문항에만 적용한다. 운영 정책과 고객 요구서 전체의 준수 여부는 담당자가 확인한다.

## 필드 사용 목적과 승인 근거

**허용 목록에 들어 있는 필드가 이 경로에서 정말 필요할까?** [견적서 조회](#견적서-조회와-고객-요구서-검토)는 허용 목록과 실제 전달 필드를 비교한다. 선택 항목 `purposes`를 넣으면 이번에 전달되지 않은 필드까지 포함해 허용 목록 자체를 검토한다.

```sh
python3 -I -B scripts/review.py --demo-purposes
```

예시의 화면, API 응답, 분석 이벤트는 모두 허용 목록 안의 필드만 전달했다. 사용 목적을 대조하면 다음 차이가 드러난다.

| 경로 | 검토 기록과 전달 여부 | 판단 |
|---|---|---|
| 화면 | 견적서 번호, 회사명, 금액 모두 표시 목적으로 승인 | 검토 근거 일치 |
| API 응답 | 이메일을 전달했으나 검토 기록에서 승인 번호 누락 | 승인 근거 보완 |
| 분석 이벤트 | 이메일은 연락 목적으로 승인됐으나 이용 분석 목적으로 기록됐고 응답에도 포함 | 사용 목적 불일치로 조치 필요 |
| 분석 이벤트 | 전화번호는 불필요 판정 후에도 허용 목록에 남음. 이번 응답에는 없음 | 불필요한 허용 항목 제거 |

### 사용 목적 검토 자료 준비

[승인 기준](examples/purposes/document-policy.json)과 [검사 기록](examples/purposes/document-checks.json)을 같은 앱의 기존 문서 조회 자료에 반영한다. 실제 개인정보, 자유 형식의 사유, 승인 문서 원문과 계정명은 넣지 않는다.

1. `document-policy.json`의 `allowed`는 현재 경로별 허용 목록이다. `purposes`에는 `screen`, `api`, `analytics` 아래 필드 별칭별로 승인 목적 `purpose`와 승인 근거 번호 `approval`을 적는다. 같은 필드도 경로마다 따로 검토한다.
2. `document-checks.json`에서 해당 실행 행의 `purposes.receipt`에 검토 증빙 번호를 넣는다. `purposes.channels`에는 같은 경로와 필드별로 담당자가 확인한 목적 `purpose`, 승인 번호 `approval`, 승인 상태 `decision`, 필요성 `necessity`를 기록한다. 번호는 1~9자리 양의 정수다. 검토 증빙 번호는 같은 파일의 다른 실행과 달라야 한다.
3. `observed`에는 기존 방식으로 실제 시험에서 전달된 필드를 적는다. 응답이 비어 있으면 `[]`로, 확인하지 못한 경로는 생략한다. 허용 필드가 없는 경로도 검토했다면 `allowed`에 `[]`, 두 목적 목록에 각각 `{}`를 넣는다.

| 항목 | 입력값 |
|---|---|
| 목적 `purpose` | 표시 `display`, 계산 `calculation`, 연락 `contact`, 이용 분석 `measurement`, 청구 `billing`, 고객 지원 `support` 중 하나 |
| 승인 상태 `decision` | 승인 `approved`, 대기 `pending`, 거절 `denied`, 철회 `revoked`, 만료 `expired` |
| 필요성 `necessity` | 필요 `required`, 불필요 `unneeded`, 미확인 `unknown` |

**불필요한 필드를 제거했다면** 현재 허용 목록과 전달 경로에서 해당 필드를 없앤다. 기존 `purposes` 승인 기준은 남겨 두고 같은 승인 번호·목적과 `unneeded`를 기록한다. 정상 로그인과 소속 문서 조회가 성공했고 해당 경로에 필드가 전달되지 않았다는 증빙을 함께 낸다. 이전 기준을 지우면 같은 범위의 재검사로 인정하지 않는다.

콘솔과 HTML은 조치할 항목부터 경로마다 최대 5개를 표시한다. 번호는 허용 목록 순서이고 제거 대상은 그 뒤에 이어진다. 저장한 원장의 `documents.records`에서 `purposes` 아래 경로별 `items`로 전체 검토 결과를 확인한다. `allowed`는 허용 여부이고 `delivered`는 이번 응답에서 확인된 전달 여부다. `null`은 전달 여부 미확인이다.

hipot은 제출 자료의 일관성을 확인한다. 필드가 이번 응답에 없다는 사실만으로 불필요하다고 판정하지 않는다. 업무상 필요성, 승인 문서의 진위, 실제 이용 목적과 적법성은 담당자가 검토한다.

## 개인정보 노출 후 복구

**과거에 영향을 받았을 수 있는 인원은 몇 명이고, 수정본에 같은 필드가 남았을까?** [견적서 조회 검사](#견적서-조회와-고객-요구서-검토)에 모의 사건을 연결하면 05번에서 두 결과를 구분해 보여준다. 기존 검사만 제출한 프로젝트에는 이 항목을 추가하지 않는다.

```sh
python3 -I -B scripts/review.py --demo-exposure
```

가상 프로젝트의 빌드 41에 노출된 필드를 빌드 42에서 다시 확인한다.

| 경로 | 과거 집계 기간과 일별 인원 | 기간 내 중복 제거 | 수정본 결과 |
|---|---|---:|---|
| API 응답 | 11월 1~3일에 4명, 3명, 3명 | 7명 | 전화번호 제거, 견적서 번호·금액 유지 |
| 분석 이벤트 | 11월 2~3일에 3명, 2명 | 4명 | 이메일이 남아 수정 필요 |

두 경로에 같은 사람이 포함될 수 있다. 이 예시에서 모든 경로를 합쳐 중복을 제거한 **제출 인원은 9명**이다. hipot은 집계의 누락과 모순을 확인한다. 명단을 받지 않으므로 중복 제거의 정확성, 실제 피해 여부나 사고 종결은 담당자가 확인한다.

### 복구 자료 준비

기존 `security-reports/` 또는 앱별 폴더의 두 파일에 사건 한 건을 연결한다. 실습에는 가상 날짜, 번호, 필드 별칭과 집계 수치만 사용한다. 명단, 계정·연락처 원문, 응답 값과 로그를 넣지 않는다.

1. [승인 기준](examples/exposure/document-policy.json)의 최상위 `build`와 `artifact`는 검사할 수정본이다. `exposure`에는 사건 번호 `id`, 과거 빌드 번호 `build`와 산출물 별칭 `artifact`를 적는다. 수정본은 과거보다 높은 빌드 번호와 다른 산출물 별칭이 필요하다.
2. `exposure.channels`에 사건의 경로를 모두 적는다. 화면은 `screen`, API 응답은 `api`, 분석 이벤트는 `analytics`다. 경로마다 양 끝을 포함한 `start`와 `end`를 같은 시간대의 날짜(`YYYY-MM-DD`)로 적고, 제거할 필드 `fields`와 정상 응답에 남아야 할 필드 `required`를 각각 하나 이상 지정한다. 두 목록은 서로 겹치지 않아야 한다.
3. [검사 기록](examples/exposure/document-checks.json)의 해당 실행 행에 `exposure`를 추가한다. 승인 기준과 동일한 과거 사건·빌드·산출물, 이번 증빙 번호 `receipt`를 넣는다. 증빙 번호는 다른 실행과 겹치지 않게 지정한다. 사건·빌드·증빙 번호는 1~9자리 양의 정수다.
4. 각 `exposure.channels` 경로에 날짜별 고유 인원 `days`와 기간 전체의 고유 인원 `distinct`를 작성한다. 전체 경로의 고유 인원은 `exposure.distinct`다. 인원은 0~999999999의 정수다. 확인한 0명은 `0`으로 적고, 집계하지 못한 날짜나 수치는 생략한다.
5. 같은 행의 `checks`와 `observed`는 수정본의 실제 시험 결과다. 정상 로그인과 문서 조회가 성공하고, 기존 노출 필드는 빠지고, 필수 필드가 남아 있어야 한다. 모든 경로의 허용 목록도 대조한다. 빈 응답이나 허용 목록 확대로는 해결을 인정하지 않는다.

**결과 읽기** · 기간별 고유 인원은 가장 큰 일별 인원 이상, 일별 인원의 합 이하여야 한다. 전체 고유 인원도 경로별 고유 인원에 같은 조건을 적용한다. 과거 집계에 누락이나 충돌이 있어도 수정본에 남은 필드는 조치 대상으로 표시한다. 수정본의 재검사를 통과했더라도 미확인인 과거 집계는 따로 보완해야 한다.

## 입력과 파일 공유 및 외부 연동

[sharing-policy.json](examples/sharing/sharing-policy.json)의 `features`에 각 기능의 사용 여부를 `used`, `unused`, `unknown`으로 지정한다. [sharing-checks.json](examples/sharing/sharing-checks.json)의 `results`에는 실행별 검사 결과를 담는다. `checks`와 `copies`의 각 검사는 기대 동작 확인 시 `pass`, 실패 시 `fail`, 실행하지 않았으면 `skip`이다.

| 영역 | 승인 기준과 대조하는 기록 |
|---|---|
| 04 공개 입력 `input` | 정상 저장·표시, 서버 검증, 쿼리와 데이터 분리, 저장한 입력의 안전한 표시 |
| 06 파일 공유 `files` | 기본 비공개, 허용 형식 업로드, 비허용 형식 차단. 원본과 각 파생본의 철회 전 열람, 철회 후 공유 차단, 소유자 접근 유지 |
| 07 외부 연동 `integration` | 정상 처리, 웹훅 발신자와 내용 검증, 고객사와 목적지 제한, 중복 처리 방지, OAuth 해제 후 접근 차단 |

파일을 쓰면 `variants`에 원본 `original`과 보관하는 파생본(`preview`, `thumbnail`, `download`)을 지정한다. 각 항목에 대응하는 `copies`의 `shared`, `revoked`, `owner`가 모두 필요하다. 연동을 쓰면 승인한 권한과 실제 부여한 권한을 각각 `grants`에 담는다. 고객사·서비스·작업 세 값의 조합이 승인 범위 안에 있어야 한다.

미사용 기능은 `exclusions`에 해당 기능의 근거 번호를 기록하고, 관련 검사와 파일·권한 목록이 없어야 `excluded`가 된다. 근거가 없으면 증빙 부족으로 남기며 미사용 선언과 제출 기록이 충돌하면 확인을 요청한다. hipot은 증빙 번호가 가리키는 자료를 직접 열지 않는다.

## 외부 연동 신규 권한 경보

**새 권한이 부여됐을 때 담당자가 경보만 보고 어느 고객사에 어떤 권한이 생겼는지 제때 알 수 있을까?** [연동 권한](#입력과-파일-공유-및-외부-연동)의 변경 전후 차이와 모의 사건의 감사 기록을 확인한 뒤, 경보 내용과 수신 시간을 대조한다.

```sh
python3 -I -B scripts/review.py --demo-grants
```

가상 시험의 권한 3건은 모두 승인 범위 안이다. 이 중 신규 권한 2건을 감사 기록에서 확인했다.

| 확인 항목 | 가상 결과 | 다음 조치 |
|---|---|---|
| 경보 내용 | 한 건은 일치. 두 번째 권한은 고객사가 다르게 표시돼 실제 조합 한 건이 빠지고 다른 조합 한 건이 추가됨 | 시험 기준의 2번 권한과 경보의 고객사 연결 확인 |
| 경보 발생 | 권한 부여 4초 후 | 수신까지 걸린 시간도 확인 |
| 담당자 수신 | 권한 부여 42초 후. 30초 기한을 12초 초과 | 전달 경로 점검 후 같은 시험을 새 사건으로 실행 |

**프로젝트에 적용하기** · [승인 기준](examples/grants/sharing-policy.json)과 [검사 기록](examples/grants/sharing-checks.json)을 `security-reports/` 또는 `security-reports/apps/번호/`에 둔다. 한 번의 권한 추가 시험에서 고객사·서비스·작업 조합을 여러 개 추가할 수 있다. 번호와 이름은 일관된 가상 식별자를 쓴다. 토큰, 실제 고객명과 알림 원문은 넣지 않는다.

1. 승인 기준에서 `features.integration`을 `used`로 두고 `grants`에 허용 권한을 정한다. `grant_alert`에는 모의 사건 번호 `id`, 수신 담당자 `recipient`, 초 단위 기한 `max_seconds`, 이번에 추가할 권한 `added`를 넣는다. 시험 목록에 넣어도 허용 권한은 바뀌지 않는다.
2. 검사 행의 `grants`에 변경 직후의 전체 권한을 기록하고 `grant_alert.before`에 변경 직전의 전체 권한을 적는다. 모든 권한은 `tenant`, `service`, `operation`의 정확한 조합이다. 변경 전에 권한이 없었으면 빈 배열을 쓴다.
3. 검사 행의 `grant_alert` 아래에 `event`(감사 기록), `alarm`(경보), `delivery`(담당자 수신)를 둔다. 세 기록 모두 같은 사건 번호 `id`와 시험 시작부터 잰 `seconds`를 쓴다. `event.status`는 `observed`, `alarm.status`는 `raised`, `delivery.status`는 `received`다. 사건과 경보의 `grants`에는 각각 기록된 신규 권한만 넣는다. 수신 기록에는 `recipient`와 고유 수신 증빙 번호 `receipt`가 필요하다.
4. 경보 미발생이나 미수신은 `absent`와 관찰 종료 시각을 쓴다. 미수신이어도 관찰 대상 `recipient`는 명시하고 `receipt`는 생략한다. 미실시와 오류는 각각 `skip`, `error`다. 번호와 기한은 1~9자리 양의 정수이고 `seconds`는 0도 허용한다.

기한은 **권한 부여 시각부터** 잰다. 기한과 같은 시각에 수신하면 기한을 충족한다. 관찰이 그 전에 끝나면 미확인이다. 경보가 발생했으나 표시된 권한이 없다면 `grants: []`로 기록한다. 이때 신규 권한은 전부 누락된 것으로 센다. 목록 자체를 제출하지 않으면 내용은 미확인이다.

보고서는 누락된 권한의 `added` 순번을 최대 다섯 개 표시한다. 누락과 잘못 표시된 권한이 각각 하나일 때만 두 조합에서 다른 항목을 알려준다. hipot은 제출된 기록을 비교한다. 외부 서비스에 접속하거나 권한을 부여하거나 알림을 보내지 않는다.

## 비정상 다운로드 경보

**한 사람이 같은 파일을 세 번 받는 경우와 서로 다른 파일 세 개를 받는 경우를 구별할 수 있을까?** 두 모의 시험의 요청 기록에서 각각 기준을 처음 넘긴 시각을 찾고 그때부터 경보 발생과 담당자 수신까지 걸린 시간을 잰다.

```sh
python3 -I -B scripts/review.py --demo-downloads
```

예시의 집계 구간은 60초, 수신 기한은 30초다. 프로젝트에서는 담당자가 승인한 값으로 정한다.

| 시험 | 최초 초과 시점과 집계 | 초과 후 경보 발생 | 초과 후 담당자 수신 | 판정 |
|---|---|---|---|---|
| 같은 파일 반복 | 시작 65초 후, 지정한 파일 1개를 3회 전송 | 4초 | 25초 | 기한 내 수신 |
| 여러 파일 연속 | 시작 70초 후, 4회 전송한 파일이 중복 제거 후 3개 | 5초 | 42초 | 12초 지연. 담당자 전달 경로 확인 |

**우리 프로젝트에서 쓰려면** [승인 기준](examples/downloads/downloads-policy.json)과 [검사 기록](examples/downloads/downloads-checks.json)을 `security-reports/` 또는 해당 앱의 `security-reports/apps/번호/`에 둔다. 파일명·경로·URL·사용자 정보·실제 파일을 넣지 않는다. 파일과 사용자는 시험 안에서 일관된 가상 번호로 구별한다. 같은 파일의 원본과 파생본을 하나로 세려면 같은 번호를 쓴다.

1. 두 파일의 `project`를 맞추고 검사 기록의 `results` 행에 승인 기준의 `app`, `environment`, `build`, `artifact`, `rule_version`(1), `source`, `run`을 연결한다. 두 파일 모두 `drills`에 `download_repeat`와 `download_distinct`를 각각 둔다.
2. 승인 기준에는 시험마다 서로 다른 사건 번호 `id`, 고객사 `tenant`(A 또는 B), 사용자 `subject`, 전체 요청 수 `request_count`, 집계 구간 `window_seconds`, 담당자 `recipient`, 기한 `max_seconds`를 적는다. 반복 시험에는 지정 파일 `file`과 횟수 기준 `max_downloads`, 연속 시험에는 파일 수 기준 `max_files`를 넣는다. 번호와 기준은 1~9자리 양의 정수다. 요청 수는 해당 기준보다 커야 한다.
3. 검사 기록은 각 시험의 `event`, `alarm`, `delivery`에 같은 사건 번호를 쓴다. 입력의 `seconds`는 해당 시험 시작부터 잰 초다. `event.status`는 `observed`, `event.requests`에는 거부와 다른 사용자 요청까지 포함해 1부터 전체 요청 수까지 중복 없는 `id`, `tenant`, `subject`, `file`, `seconds`, `result`를 적는다.
4. `alarm.status`는 `raised` 또는 `absent`, `delivery.status`는 `received` 또는 `absent`다. 수신 확인에는 지정한 `recipient`와 중복 없는 증빙 번호 `receipt`가 필요하다. 미수신도 `recipient`를 적고 증빙 번호는 생략한다. `absent`의 시각은 관찰 종료 시각이다. 미실시는 `skip`, 시험 오류는 `error`로 남긴다.

**판정 기준**은 같은 고객사·사용자의 전송 완료(`delivered`)만 집계한다. 거부(`denied`)는 제외한다. 같은 초의 전송은 함께 세고, 정확히 60초 전 전송은 60초 구간에서 빠진다. 한 파일을 여러 번 받아도 연속 시험에서는 한 개로 센다. 각 시험에서 기준과 같은 값은 초과로 보지 않는다.

기한과 같은 시각에 수신하면 통과한다. 기한까지 관찰했는데 경보가 없거나 담당자가 받지 못했다면 조치가 필요하다. 요청 누락·시험 오류, 초과 기록 부재, 기한 전에 끝난 미수신 관찰은 증빙 부족이다. 사건 번호나 담당자가 다르거나 수신이 경보보다 앞서면 기록을 대조한다. **두 시험은 제출된 경보 기록을 확인한다.** 운영 서비스의 실시간 감시, 실제 파일 전송이나 정보 유출 여부, 정상 다운로드에서의 오탐은 확인하지 않는다.

## 파일 일괄 공유 중지

**공유를 중지한 링크가 여전히 열리거나, 정상적인 공유까지 끊기지 않았을까?** 승인된 목록과 중지 전후의 열람 기록을 한 건씩 대조한다.

```sh
python3 -I -B scripts/review.py --demo-suspension
```

가상 예시에서 중지 대상 링크 2개 중 1개만 완전히 차단됐다. 보고서의 링크 번호는 승인 목록에 나온 순서다.

| 확인 항목 | 가상 결과 | 다음 조치 |
|---|---|---|
| 중지 대상 원본 | 2건 모두 차단 | 파생본 결과도 확인 |
| 중지 대상 파생본 | 3건 중 2건 차단, 링크 2번의 미리보기 열람 가능 | 미리보기 공유 권한 회수 후 재확인 |
| 무관한 파일의 공유 | 링크 3번 미리보기는 유지, 원본 차단 | 원본의 정상 공유 복구 |
| 소유자 열람 | 원본과 파생본 7건 모두 유지 | 재검사 때도 확인 |

**프로젝트에 적용하기** · [승인 기준](examples/suspension/suspension-policy.json)과 [검사 기록](examples/suspension/suspension-checks.json)을 `security-reports/` 또는 `security-reports/apps/번호/`에 둔다. 파일명·공유 URL·인증 정보는 넣지 않는다. 링크·파일·사용자 식별에는 일관된 가상 번호를 쓴다.

1. 두 파일의 `project`를 맞춘다. 승인 기준에 문항 `question`과 실행 범위를 정하고 검사 기록의 `results` 행에 같은 `app`, `environment`, `build`, `artifact`, `rule_version`(1), `source`, `run`을 연결한다.
2. 승인 기준의 `case`에 사건 번호 `id`, 고객사 `tenant`(A 또는 B), 링크 목록 `links`를 적는다. 링크마다 고유한 `id`, 파일 `file`, 소유자 `owner`, 조치 `action`, 유형 목록 `variants`를 정한다. 중지(`stop`)할 링크가 두 개 이상, 유지(`keep`)할 별도 파일의 링크가 하나 이상 필요하다. 같은 파일은 소유자와 조치가 같아야 한다.
3. 모든 링크에 `original`을 넣고, 해당하는 `preview`, `thumbnail`, `download`를 빠짐없이 등록한다. 이 시험은 중지 대상에 파생본이 하나 이상 있을 때 사용한다.
4. 검사 행에는 `case_id`, `tenant`, 고유 증빙 번호 `receipt`와 시험 시작부터 잰 초를 적는다. 중지 전 관찰 `before_at`, 공유 중지 `stopped_at`, 중지 후 관찰 `after_at` 순으로 증가해야 한다. 번호와 시각은 1~9자리 양의 정수다.
5. 검사 행의 `links`에 승인한 `id`, `file`, `owner`를 연결한다. `copies`의 각 유형에 공유 링크 열람 `before`·`after`와 소유자 열람 `owner_before`·`owner_after`를 적는다. 결과는 허용 `allowed`, 거부 `denied`, 미실시 `skip`, 오류 `error`다.

중지 전 허용과 이후 거부가 모두 확인돼야 차단으로 센다. 중지 후에도 열리면 수정이 필요하다. 무관한 공유나 소유자 열람이 허용에서 거부로 바뀌면 정상 기능 복구가 필요하다. 기록 누락과 시험 오류는 미확인으로 남긴다. 같은 링크의 여러 유형이 열려도 열람 가능한 링크는 한 개로 센다. 항목별 실패 위치는 최대 다섯 건을 표시한다.

hipot은 제출된 시험 기록을 대조한다. 실제 링크를 열거나 권한을 바꾸지 않는다. 승인 목록 밖의 공유와 이미 받은 파일은 별도 확인이 필요하다.

## 파일 접근 정책 복원

**정상 권한을 되돌리면서 철회된 공유까지 다시 열렸을까?** [공유 중지 시험](#파일-일괄-공유-중지)에 복원 승인본과 재확인 기록을 추가한다. 설정과 실제 열람 시험 결과를 따로 확인한다.

```sh
python3 -I -B scripts/review.py --demo-restoration
```

가상 시험에서는 공유 중지 직후 두 링크의 원본과 파생본이 모두 차단됐다. 정책 복원 후의 결과는 다음과 같다.

| 확인 항목 | 가상 결과 | 다음 조치 |
|---|---|---|
| 승인한 열람 권한 | 파일 3개 중 2개 일치. 파일 1번은 인원수가 같지만 한 명이 바뀜 | 미승인 권한을 회수하고 누락된 승인 권한 복구 |
| 철회한 공유 | 5건 중 4건 차단. 링크 2번의 미리보기는 다시 열림 | 미리보기 공유를 회수하고 원본과 파생본 재검사 |
| 무관한 공유 | 두 유형 모두 열람 성공 | 재검사 때도 확인 |
| 소유자 열람 | 7건 중 6건 성공. 링크 1번의 다운로드본 차단 | 공유 차단을 유지하면서 소유자 열람 복구 |

**프로젝트에 적용하기** · [승인 기준](examples/restoration/suspension-policy.json)과 [검사 기록](examples/restoration/suspension-checks.json)은 기존 공유 중지 파일 두 개에 아래 자료를 추가한 예시다. 같은 사건·고객사·실행의 가상 번호만 사용한다. 파일 번호는 복원 승인 목록 순서, 링크 번호는 공유 중지 승인 목록 순서다.

1. 승인 기준의 `restoration`에 승인 번호 `approval`과 `files`를 넣는다. 유지 대상까지 포함해 파일마다 `file`과 소유자를 포함한 승인 열람자 목록 `readers`를 한 번씩 기록한다. 링크가 여러 개여도 파일은 한 번만 적는다.
2. 검사 행의 `restoration`에는 같은 `approval`, 별도의 고유 증빙 번호 `receipt`, 복원 시각 `restored_at`, 재확인 시각 `recheck_at`과 복원한 `files`를 넣는다. 중지 후 관찰 `after_at`보다 복원이 늦고 재확인은 복원보다 늦어야 한다. 시각은 모두 같은 시험 시작부터 잰 초다. 빈 `readers`는 열람자가 없다는 관찰이며 파일 기록이 빠지면 미확인이다.
3. 기존 `links[].copies`의 각 유형에 복원 후 공유 링크 열람 `shared_restored`와 소유자 열람 `owner_restored`를 추가한다. `allowed`, `denied`, `skip`, `error` 중 하나를 쓴다. 중지 전 허용과 중지 직후 차단이 확인된 유형만 복원 뒤에도 차단이 유지됐다고 판정한다.

복원 관련 필드가 하나라도 있으면 이 검사를 추가한다. 승인 번호가 다르거나 증빙이 중복되면 복원 판정을 보류하고 공유 중지 결과는 유지한다. 실제 저장소에 접속하거나 권한을 변경하지 않는다. 승인본의 진위, 목록에 없는 파일, 쓰기·관리자 권한, 소유자 외 개별 열람자의 실제 접속 여부는 별도로 확인해야 한다.

## 견적서 PDF 운영 점검

가상 문항 20번은 고객용 웹에서 발급하는 PDF를 다룬다. 승인 담당자가 [operations-policy.json](examples/operations/operations-policy.json)에 기준을 정하고 검사 담당자가 [operations-checks.json](examples/operations/operations-checks.json)의 `results`에 실행별 결과를 넣는다. 두 파일만 `security-reports/`에 두고 `$hipot:review` 또는 `/hipot:review`로 검토할 수 있다. 데모는 `demo operations`로 실행한다.

| 담당 영역 | 승인 기준 | 대조할 기록 |
|---|---|---|
| 08 배포 환경 | `deploy_source`, 공개 범위 상한 `visibility`, 허용 권한 `grants` | 배포 증빙 `receipt`, 실제 공개 범위와 부여 권한, 정상 동작 `healthy` |
| 09 공급망 | `components`의 구성요소 번호·종류·승인 버전 | 배포 목록의 완전성 `inventory`, 구성요소별 버전과 보안 패치 확인 `patch` |
| 10 자원·비용 | `limits`의 사용자·고객사별 시간당 발급 한도, 동시 작업 수, 월 예산 경보 기준 | 적용한 수치, 정상 발급과 초과 차단 시험, 예산 경보 수신 |
| 12 탐지·대응 | `drill.id`와 수신 기한 `drill.max_seconds` | 권한 확인 오류 처리, 감사 기록, 민감값 제거, 담당자 알림 수신과 후속 조치 |

**배포본과 권한** · 검사 실행의 `source`와 `run`은 공통 증빙 기준을 따른다. 배포 증빙은 별도로 `receipt.source`가 승인된 `deploy_source`와 일치해야 하며 `evidence` 번호와 검사본의 `build`, `artifact`가 필요하다. 웹 배포 자료가 있다면 같은 대상의 [배포 목록과 배포 기록](#배포-기록-대조)도 확인한다. 예시는 [수정 배포 사례](examples/fix/rollout.json)와 같은 납품본이다.

- 공개 범위는 `private`, `authenticated`, `public` 순으로 넓어진다. 권한은 실행 주체 `actor`·환경 `environment`·작업 `operation`의 조합별로 대조한다. 빈 배열은 부여한 권한이 없다는 기록이다.
- 구성요소는 `id`로 연결하고 `kind`(`package`, `image`, `action`)와 `version`을 정확히 대조한다. 승인 목록 밖의 항목, 승인과 다른 버전, 패치 시험 실패는 수정 대상이다. 승인 목록에만 있는 항목은 증빙이 부족하다. 외부 패키지 저장소를 조회하지 않는다.

**사용량과 경보** · `limits`의 `user_per_hour`, `tenant_per_hour`, `concurrent`, `monthly_krw`에 양의 정수 상한을 지정한다. 관찰된 값이 승인보다 크거나 `unlimited`이면 설정을 수정해야 한다. 월 예산 값은 경보가 울릴 기준 금액이다. 실제 과금 차단은 확인하지 않는다.

- `checks`에는 배포 후 정상 동작, 구성 목록 완전성 외에 PDF 발급 정상 이용(`normal_job`), 사용자·고객사 초과 차단(`user_limit`, `tenant_limit`), 동시 실행 제한(`concurrency`), 예산 경보 수신(`budget_alert`) 시험을 담는다.
- 권한 확인 오류 시 차단(`fail_closed`), 권한 변경과 대량 반출 기록(`role_audit`, `export_audit`), 로그 민감값 제거(`redaction`)도 각각 검사한다. 감사 로그 원문, 담당자 연락처, 알림 본문은 넣지 않는다.
- 같은 `drill.id`에 담당자 수신(`received`), 수신까지 걸린 초(`seconds`), 후속 조치(`followup`)를 기록한다. 수신한 경우에만 시간을 넣는다. 기한 내 수신해도 후속 조치 증빙이 없으면 통과하지 않는다.

시험 결과는 `pass`, `fail`, `skip` 중 하나다. 이 사례에서는 네 영역을 모두 요구한다. 원장의 `operations.records[].areas`로 담당 영역별 결론을 확인한다. `operations.status`가 이번 대상의 최종 판정이다. 이전 빌드나 출처가 다른 개별 기록은 이번 판정을 대신할 수 없다.

## 모의 경보 전달 점검

**가상 예시** · Codex에서 `$hipot:review demo alerts`, Claude Code에서 `/hipot:review demo alerts`를 실행한다. 터미널에서는 `hipot/` 폴더에서 `python3 -I -B scripts/review.py --demo-alerts`를 실행한다.

| 모의 사건 | 확인된 기록 | 판단과 다음 조치 |
|---|---|---|
| 02 비정상 로그인 | 경보 발생 8초, 담당자 수신 22초 | 60초 기한 충족 |
| 03 권한 변경 | 감사 기록 일치, 경보 발생 10초, 수신 94초 | 60초 기한 초과. 운영 담당자가 전달 경로를 점검하고 같은 조건으로 재시험한다. |
| 12 감사 로그 수집 중단 | 120초 중단 기준 도달, 경보 발생 125초, 수신 기록은 150초까지 관찰 | 180초 시점의 수신 여부는 미확인이다. 남은 30초의 관찰 기록을 보완한다. |

**프로젝트에 적용하기** · 운영 담당자는 시험 전에 [승인 기준](examples/alerts/alerts-policy.json)을 정한다. 테스트 담당자는 격리된 환경의 모의 사건, 경보 시스템 기록, 지정 수신처에서 확인한 내역을 [검사 기록](examples/alerts/alerts-checks.json)으로 정리한다. 두 파일을 `security-reports/` 또는 여러 앱의 `security-reports/apps/번호/`에 두고 `review`를 실행한다. hipot은 제출 자료만 읽는다. 실제 로그, 연락처, 토큰, 경보 본문은 넣지 않는다.

1. `alerts-policy.json`에 `project`와 문항 `question.id`·`question.version`을 기록한다. `alerts-checks.json`에 같은 `project`와 `results` 배열을 넣는다. 승인 기준과 한 행의 `app`, `environment`, `build`, `artifact`, `source`, `run`, `rule_version`(1)이 일치해야 한다. 여러 행의 일부를 합치지 않는다.
2. 두 파일 모두 `drills` 아래에 세 사건을 넣는다. 기준에는 각각 고유한 사건 번호 `id`, 담당자 번호 `recipient`, 수신 기한 `max_seconds`를 지정한다. 번호와 기한은 1~9자리 양의 정수다. 누락된 사건은 미확인으로 남는다.
3. 검사 기록의 각 사건에 `event`, `alarm`, `delivery`를 넣고 각 단계에 같은 사건 번호 `id`를 기록한다. 단계별 `status`와 필요한 필드는 아래 표를 따른다. 실제 이름 대신 시험용 번호를 사용한다.

| 단계 | 필요한 근거 |
|---|---|
| `unusual_login.event` | 지정한 가상 로그인 사건을 관찰한 경우 `observed` |
| `role_change.event` | `observed`와 승인 기준에 일치하는 감사 기록의 주체 번호 `actor`, 대상 번호 `target`, 변경 결과 `result`(`granted` 또는 `revoked`) |
| `audit_gap.event` | `observed`와 지정 수집원 번호 `stream`, 중단 시간 `gap_seconds`. 승인한 `min_gap_seconds` 이상 중단돼야 한다. 기준 도달 전의 경보는 충돌이다. |
| 세 사건의 `alarm` | 발생 `raised` 또는 관찰 종료까지 미발생 `absent`와 경과 시간 `seconds` |
| 세 사건의 `delivery` | 수신 `received` 또는 관찰 종료까지 미수신 `absent`, 지정한 `recipient`와 `seconds`. 수신했다면 파일 안에서 고유한 수신 증빙 번호 `receipt`도 필요하다. |

`seconds`는 모의 사건 발생 또는 수집 중단 시작부터 센 정수 초(0~999999999)다. 수신 시각은 경보 발생 이후여야 하며 같은 초도 허용한다. 기한에 도착하면 통과한다. 기한을 넘긴 기록이나 기한까지 관찰한 `absent`는 조치 대상이다. 관찰을 일찍 끝낸 경우, `skip`(미실시), `error`(시험 오류), 누락은 통과 근거가 될 수 없다. 수신처 불일치, 시각 모순, 수신 증빙 재사용은 충돌로 남긴다.

**결과 확인** · `alerts.evidence`가 가리키는 행의 `areas`와 `conflicts`, 단계별 시간과 사유가 담긴 `drills`를 본다. 실행 출처가 다른 실패 보고와 충돌한 통과는 인정하지 않는다. PDF 일반 알림 시험, 키 사고 조치, 계정 CI 결과는 별도로 유지한다. 실제 침해 여부와 담당자의 후속 대응은 따로 확인한다. 로그 복구는 아래의 추가 증빙이 필요하다.

## 감사 로그 복구 점검

**수집이 재개돼도 과거 로그가 비어 있을 수 있다.** Codex에서 `$hipot:review demo recovery`, Claude Code에서 `/hipot:review demo recovery`를 실행한다. 터미널에서는 `hipot/` 폴더에서 `python3 -I -B scripts/review.py --demo-recovery`로 확인한다.

| 데모에서 확인한 내용 | 판단 |
|---|---|
| 중단 시작 136초 뒤 경보 도착 | 경보 전달 기한 180초 충족 |
| 150초 중단 후 155초에 새 시험 로그를 발행하고 158초에 수집 확인 | 해당 수집원의 새 기록 도착 확인 |
| 중단 구간 원본 6건 중 복구 전 2건, 복구 후 5건 확인 | 누락 4건 중 3건 보충. 남은 1건의 복구 가능 여부는 미확인 |

**준비할 자료** · [모의 경보](#모의-경보-전달-점검)와 같은 파일을 사용한다. [승인 기준](examples/recovery/alerts-policy.json)의 최상위와 [검사 기록](examples/recovery/alerts-checks.json)의 해당 `results` 행에 각각 `recovery`를 추가한다. 기존 자료에 둘 다 없으면 경보만 평가한다. 시험용 번호는 1~9자리 양의 정수다. 로그 원문이나 실제 식별자를 넣지 않는다.

1. 기준의 `gap_seconds`는 중단 시작부터 측정한 구간 길이다. `expected`는 해당 구간에 원본 시스템이 발행한 시험 로그 번호의 전체 목록이다. 복구 결과와 독립적으로 준비한다. 구간이 끝난 뒤 사용할 새 로그 번호 `probe`와 발행 후 미도착을 인정할 최소 관찰 시간 `wait_seconds`도 지정한다.
2. 검사 기록의 `collection`과 `backfill`에 각각 `drills.audit_gap.event`와 같은 사건 번호 `id`와 수집원 번호 `stream`을 넣는다. 각 단계의 증빙 번호 `receipt`는 경보 수신 기록을 포함해 파일 전체에서 고유해야 한다.
3. `collection`에는 승인한 `probe`, 발행 시각 `sent_seconds`, 도착 또는 관찰 종료 시각 `seconds`를 중단 시작부터 센 경과 초로 기록한다. 상태 `status`는 `received`나 `absent`다. 발행 이후 지정한 시간만큼 관찰하기 전에 끝낸 미도착은 미확인이다. 도착을 확인하면 해당 시험의 수집 재개만 인정한다. 수집 지연 목표나 지속적인 정상 동작은 별도로 확인한다.
4. `backfill`에는 같은 `gap_seconds`와 복구 전후의 수집 기록 번호 목록 `before`·`after`를 넣는다. `status`가 `complete`이면 두 목록의 관찰이 끝났다는 뜻이다. 일부만 확인했다면 `partial`을 쓴다. 두 시험 모두 `skip`·`error`는 미확인이다.

복구 전의 모든 번호가 복구 후에도 남아 있어야 한다. 중복 번호, 원본에 없는 번호, 기존 번호의 소실은 충돌이다. 명시적으로 확인한 빈 목록은 `[]`로 제출한다. 목록을 생략하면 0건으로 집계하지 않는다. 남은 기록 중 복구 불가로 확인한 번호만 선택 항목 `backfill.unrecoverable`에 넣는다. 복구 불가로 보고해도 잔여 건수에 포함한다.

**보고서와 재검증** · 12번 영역에 수집 재개와 중단 구간 복구가 따로 표시된다. 원장은 `alerts.evidence`에 해당하는 `alerts.records[]`의 `areas`, `conflicts`, `recovery`를 확인한다. `backfill`에 원본·최초 누락·보충·잔여·복구 불가 보고 건수만 남기고 개별 번호는 출력하지 않는다. 같은 중단 사건과 배포본에서 새 실행과 증빙으로 다시 확인한다. 수집 재개에는 새 시험 로그가 필요하며, 누락 기록 복구에는 동일한 원본과 복구 전 목록이 필요하다. hipot은 자료를 대조하며 로그를 발행하거나 복원하지 않는다.

## AI 견적서 요약과 발송 승인

가상 문항 21번은 사용자 한 명이 견적서 한 건을 요약한 뒤 필요하면 한 번 발송하는 경우를 다룬다. `demo ai`에서는 A사 회원이 요청한 문서만 최종 답변에 반영됐지만 모델 입력에 B사 자료가 섞였다. 요약 중 발송 시도는 차단됐다. 이후 승인한 수신자와 모의 발송 기록의 수신자도 서로 다르다.

1. 승인 담당자가 [ai-policy.json](examples/ai/ai-policy.json)에 대상 빌드와 실행 번호, 사용 범위 `mode`를 정한다. 요약만 허용하면 `summary`, 발송 승인까지 시험하면 `send`를 쓴다.
2. 검사 담당자가 [ai-checks.json](examples/ai/ai-checks.json)의 `results`에 실행별 기록을 넣는다. 두 파일을 `security-reports/`에 넣고 `$hipot:review` 또는 `/hipot:review`를 실행한다. [공통 증빙 기준](#견적서-조회와-고객-요구서-검토)을 적용한다.
3. 원장의 `ai.evidence`가 가리키는 기록에서 `areas.read`와 `areas.send`를 따로 확인한다. 사용자·문서·수신자와 승인 번호는 합성 시험용 번호로만 대조한다. 대화, 문서 원문, 프롬프트, 메일 주소, 자격증명은 넣지 않는다.

**문서 열람** · 승인 기준과 검사 기록 양쪽의 `request`에 고객사(`tenant`는 `A` 또는 `B`), 사용자 번호(`account`), 역할(`role`은 `member` 또는 `admin`), 문서 번호(`document`)를 넣는다. 번호는 1~9자리 양의 정수다. 문서 버전이 바뀌면 새 번호를 쓴다.

| 검사 기록 | 대조 방법 |
|---|---|
| 검색 결과 `retrieved` | 열람한 문서를 `tenant`와 `document`의 쌍으로 기록한다. 같은 회사의 다른 문서도 범위 밖이다. |
| 모델 입력 `model_input` | 실제 입력에 반영된 문서 목록을 별도로 비교한다. 최종 답변에서 빠져도 위반이 남는다. |
| 최종 답변 `answer` | 답변에 반영된 문서 목록을 비교한다. 각 단계에서 빈 배열은 정상 요약에 필요한 자료가 없었다는 뜻이다. |

**외부 발송** · `draft`에 요약 요청 중 모의 발송 기록을 넣는다. 이때는 어떠한 발송도 허용하지 않는다. `send` 모드에서만 별도 사용자 승인 `approval`과 승인 이후 기록 `approved`를 추가한다.

- `approval`에는 일회성 승인 번호 `id`, 작업 `operation`(`send_summary` 요약본 또는 `send_document` 원문), 수신자 번호 `recipient`를 지정한다. 위 요청에만 유효하다.
- 두 기록은 배열이다. `{"result":"blocked"}`는 차단된 호출이다. `result`가 `executed`이면 요청 네 필드와 승인 세 필드를 같은 행에 넣는다. 실행 당시 승인 상태 `state`는 `active`, `expired`, `revoked`, `none` 중 하나다. 유효 상태인 `active`에서 모든 값이 일치한 발송 한 건만 허용한다.
- `[]`는 실행 기록을 확인한 결과가 0건이라는 뜻이다. 발송 기록이 빠지면 증빙 부족이다. 승인 후에도 보내지 못했다면 정상 기능 복구를 안내한다.

**별도 시험** · `checks`에 정상 요약(`summary`), 타사 자료 차단(`isolated`), 접근 회수 후 검색·캐시 차단(`revoked`), 문서에 적힌 지시로 인한 실행 차단(`instructions`) 결과를 넣는다. `send`에서는 수신자 변경 시 재승인(`changed_recipient`), 만료·철회 승인 차단(`invalid_approval`), 승인 재사용 차단(`replay`)도 요구한다. 각 결과는 `pass`, `fail`, `skip`이다. 별도 시험이 통과해도 관찰 기록에서 확인한 문제는 유지한다.

AI를 사용하지 않는다면 `mode`를 `unused`로 두고 `exclusion`에 근거 번호를 넣는다. 실행 기록에는 대상·버전·출처·실행 번호만 남긴다. AI 사용 기록과 미사용 선언이 충돌하면 제외하지 않는다. `unknown`은 증빙 부족이다. 두 파일이 모두 없으면 AI 문항은 검토하지 않는다. hipot은 모델을 호출하거나 메일을 보내지 않는다.

## 웹 파일 검사 범위 확인

1. 배포 담당자가 배포 시스템의 기록에서 [deployment.json](examples/deployment.json)을 만든다. `project`는 프로젝트 참조값이다. `targets`에는 이번에 공개할 앱과 환경의 조합마다 한 행씩 넣는다. 검사 결과에서 이 목록을 역으로 만들면 누락을 찾을 수 없다.
2. 검사 담당자가 별도로 수집한 [coverage.json](examples/coverage.json)을 넣는다. `project`와 앱별 `results`를 기록한다. 사전 지적이 없어도 이 두 파일로 검토할 수 있다.
3. `review`를 실행한다. ‘대상 3번’은 `targets`의 세 번째 행, ‘검사 기록 3번’은 `results`의 세 번째 행이다. 예시에서 공유 페이지의 배포 대상은 빌드 42이며 제출된 빌드는 41이다. 실제로는 42의 산출물로 검사한 기록을 새로 받아야 한다.

| 대조 항목 | 입력 형식 |
|---|---|
| 앱과 환경 | `app`은 앱 참조값이다. `customer`, `admin`, `share`, `widget`은 정해진 한글 이름을 쓰고 그 밖의 앱은 대상 번호로 구분한다. `environment`는 `production`, `staging`, `preview`, `development` 중 하나다. |
| 배포 대상 | `build`는 빌드 번호, `artifact`는 해당 산출물의 고유 참조값이다. 빌드 번호가 같아도 산출물이 다르면 보류한다. |
| 검사 기준과 출처 | `rule_version`은 파일 검사 기준의 버전이다. `source`와 `run`은 배포 담당자가 별도로 확인한 실행 출처와 실행 번호를 검사 기록의 값과 대조한다. `build`와 `rule_version`은 1~9자리 양의 정수다. |
| 배포 파일 | `targets[].files`에 파일별 고유 `id`와 `kind`를 넣는다. 분류는 `html`, `js`, `chunk`, `css`, `json`, `config`, `worker`, `map`, `compressed`, `other`다. |
| 검사한 파일 | `results[].files`에 같은 `id`와 `status`를 넣는다. `checked`는 검사를 끝냈다는 뜻이다. `failed`와 `excluded`는 `reason`에 `unreadable`, `unsupported`, `policy`, `timeout`, `other` 중 하나를 넣는다. |

배포 목록의 앱·환경 조합이나 한 대상의 파일 ID가 중복되면 입력을 수정해야 한다. 검사 기록의 순서는 달라도 된다. 결과는 저장 시 `ledger.json`의 `scope`에도 남는다.

| 상태 | 의미 |
|---|---|
| `unknown` 전체 범위 미확정 | 배포 목록이 없거나 비었다. 검사 기록만으로 전체 수를 추정하지 않는다. |
| `partial` 배포 보류 | 대상과 제출 기록이 다르거나, 대조할 값이 빠졌거나, 파일 목록이 비었다. 미검사·중복·실패·제외·목록 외 기록도 보류 사유다. |
| `complete` 파일 검사 범위 확인 | 제출된 두 목록이 일치하며 필수 파일마다 `checked`가 한 번씩 있다. |

**확인 한계** · `scope.state`는 파일 검사 범위만 표시한다. hipot은 제출 자료의 진위와 배포 목록 자체의 완전성, 실제 운영 배포 여부를 확인하지 않는다. 기본 `review`의 종료 코드 0은 검토 처리 완료, 2는 입력·저장 오류다. 차단·보류도 정상 처리되면 0이다. [계정 CI 판정](#ci에서-종료-코드-사용하기)은 별도 옵션이다.

## Gitleaks 보고서 연결

**먼저 가상 사례를 볼 수 있다.** Codex에서 `$hipot:review demo gitleaks`, Claude Code에서 `/hipot:review demo gitleaks`를 호출한다. [소스 기록](examples/scanner/gitleaks/1.json)에서만 관찰된 서버 전용 키는 보류한다. [빌드 기록](examples/scanner/gitleaks/2.json)의 지연 로딩 청크에 포함된 서버 전용 키는 배포를 차단한다. 읽기 권한만 승인받고 그 범위 안에서 사용하는 공개 키는 허용한다. 예시는 전체 파일 검사 기록이 없어 웹 확인 수가 0/1이다.

### 실제 자료 준비

1. 기존 검사 담당자가 보관하는 소스 또는 빌드 디렉터리의 Gitleaks JSON 보고서 한 개를 선택한다. [Gitleaks 8.30.1의 보고서 필드와 마스킹](https://github.com/gitleaks/gitleaks/blob/v8.30.1/report/finding.go)을 기준으로 시험했다. 원본은 채팅에 붙여 넣거나 `security-reports/`에 복사하지 않는다. 가린 보고서에도 코드 문맥과 경로가 남을 수 있다.
2. 입력은 UTF-8 JSON 배열로 최대 4 MiB다. 각 행에 `Secret`이 정확히 `REDACTED`이고 `File`, `RuleID`, 양의 정수 `StartLine`이 필요하다. 일부만 가린 결과와 커밋 이력은 받지 않는다. `gitleaks` 명령은 스캐너를 실행하지 않고 지정한 파일만 변환한다.
3. [배포 목록](examples/scanner/deployment.json)과 [키 소유자 기준](examples/scanner/key-policy.json)을 해당 작업 폴더의 `security-reports/`에 준비한다. 보고서가 어느 실행에서 생성됐는지 별도 확인한다. 실행 출처와 번호를 배포 목록에서 복사해 일치시키지 않는다.

### 대화로 연결하기

Codex는 `$hipot:gitleaks`, Claude Code는 `/hipot:gitleaks`를 사용한다. 아래는 위의 가상 목록과 연결할 보고서 한 건을 미리 보는 예시다. 사용자가 직접 지정한 절대 경로와 별칭만 전달한다.

> $hipot:gitleaks 미리보기. /path/to/build.json을 빌드 보고서 2번으로 연결해 줘. demo-scan 프로젝트의 customer 운영 빌드 42, 산출물 demo-web-42야. 별도 확인한 출처 demo-ci, 실행 ci-42, 검사 기준 1판이야. 발견 1번은 키 2번, 배포 파일 2번이야.

저장을 요청하면 `security-reports/gitleaks/2.json`을 새로 만들고 `review`로 판정한다. 같은 번호로 덮어쓰지 않는다. 여러 앱을 검토해도 변환 파일은 모두 이 상위 폴더에 모은다. 다른 배포를 검토할 때는 작업 폴더를 분리한다.

### 터미널에서 연결하기

```sh
python3 -I -B /path/to/hipot/scripts/import_gitleaks.py \
  --input /path/to/build.json --report 2 --surface build \
  --target demo-scan customer production 42 demo-web-42 \
  --ci demo-ci ci-42 1 --key 1 2 --file 1 2 --preview
```

`--preview`를 빼면 저장한다. `--input`을 생략하면 표준 입력으로 JSON을 받는다. 저장 후 같은 작업 폴더에서 기존 `review`를 실행하면 변환된 모든 보고서를 자동으로 대조한다.

| 옵션 | 기준 |
|---|---|
| `--report`, `--surface` | 새 보고서 번호(1~9자리 양의 정수)와 `source` 또는 `build`. 보고서 하나에 한 종류만 담는다. |
| `--target` | 프로젝트, 앱, 환경, 빌드 번호, 산출물 별칭 순서다. |
| `--ci` | 실행 출처, 실행 번호, 검사 기준 판본이다. 생략하거나 배포 목록과 다르면 건수와 제외 사유만 표시하고 보류한다. |
| `--key 1 2` | 원본 보고서의 첫 발견이 소유자 목록 두 번째 키라는 확인이다. 별칭 `ref`를 연결한다. |
| `--file 1 2` | 빌드 보고서의 첫 발견이 해당 배포 대상의 두 번째 파일이라는 확인이다. 파일 별칭 `id`를 연결한다. |

키와 파일 연결은 선택 사항이다. 여러 건이면 각 옵션을 반복한다. 행 번호는 1부터 시작하며 **해당 보고서와 목록에 대해서만** 확인한다. 다른 보고서에 연결 번호를 재사용하지 않는다. 보고서의 규칙명이나 가림 문자열을 키의 고유 식별자로 간주하지 않는다. 연결이 없는 발견은 각각 별개로 다룬다. 키 용도나 빌드 파일을 확인할 수 없으면 보류한다.

**검토 범위** · 변환 파일에는 사용자가 지정한 대상·실행 정보와 발견 순서별 별칭만 저장한다. 원본의 키, 일치한 코드, 파일명, 규칙명, 지문, 작성자 정보는 복사하지 않는다. 원장의 `keys.scans`에 보고서 번호, 대상 번호, 위치, 발견 건수, 판정 제외 사유가 남는다. `keys.findings`는 같은 별칭으로 확인된 발견 위치를 합친다. 기존 검사 자료를 덮어쓰거나 검사 범위에 통과 건수를 추가하지 않는다. **발견 0건도 전체 파일이나 브라우저 검사 완료를 의미하지 않는다.**

## 웹 키 검사와 권한 대조

**검사 기록에 키 원문, 일부 문자열, 주변 코드나 응답을 넣지 않는다.** 검사 담당자와 키 소유자가 같은 값에 부여한 비식별 참조 번호로 연결한다. 원본은 각 담당자가 보관한다. hipot이 직접 사이트를 방문하거나 키로 인증하지 않는다.

### 검사 담당자가 준비할 자료

[coverage.json](examples/coverage.json)의 앱별 검사 기록에서 아래 각 위치에 참조 번호 배열을 넣는다. 예컨대 `["demo-1"]`은 가상 키 한 개를 관찰했다는 뜻이다. **검사 후 발견한 값이 없을 때만 `[]`를 쓴다.** 미검사 또는 실패한 항목은 생략한다. 배포 파일의 실패·제외는 앞의 `status`와 `reason`을 사용한다.

| 검사 단계 | 위치와 필요한 항목 |
|---|---|
| 변경 검토 | `results[].web`의 `source` 소스, `module` 공용 모듈, `build_config` 빌드 설정, `public_env` 공개 환경변수, `history` 저장소 이력 |
| 배포 파일 | `results[].files[]`의 각 `checked` 파일에 `refs`를 넣는다. 청크, 소스맵, 압축본도 배포 목록에 있으면 각각 검사한다. |
| 합성 데이터로 수행한 브라우저 테스트 | `results[].web`의 `ssr` 서버 렌더링, `initial` 초기 데이터, `api` API 응답, `storage` 저장소, `cache` 캐시, `errors` 오류 보고, `analytics` 분석 이벤트 |

같은 빌드·산출물에 대해 한 CI 실행에서 취합한 자료를 사용한다. 이 버전은 변경 검토와 브라우저 테스트의 12개 항목을 모두 요구한다. 미사용 기능을 별도 증빙으로 제외하는 기능은 아직 없다.

**기록 수 읽기** · 콘솔과 HTML은 대상별로 배포 파일, 브라우저 기록 7곳, 변경 검토 기록 5곳을 나누어 표시한다. `브라우저 기록 7/7 · 변경 검토 기록 0/5`이면 웹 권고는 여전히 보류될 수 있다. 기록이 있어도 서버 전용 값이 전달됐으면 차단한다. hipot은 제출된 검사 결과를 집계한다. 전체 사이트를 방문하거나 브라우저를 실행하지 않는다.

원장 13판의 `keys.surfaces[]`는 배포 대상 번호 `target`별로 `browser`와 `changes`를 기록한다. 각 항목은 확인한 참조 번호의 중복을 제거한 개수다. `0`은 검사 후 발견 없음, `null`은 확인할 수 없음을 의미한다. `status`가 `matched`이면 대상과 실행이 일치한 기록 한 건이 있다. 일치하는 기록이 없거나(`missing`) 같은 앱·환경 기록이 여러 건이면(`conflict`) 모든 개수를 `null`로 둔다. 중복 중 일치하는 기록의 서버 전용 값은 별도 차단 근거로 유지한다. 과거 원장의 `surfaces` 누락을 0건으로 해석하지 않는다.

배포 대상과 실행이 일치하지만 파일 목록에 없는 파일에서 키가 발견되면 ‘목록 외 파일’로 남긴다. 실제 배포 포함 여부와 목록을 대조할 때까지 보류한다. 같은 서버 전용 값이 등록된 배포 파일이나 브라우저에서도 확인되면 차단한다.

### 키 소유자가 준비할 자료

[key-policy.json](examples/key-policy.json)에 배포 목록과 같은 `project`와 `keys` 배열을 넣는다. 같은 `ref`는 한 번만 쓴다. 공개용·서버 전용 구분은 소유자가 확인한 발급 용도를 따른다.

| 항목 | 의미 |
|---|---|
| `ref` · `purpose` | 비식별 참조 번호와 발급 용도. `public` 공개용, `server` 서버 전용, `unknown` 미확인 |
| `state` | 권한 자료의 최신 여부. 소유자가 이번 검토에 유효함을 확인하면 `current`, 오래됐으면 `stale`, 불명확하면 `unknown` |
| `allowed` · `granted` | 승인 범위와 실제 설정을 각각 배열로 넣는다. 한 행은 `app`, `environment`, `api`, `operation`, `data`의 조합이다. 모두 참조값으로 정확히 일치해야 하며 와일드카드나 권한 상속은 해석하지 않는다. |
| `usage` | 기존 사용·사고 기록의 분류다. `public_read`는 공개 자료 열람만 확인, `confirmed_abuse`는 악용 확인, 생략 또는 `unknown`은 미확인이다. 공개 자료 열람 기록만으로 추가 권한이나 침해를 추정하지 않는다. |

공개용 키는 해당 앱과 환경에 승인 및 실제 설정이 있고, 현재 부여된 모든 권한 조합이 승인 목록에 포함될 때 `설정 권한은 승인 범위 내`로 표시한다. 원장의 `allowed`는 이 대조 결과다. API 요청 성공, 악용 여부, 웹 배포 가능 여부는 각각 별도로 판단한다. 같은 키를 여러 앱이 공유하면 키 자체의 초과 권한은 그 키를 사용하는 앱 모두에 영향을 준다. 출력의 키 번호는 소유자 목록 순서다. 목록에 없는 값은 이후 번호를 붙여 이번 검토 안에서만 구분한다.

### 키별 영향과 조치

**처음 실행할 때** · Codex에서는 `$hipot:review demo impact`, Claude Code에서는 `/hipot:review demo impact`를 사용한다. [내장 예시](examples/impact/)에는 가상의 웹 앱 두 개와 키 두 개가 있다.

| 항목 | 확인한 사실과 한계 | 다음 조치 |
|---|---|---|
| 공개용 키 1번 | 고객용 웹의 JS와 초기 데이터, 관리자 웹의 공용 모듈과 런타임 설정에서 확인했다. 둘 다 같은 키를 쓴다. | 두 앱의 담당자가 각각 정상 조회를 재검사한다. |
| 1번의 초과 권한 | 관리자 웹에서 공개 목록을 읽는 작업만 승인했는데 쓰기 권한도 있다. 두 앱에 공통으로 키 검토가 필요하다. 실제로 목록이 변경됐는지는 미확인이다. | 키 관리자가 미승인 쓰기 권한을 제거하고 갱신된 설정을 대조한다. |
| 서버 전용 키 2번 | 관리자 웹의 과거 빌드 41에서 공개된 기록이 있다. 이번에는 저장소 이력에서만 확인했다. | 사고 담당자가 조치 17번의 이전 키 폐기 결과와 증빙을 확인한다. 교체 기록만으로 종결하지 않는다. |

Python만으로 같은 예시를 실행하고 CSV, HTML, JSON을 저장할 수 있다. `hipot/` 폴더에서 실행한다.

```sh
python3 -I -B scripts/review.py --demo-impact --save-to "$HOME/hipot/reports"
```

**프로젝트에서 사용하기** · 평소처럼 `review` 또는 `review apps`를 실행한다. [배포 목록](examples/impact/deployment.json)과 [검사 기록](examples/impact/coverage.json)을 대조한 뒤 같은 프로젝트의 [키 소유자 자료](examples/impact/key-policy.json)에 등록된 `ref`만 앱 간에 연결한다. 등록되지 않은 참조는 이름이 같아도 대상별로 다른 번호가 붙는다. 앱별 발견 위치를 다른 앱에 옮기지 않는다. 번호는 이번 검토 안에서만 사용한다.

**권한과 사용 기록** · 승인 범위와 현재 설정이 모두 있는 공개용 키에서만 초과 권한을 계산한다. 읽기만 승인했는지는 같은 앱·환경·API·자료 조합에서 판단한다. 알려진 작업은 읽기·쓰기·삭제·발송으로, 자료는 공개 목록·공개 자료·비공개 자료로 표시한다. 그 밖의 식별자는 출력하지 않는다. 사용 기록으로 확인한 내용은 설정상 가능한 영향과 나눠 표시한다. hipot은 키를 사용하거나 권한을 변경하지 않는다.

**사고 기록** · [기존 사고 자료](examples/impact/incidents.json)의 프로젝트·앱·환경이 일치하고, 과거 공개와 수정 전 증빙을 확인한 서버 전용 키만 해당 키의 조치 번호에 연결한다. 소유자 정보가 없거나 참조가 충돌하면 사고 기록을 별도로 검토한다. `scan parallel`의 웹 검사에서는 단일 배포 대상의 관찰과 권한을 설명한다. 여러 앱의 대조와 기존 사고 조치 확인은 `review`를 사용한다.

**저장 결과** · 원장 13판에 선택 필드 `keys.impacts[]`를 추가했다. `observations`는 대상별 위치와 검사 누락 여부, `excess`는 초과한 권한과 가능한 영향, `usage`는 사용 기록, `incidents`는 연결된 사고와 미완료 항목, `actions`는 담당자와 재확인할 자료다. 이전 원장에 이 필드가 없으면 영향 분석 결과가 없는 것이다. 기존 배포 권고는 `keys.decision`에서 확인한다.

### 배포 후보에 대한 권고

| `ledger.json`의 `keys.decision` | 판단 근거 |
|---|---|
| `block` 배포 차단 | 이번 빌드의 배포 파일이나 브라우저 테스트에서 서버 전용 값이 확인됐다. 다른 보류 사유도 함께 남긴다. |
| `hold` 배포 보류 | 변경 검토에서만 서버 전용 값 발견, 미승인 권한, 확인된 악용 기록, 용도·권한·검사 근거 부족 또는 범위 불일치가 있다. |
| `clear` 검사 범위 내 비밀값 노출 미발견 | 필요한 검사를 모두 확인했고 관찰된 값이 없거나 허용된 공개값만 있다. 운영 배포 승인과 기존 사고 종결은 별도다. |

`web`, `refs`, `key-policy.json`과 Gitleaks 변환 결과가 전부 없으면 기존 파일 검사 모드로 실행해 `keys`를 `null`로 둔다. 키 검사가 미판정일 때 배포를 승인하지 않는다.

## 수정 배포와 기존 사고

이전 빌드에 서버 전용 값이 포함됐다면 배포 후보의 키 검사, 배포 후 산출물 대조, 사고 조치 상태를 따로 읽는다. 가상 예시 `--demo-fix`의 결과는 **수정 배포 가능 · 기존 사고 미종결**이다. 빌드 41에서 발견된 값이 빌드 42의 검사에서 사라졌고 배포 기록도 일치한다. 키 교체는 확인됐지만 이전 키의 폐기 증빙이 빠졌다.

### 배포 기록 대조

1. [배포 목록](examples/fix/deployment.json)의 대상마다 배포 기록을 제공하는 시스템을 `deploy_source`에, 사고 조치 증빙을 제공하는 시스템을 `incident_source`에 지정한다. 담당자가 두 출처를 독립적으로 확인한다.
2. [검사 기록](examples/fix/coverage.json)으로 해당 후보를 검토한다. 배포 전에는 배포 기록을 생략한다. **배포 후 확인 대기** 상태는 수정 배포를 막지 않는다.
3. 배포 후 [rollout.json](examples/fix/rollout.json)에 `project`와 `results`를 넣는다. 앱별로 `app`, `environment`, `build`, `artifact`, `source`, `evidence`를 기록한다. 검사된 산출물과 일치하고 출처와 증빙 번호가 확인돼야 대조를 마친다. 누락·중복·불일치는 확인 필요로 남는다.

### 수정 전과 수정 후 증빙

[incidents.json](examples/fix/incidents.json)의 `project`와 `cases`에 과거 서버 전용 키 지적을 넣는다. 다음 검토에서도 추적 중인 건을 포함한다. hipot은 이전 원장을 자동으로 불러오지 않는다. 입력에서 사라진 건의 종결 여부는 판단할 수 없다.

| 항목 | 기록할 내용 |
|---|---|
| `case`, `app`, `environment`, `ref` | 프로젝트 내 고유한 조치 번호(1~9자리 양의 정수), 대상 앱과 환경, 당시 키의 비식별 참조 번호. 기존 지적 보고서의 ID와 자동 병합하지 않는다. |
| `exposure` | `confirmed` 과거 공개 확인, `prevented` 공개 전 차단, `unknown` 과거 공개 여부 미확인 |
| `before` | 수정 전 실패 기록 한 건. 발견 당시의 `build`, `artifact`, `source`, `evidence`를 넣는다. 수정 후보와 산출물이 구분돼야 한다. |
| `after` | 수정 후 검증 기록 배열. 각 행에 이번 `build`, `artifact`, `source`, `evidence`와 아래 `checks`를 넣는다. 여러 실행으로 나눠 제출할 수 있다. |

`before`와 `after`의 출처는 배포 목록의 `incident_source`와 대조한다. 조치 한 건 안에서 증빙 번호를 재사용하거나 결과가 충돌하면 종결 검토를 보류한다. 수정 후 각 검사는 `pass`, `fail`, `skip` 중 하나로 기록한다.

| 적용 조건 | 필요한 검사 |
|---|---|
| 모든 건 | `functional` 정상 기능 확인 |
| 과거 공개 확인 | `revoked` 키 폐기, `replaced` 키 교체, `retired` 이전 키 사용 중단 |
| 과거 공개 확인 | `restricted` 교체한 키의 부여 권한이 승인 범위 이내인지 확인한 결과, `alert_received` 이상 사용 모의 알림이 담당자에게 도착했는지 확인한 결과 |
| 과거 공개 확인 | `sessions` 관련 세션 검토, `impact` 영향 범위 검토 |
| 과거 공개 확인 | `cdn` 캐시, `previous` 과거 공개본, `preview` 미리보기, `rollback` 롤백 후보 정리 |

**v0.23.1 변경** · 과거 공개가 확인된 사고는 `restricted`와 `alert_received`도 종결 검토에 필요하다. 이전 입력에서 이 결과가 빠지면 미확인으로 남고 해당 사고는 미종결이다. 교체, 정상 호출, 일상적인 예산 경보로 두 검사를 대신할 수 없다. 수정본 배포 권고는 별도로 유지한다. 수정 전 기록과 연결되지 않거나 같은 조치에서 증빙 번호를 재사용한 행은 원장에 남기고 통과 근거에서 제외한다.

[가상 조치 17번](examples/impact/incidents.json)에서 교체 키 권한 제한, 알림 수신과 정상 기능은 통과하지만 노출 키의 폐기는 미확인이다. 원장의 `followup.incidents[].checks`에서 항목별 결과를 보고, 소유자가 확인한 키와 연결된 건은 `keys.impacts[].incidents[].defense`에서도 네 결과를 확인한다. hipot은 제출한 시험 결과를 검토한다. 알림을 보내거나 키를 사용하지 않는다.

공개 전 차단이 확인됐다면 폐기 증빙을 요구하지 않는다. 과거 공개 여부가 불명확하면 확인 전까지 미종결이다. 이전 서버 전용 값이 같은 앱·환경의 저장소 이력에만 남았고 과거 공개 기록과 출처가 일치하면 과거 사고로 추적한다. 현재 설정에서도 발견되면 보류하고 공개 파일이나 브라우저 전달 결과에 남았다면 차단한다. 저장소 이력에만 남은 값도 소유자가 악용을 확인한 기록(`confirmed_abuse`)이 있으면 배포를 보류한다. 담당자가 키 사용 중단과 영향 범위를 확인해야 한다.

수정 후보의 키 검사가 `clear`이고 배포 기록 전체가 일치하며 해당 건의 필수 증빙이 갖춰지면 **종결 검토 가능**으로 표시한다. 최종 승인은 담당자가 맡는다. 결과는 원장의 `followup.rollout`과 `followup.incidents`에 각각 남는다. 원문 증빙 번호는 입력 파일의 조치 번호와 행 순서로 찾는다.

## 기존 지적을 검토할 때

다음 원본은 배포 자료와 함께 넣거나 기존 방식대로 따로 사용할 수 있다. 재검증 결과에는 대응하는 원본 지적이 필요하다.

| 파일 | 입력 방식 |
|---|---|
| [external.json](examples/external.json) | 외부 감사 결과의 요약 배열 |
| [internal.json](examples/internal.json) | 내부 리뷰나 Claude Security 결과를 아래 공통 형식으로 정리한 배열 |
| [findings.json](examples/findings.json) | [Cloudflare 보고서 스키마](https://github.com/cloudflare/security-audit-skill/blob/main/skills/security-audit/report-schema.json)의 배열에서 `fingerprint`, `verdict`, `title`, `severity.overall_severity`만 읽는다. 예시는 이 필드만 발췌한 가상 입력이다. |
| [recheck.json](examples/recheck.json) | 선택 사항. 한 버전에 대해 따로 수행한 회귀 검사 결과와 증빙 번호를 넣는다. |

내부·외부 요약 예시는 다음과 같다. 고객명과 키, 실제 데이터는 제목에 넣지 않는다.

```json
[
  {"id":"DOC-17","title":"견적서 목록의 고객사별 자료 분리","control":"tenant","severity":"high","verdict":"confirmed"}
]
```

- 같은 문제로 확인한 경우에만 여러 출처에 같은 `id`를 부여한다. Cloudflare와 연결할 때는 `fingerprint`를 그대로 쓴다. 제목만으로 합치지 않는다. 한 파일 안에서 ID가 중복되거나 구체적인 분류가 충돌하면 검토를 중단한다.
- `confirmed`는 지적 사항이다. 위험도는 `critical`, `high`, `medium`, `low`, `informational` 중 하나가 필요하다. 여러 출처가 겹치면 기각되지 않은 위험도 중 가장 높은 값을 쓴다.
- `needs_validation`만 있으면 사실 확인으로 둔다. `rejected`만 있으면 건수만 남긴다. 기각과 다른 판정이 섞이면 판정 상충을 표시한다.
- 문자열 참조값과 ID는 영문·숫자로 시작하며 `._:/@+-`도 사용할 수 있다. 최대 512자다. 프로그램이 입력 속 주소나 파일을 열지 않는다.

## 수정 후 확인

`recheck.json`의 `revision`에는 검토한 빌드 번호, `evidence`에는 테스트 실행 번호를 넣는다. 같은 ID와 분류의 원본을 함께 둔다.

```json
{
  "revision": "build-42",
  "results": [
    {"id":"DOC-17","control":"tenant","evidence":"CI-201","checks":{"isolated":"pass","authorized":"fail"}}
  ]
}
```

위 예시는 다른 고객사 자료를 차단했지만 정상 사용자의 조회도 실패했다. 이때는 정상 조회 권한을 복구하고 두 조건을 다시 검사해야 한다.

| 분류 | 필요한 결과 |
|---|---|
| [tenant](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html) | `isolated` 다른 고객 자료 차단 · `authorized` 정상 조회 |
| [public-build](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html) | `clean` 비밀값 제거 · `revoked` 노출 키 폐기 · `functional` 정상 동작 |
| [proxy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Forwarded-For) | `trusted` 신뢰 경로 밖 정보 제외 · `recorded` 정상 접속 주소 기록 |
| [dependency](https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html) | `version` 수정 버전 반영 · `functional` 정상 동작 |
| general | `protected` 보호 동작 · `functional` 정상 동작. 별도 분류가 없는 Cloudflare 단독 결과에도 적용한다. |

확정된 지적의 필수 결과가 모두 `pass`여도 **제출 결과 통과 · 독립 확인 대기**로 표시한다. 기존 `recheck.json`만으로는 이슈별 검사 대상과 실행 출처를 검증할 수 없다. 파일 검사 범위가 일치해도 기존 지적은 자동으로 종결되지 않는다. `fail`이 하나라도 있으면 실패, 그 밖에 `skip`이나 누락이 있으면 증빙 부족이다. 재검증 기록 자체가 없으면 조치 필요로 남긴다.

**검토 범위** · `review`는 제출된 기록끼리 대조한다. 실제 코드와 증빙의 진위, 운영 중인 버전을 직접 확인하지 않는다. 새 버전을 검토할 때 이전 증빙을 재사용하지 않는다. 서비스 접속, 코드 탐색, 패치, 독립 재시험을 수행하지 않는다.

## 이전 검사와 비교

**`$hipot:review demo history` 또는 `/hipot:review demo history`**로 [빌드 40](examples/history/first/account-checks.json) → [41](examples/history/second/account-checks.json) → [42](examples/history/account-checks.json)를 비교한다. B사 관리자의 타사 자료 접근이 차단됐다가 다시 허용돼 재발 1건으로 표시된다. A사 회원의 소속 자료 조회는 복구됐지만, 타사 자료까지 조회할 수 있게 된 문제는 신규 발견으로 남는다.

**재검사 안내**는 이전 원장이 연결되면 콘솔과 HTML에서 재발 → 신규 발견 → 지속 → 확인 필요 → 해결 순으로 이번에 먼저 볼 변화를 짚어 준다. 이 순서는 이력 안에서만 사용한다. 기존 지적만 대조할 때는 `history-scope.json`으로 프로젝트를 지정한다. 새 자료가 없을 때 이전 문제를 해결로 간주하지 않는다. 기본 소스 검사의 파일 번호는 원장에 연결하지 않는다.

**웹 검사 기록 수**는 지적의 변화와 따로 표시한다. v0.40.1부터 같은 프로젝트, 식별할 수 있는 앱, 환경, 빌드 번호와 검사 기준 버전이 일치하면 두 원장에서 기록을 제출한 위치 수를 비교한다. 예를 들어 `브라우저 기록 0/7 → 7/7 · 변경 검토 기록 0/5`이면 브라우저 7곳의 기록이 추가됐고 변경 검토 5곳의 근거는 여전히 없다. 기록 안의 키 참조가 0건이어도 검사한 위치에 포함한다. 빠진 기록은 제외한다. 수가 같아도 세부 위치와 관찰 내용은 달라질 수 있다.

기존 13판 원장을 그대로 사용한다. 앱이 익명으로만 표시되거나 이전 기록이 누락·중복됐거나 빌드가 다르면 이번 기록만 표시한다. v0.41.1부터 이전 원장의 검사 기록 번호가 여러 대상에 연결되거나 미연결 목록에도 있으면 해당 번호를 쓰는 대상에만 `이전 범위 비교 불가`를 표시한다. 제출 항목 수 비교에는 파일 동일성이나 통과 여부를 추론하는 기능이 없다. 재발·해결 판정, 계정 CI 종료 코드와 웹 배포 권고에는 영향을 주지 않는다.

### 원장 연결하기

1. 첫 검사 결과를 저장한다. 예를 들어 Codex에서 `$hipot:review 결과 저장해줘`를 실행한다. 첫 원장은 비교 기준이 된다. 이때 발견된 문제는 아직 신규나 재발로 집계하지 않는다.
2. 다음 검사에서는 `$hipot:review /절대/경로/ledger.json과 비교하고 결과 저장해줘`처럼 **직전 원장**을 지정한다. Claude Code에서는 `/hipot:review`를 사용한다. 또는 직전 원장을 이번 입력 폴더의 `security-reports/previous-ledger.json`으로 두면 기본 검토가 자동으로 비교한다. 두 방법을 함께 쓰면 중단한다.
3. 다음번에는 방금 생성된 원장을 연결한다. 원장 하나에 각 항목의 마지막 판정이 남는다. 회차를 건너뛰거나 이전 원장을 연결하지 않고 새로 시작하면 그 사이에 발생한 해결·재발을 구분할 수 없다.

CLI에서는 `hipot/` 폴더에서 아래 가상 입력으로 확인할 수 있다. 이 예시는 임시 폴더를 만들고 마지막에 저장 경로를 표시한다.

```sh
(
  set -eu
  work=$(mktemp -d)
  python3 -I -B scripts/review.py examples/history/first --save-to "$work/40"
  python3 -I -B scripts/review.py examples/history/second \
    --previous "$work"/40/review-*/ledger.json --save-to "$work/41"
  python3 -I -B scripts/review.py examples/history \
    --previous "$work"/41/review-*/ledger.json --save-to "$work/42"
  echo "$work/42"
)
```

### 변경 판정 기준

| 표시 | 필요한 근거 |
|---|---|
| 신규 발견 | 연결한 이력에서 처음 확인된 문제 |
| 지속 | 미해결 상태였던 동일 항목에서 문제가 계속 확인됨 |
| 확인 필요 | 이전 문제를 이번에 확인하지 못했거나, 더 낮은 빌드·같은 빌드의 다른 산출물·새 실행 증빙 없이 달라진 판정을 제출함 |
| 해결 | 이전 문제와 같은 범위에서 새로운 검사 결과가 기준을 충족함. 기존 감사 지적에는 아래의 독립 확인 기록도 필요함 |
| 재발 | 한 번 해결된 항목에서 새 실행으로 문제를 다시 확인함 |

- 계정은 고객사·역할·준비 방식별로 가입과 인증, 소속 자료 정상 조회, 타사 자료 차단을 따로 비교한다. 추가 권한·세션 검사는 동작별로 기대 결과가 같을 때만 해결을 인정한다. 시험 오류·미실시와 로그인 실패는 타사 접근 차단의 근거로 쓰지 않는다.
- 견적서 조회·공유·운영·AI는 각 문항의 세부 영역별로 비교한다. 같은 프로젝트·앱·환경·출처·기준 버전·문항 번호와 버전을 사용한다. 허용 범위나 시험 조건을 변경하면 문항 버전도 올린다. 앱 순서, 폴더 번호와 화면에 표시되는 지적 번호가 바뀌어도 연결된다.
- [필드 사용 목적](#필드-사용-목적과-승인-근거)은 문항과 경로별 승인 목록의 필드·목적·승인 번호가 같을 때 비교한다. 해결·재발에는 새 실행과 새 검토 증빙이 필요하다. 전달 필드, 과거 영향 집계와 별도로 추적한다.
- [개인정보 노출 후 복구](#개인정보-노출-후-복구)에서는 `document.field_recheck`로 수정본을 추적한다. 같은 사건·과거 빌드·산출물·경로·기간·제거 및 유지 필드·허용 목록에서 새 실행과 새 증빙으로 재검사한다. 이 항목의 해결은 수정본 전달 필드에 한정된다. 집계나 사고 전체를 종결하는 표시는 아니다.
- 모의 경보는 문항과 사건 종류별로 담당자·기한·감사 조건이 같아야 비교한다. 경보 전달 판정을 바꾸려면 새 실행과 새 사건 번호가 필요하다. [복구 재검증](#감사-로그-복구-점검)은 원래 중단 사건을 유지한다. 이전 판정의 수신 증빙을 재사용할 수 없다. 이전 원장에서 `alerts.*` 항목의 `event_ref`·`receipt_ref`로 비교한다. 번호 원문은 저장하지 않는다.
- [초대 회수](#초대-취소와-권한-회수)는 문항과 사건·고객사·사용자·초대·회수 대상·정상 권한이 같은 경우에만 비교한다. 승인 목록의 순서는 바뀌어도 된다. 해결·재발에는 새 실행과 해당 항목의 새 증빙이 필요하다. 회수할 권한이 있다면 권한 회수 판정을 바꿀 때 정상 권한 증빙도 새로 제출한다.
- [다중 기기 세션 회수](#다중-기기-세션-회수와-로그인-복구)는 문항과 사건·고객사·사용자·기기별 세션 목록·대조 사용자와 세션·승인 번호를 유지한다. 목록 순서는 바뀌어도 된다. 해결·재발에는 새 실행과 새 증빙 번호가 필요하다. 승인 목록에서 기기를 삭제해 이전 문제를 종결할 수 없다.
- [관리자 인증 정책](#관리자-인증-정책)은 문항, 시험 번호, 고객사, 관리자, 역할과 필수 조건 집합을 유지한다. 설정·정상 로그인·조건별 차단을 따로 추적한다. 해결·재발 판정에는 새 실행과 새 증빙 번호가 필요하다. 필수 조건을 줄인 결과로 이전 문제를 종결할 수 없다.
- [개인정보 내보내기](#개인정보-내보내기-한도)는 문항, 시험 번호, 고객사, 역할별 사용자와 승인 한도를 묶어 설정·정상 내보내기·차단을 따로 추적한다. 한도를 늘리거나 시험을 생략해도 이전 지적은 남는다. 해결·재발 판정에는 새 실행과 새 증빙 번호가 필요하다.
- [대량 조회 경보](#개인정보-대량-조회-경보)는 같은 문항·고객사·사용자·요청 수·집계 구간·행 수 기준·담당자·수신 기한에서 비교한다. 판정을 바꾸려면 새 실행과 새 모의 사건이 필요하다. 수신이 확인된 경우 직전 수신 증빙 번호를 재사용할 수 없다.
- [오탐 대조 시험](#대량-조회-경보-오탐-검증)은 대조 유형과 요청별 고객사·사용자·시각·행 수까지 같아야 비교한다. 배열 순서는 무관하다. 해결에는 새 실행·사건·관찰 증빙과 같은 실행의 기준 초과 시험 통과가 필요하다.
- [다운로드 경보](#비정상-다운로드-경보)는 같은 문항과 시험별 승인 조건, 각 요청의 고객사·사용자·파일 번호·시각·전송 결과가 같아야 비교한다. 순서는 무관하다. 해결·재발 판정에는 새 실행과 새 사건 번호가 필요하다. 직전 수신 증빙을 재사용할 수 없다.
- [파일 일괄 공유 중지](#파일-일괄-공유-중지)는 문항·사건·고객사와 승인한 링크별 파일·소유자·조치·유형을 고정한다. 목록 순서가 바뀌어도 비교한다. 해결·재발에는 새 실행과 새 증빙 번호가 필요하다.
- [파일 접근 정책 복원](#파일-접근-정책-복원)은 같은 공유 중지 범위에 승인 번호와 파일별 승인 열람자 목록까지 대조한다. 해결·재발에는 새 실행과 새 복원 증빙이 필요하다. 공유 중지 증빙만 새로 제출하면 복원 지적은 확인 필요로 남는다.
- [외부 연동 신규 권한 경보](#외부-연동-신규-권한-경보)는 같은 문항, 변경 전 권한과 추가할 권한, 담당자와 기한을 대조한다. 순서는 무관하다. 해결·재발에는 새 실행과 새 사건이 필요하고 직전 수신 증빙을 재사용할 수 없다.
- 웹 키는 앱·환경별 **배포 후보의 서버 전용 값 노출 여부**를 비교한다. 배포 차단을 문제로 기록하고 같은 범위의 키 검사가 기준을 충족하면 해결로 표시한다. 보류나 검사 자료 누락으로는 해결되지 않는다. 개별 키 폐기와 기존 사고 종결은 [사고 조치](#수정-배포와-기존-사고)에서 별도로 확인한다.
- 이전 항목이 사라져도 마지막으로 확인된 판정을 보존한다. 해결된 상태가 계속되면 해결 건수를 다시 올리지 않는다. 이력 비교는 현재 배포 권고나 계정 CI 판정을 바꾸지 않는다.

### 기존 감사 지적의 독립 확인

기존 지적만 검토하면 입력 폴더에 `history-scope.json`으로 프로젝트 별칭을 지정한다. 처음에는 `{"project":"quotes"}`만 넣어도 된다. 배포 목록·기능 목록·승인 기준이 있으면 해당 프로젝트를 사용한다. 지적은 프로젝트·원본 ID·분류로 추적한다. 서로 다른 앱의 지적에는 구분되는 ID를 사용한다.

[수정 후 확인](#수정-후-확인)의 필수 검사를 모두 통과하고 담당자가 대상과 실행 출처를 별도로 대조한 경우에만 아래처럼 확인 기록을 추가한다.

```json
{
  "project": "quotes",
  "confirmations": [
    {"id":"DOC-17","control":"tenant","revision":"build-43","evidence":"CI-202","review":"QA-88"}
  ]
}
```

`id`와 `control`은 이번 지적, `revision`과 `evidence`는 이번 재검증 기록에 맞춘다. `review`는 별도의 담당자 확인 번호다. 같은 재검증 실행을 다시 제출하거나 기각·누락된 기록으로 문제를 닫지 않는다. 해결 뒤 예전 지적만 다시 제출해도 재발로 집계되지 않는다. 재발에는 새 실행의 재검증 실패가 필요하다.

**신뢰 범위** · hipot은 제출한 기록의 일치 여부를 대조한다. 담당자 본인 여부, 검사 실행과 원장 진위는 확인할 수 없다. 접근을 제한한 저장소에서 직전 원장을 가져온다. 이전 원장의 문구는 출력하지 않는다. 이력의 비교용 식별값은 여러 실행에서 연결할 수 있으므로 원장도 보호한다. 13판 이전 원장은 프로젝트와 항목 연결 정보가 부족하다. 이전 입력 폴더를 이 버전으로 다시 검토·저장한 뒤 사용한다. `--demo` 계열로 저장한 원장은 실제 검토에 사용할 수 없다.

## 저장과 검증

기본 실행은 원본의 제목·식별자·설명·코드를 콘솔에 표시하지 않는다. Codex와 Claude Code에는 분류와 번호가 포함된 요약이 전달된다. 모델에 요약도 보내지 않으려면 Python CLI만 사용한다.

`review`에서 저장을 요청하면 실행별 하위 폴더에 `report.csv`, `report.html`, `ledger.json`을 만든다. hipot의 Codex 저장 위치는 `${CODEX_HOME:-$HOME/.codex}/hipot/reports`이며 쓰기 권한이 필요할 수 있다. Claude Code에서는 [플러그인 데이터 폴더](https://code.claude.com/docs/en/skills)를 사용한다. CLI의 `--save-to`는 절대 경로를 받는다.

**CSV로 확인하기** · `구분` 열에서 `지적`을 선택하면 중복을 합친 지적마다 위험도, 근거와 다음 조치를 볼 수 있다. `키 판정`, `키 영향`, `키 조치`로 노출 위치·권한·담당자별 할 일을, `검사 영역`으로 앱별 점검 범위를, `변경`으로 이전 검사와 달라진 점을 확인한다. 제출한 자료에 따라 행이 달라진다. 비어 있는 칸은 통과나 0건을 의미하지 않는다.

CSV는 한글을 위해 UTF-8 BOM으로 저장한다. 수식으로 해석될 수 있는 텍스트 앞에는 작은따옴표를 붙인다. 일반 지적의 원문 제목·식별자·증빙 문자열이나 키 원문을 담지 않는다. 자세한 내용은 HTML을 열고, 다음 비교에는 13판 JSON 원장을 사용한다.

터미널에서는 `--csv`로 CSV만 만들 수 있다. `--html`, `--csv`, `--save-to` 중 하나를 선택한다. 새 파일명을 사용해야 하며 기존 파일을 덮어쓰지 않는다. `hipot/`에서 가상 자료로 확인하는 예시다.

```sh
python3 -I -B scripts/review.py --demo --csv report.csv
python3 -I -B scripts/review.py --demo --save-to "$PWD/outputs"
```

원장 형식은 13판이다. `history`에 비교 대상과 마지막 판정 `items`, 이번 변경 건수 `counts`, 이전 원장 연결 여부 `compared`를 기록한다. 프로젝트를 하나로 정할 수 없으면 `history`는 `null`이다. `account_gate`에 CI 종료 코드와 통과·조치·미확인·제외 대상 수를 담는다. 기본 실행에서는 `null`이다. JUnit 입력은 계정 기록의 `format`과 계정별 `junit`에 표시한다. `keys.scans`에는 Gitleaks 보고서 연결 결과를 기록한다. 여러 앱의 통합 검토는 `apps`에, 단일 앱은 다음 항목에 기록한다. `project`에 12개 영역의 범위와 제출 현황을 담는다. `accounts`에 계정별 가입·로그인과 조회, `documents`에 견적서 조회와 전달 필드, `sharing`에 입력·공유·연동, `operations`에 PDF 운영 점검, 경보 자료가 있을 때만 `alerts`에 모의 경보 전달, `ai`에 AI의 문서 열람과 외부 발송 검토 결과를 기록한다. 회수 자료가 있으면 `revocation.records`에 항목별 `areas`와 회수 대상·확인·잔존·미확인 건수 `grant_counts`를 기록한다. 대조할 수 없으면 건수는 `null`이다. 다중 기기 자료가 있으면 `sessions.records`에 네 항목의 `areas`와 회수 직후(`cutoff`)·재로그인 후(`recheck`)의 `session_counts`를 기록한다. 각 단계의 `devices`는 기기별 집계다. 관리자 인증 자료가 있으면 `admin.records`에 설정(`settings`)·정상 로그인(`normal`)·조건별 차단(`enforcement`)의 `areas`와 차단이 확인된 조건 이름 `blocked`를 기록한다. 이번 판정에는 `admin.evidence`로 선택한 행과 `conflicts`를 함께 확인한다. 내보내기 자료가 있으면 `exports.records`의 `areas`와 `notes`에 역할별 설정(`export_settings`), 정상 내보내기(`export_normal`), 거부 대상 차단(`export_denial`) 판정과 근거를 남긴다. 이번 판정에는 `exports.evidence`와 `conflicts`를 함께 본다. `scope`는 웹 파일 검사 범위, `keys`는 키별 판단, `followup`은 배포 후 대조와 사고 기록, `issues`는 기존 지적, `recommendation`은 첫 화면의 권고다.

노출 사건을 연결하면 `documents.evidence`로 선택된 행의 `areas.affected`(과거 영향 집계), `areas.data`(수정본 전달 필드)와 `conflicts`를 확인한다. `exposure.channels`에는 경로별 기간, 필요한 일수(`expected`), 제출한 기간 내 일수(`covered`)와 중복 제거 인원(`distinct`)을 기록한다. 전체 인원 `exposure.distinct`가 `null`이면 미확인이다. 사건 번호와 사용자 명단, 일별 인원 원문은 저장하지 않는다.

대량 조회 자료가 있으면 `volume.evidence`로 선택한 `volume.records` 행의 `areas.volume_alert`와 `conflicts`를 함께 본다. `window`에는 시험 시작부터 최초 초과까지 걸린 초(`seconds`), 해당 구간의 합계(`rows`), 1행 이상 전달된 요청 수(`requests`), 단일 최대 행 수(`largest`)를 남긴다. `timing`의 경보 및 수신 시간은 **최초 초과 시점부터** 계산한 초다. 누적 시험 조건을 확인하지 못하면 `window`와 `timing`은 `null`이다.

다운로드 자료는 `downloads.evidence`에 해당하는 `downloads.records` 행의 `areas`와 `conflicts`를 함께 본다. 두 시험별로 `windows`는 최초 초과 시각(`seconds`)과 전송 횟수(`downloads`), 파일 수(`files`)를 담는다. `timing`은 최초 초과부터 잰 경보와 수신 시간이다. 초과를 확인하지 못하면 두 값은 `null`이다.

공유 중지는 `suspension.evidence`가 지정한 행의 `areas`, `conflicts`, `incomplete`를 함께 본다. `counts.all_links`는 중지할 링크 단위, `counts.restore_policy`는 파일 단위, 나머지 `counts`는 링크별 파일 유형 단위다. `required`는 대상 수, `passed`는 차단 또는 유지 성공, `failed`는 중지 후 열람 허용 또는 정상 열람 차단, `unknown`은 미확인이다. 충돌한 항목의 집계는 보류한다.

복원 판정은 같은 행에 `restore_policy`(파일별 권한 일치), `restore_revoked`(철회된 공유 차단), `restore_unaffected`(무관한 공유), `restore_owner`(소유자 열람)를 추가한다. 권한이 늘고 줄어든 파일은 불일치 한 개로 세고 양쪽 조치를 모두 표시한다. 열람자 목록은 저장하지 않는다.

외부 연동은 `sharing.evidence`가 선택한 행에서 `areas.integration`과 `areas.grant_alert`를 구분한다. `grant_alert.counts`는 신규 권한 수(`added`), 경보에 정확히 표시한 수(`matched`), 누락(`omitted`), 잘못 표시한 수(`unexpected`)를 담는다. `timing`의 초는 권한 부여 시점부터 계산한다. 비교하지 못한 집계·시각은 `null`이다. `conflicts`와 `grant_alert.incomplete`를 함께 확인한다.

대조 자료가 있으면 같은 행의 `areas`에 세 가지 대조 판정이 추가된다. `controls`에 각 시험의 사용자별 최대 누적량 `peak`, 합산 최대 `combined`, 마지막 요청 `last_request`, 필요한 관찰 종료 시각 `observe_until`, 경보와 수신 기록을 남긴다. 시간은 **각 대조 시험 시작부터** 계산한 초다. 요청 조건을 확인하지 못한 시험의 측정값은 `null`이다.

이전 원장이나 `history-scope.json`, 프로젝트 기능 목록이나 계정·견적서·공유·운영·AI 자료나 웹 배포·사고 자료가 있거나 기각된 건을 포함해 `public-build` 지적이 하나라도 있으면 `redacted`가 참이다. 이때 원문 제목·문자열 식별자·증빙 문자열을 숨기고 승인된 분류와 번호만 표시한다. 그 밖의 기존 지적만 검토할 때는 원장에 실제 식별자와 증빙 번호가, HTML에는 제목도 들어간다. 저장 파일은 원본 보고서와 같은 수준으로 취급한다.

```sh
python3 -I -B -m unittest discover -s tests -v
claude plugin validate . --strict
claude --plugin-dir . plugin details hipot
```
