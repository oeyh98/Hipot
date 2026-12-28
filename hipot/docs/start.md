# 첫 실행과 명령 예시

[사용 설명서 목차](../README.md)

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

hipot의 `review`는 [여러 앱을 비교](project.md#여러-앱-통합-검토)하거나 [프로젝트별 검사 범위](project.md#프로젝트별-검사-범위)를 정하고 제출된 검사 기록을 담당자가 승인한 기준과 비교한다. [가입·로그인과 고객사 격리](accounts.md#계정-준비와-고객사-격리), [관리자 인증 정책](accounts.md#관리자-인증-정책), [다중 기기 세션 회수와 로그인 복구](accounts.md#다중-기기-세션-회수와-로그인-복구), [초대 취소와 권한 회수](accounts.md#초대-취소와-권한-회수), [개인정보 대량 조회 경보](privacy.md#개인정보-대량-조회-경보), [개인정보 내보내기](privacy.md#개인정보-내보내기-한도), [견적서 조회](documents.md#견적서-조회와-고객-요구서-검토), [입력·공유·연동](sharing.md#입력과-파일-공유-및-외부-연동), [외부 연동 신규 권한 경보](sharing.md#외부-연동-신규-권한-경보), [비정상 다운로드 경보](sharing.md#비정상-다운로드-경보), [파일 일괄 공유 중지](sharing.md#파일-일괄-공유-중지), [파일 접근 정책 복원](sharing.md#파일-접근-정책-복원), [PDF 운영 점검](operations.md#견적서-pdf-운영-점검), [모의 경보 전달](operations.md#모의-경보-전달-점검), [AI 요약·발송 승인](ai.md#ai-견적서-요약과-발송-승인), [웹 키 노출](keys.md#웹-키-검사와-권한-대조), [수정 배포와 사고 조치](followup.md#수정-배포와-기존-사고), [기존 지적](followup.md#기존-지적을-검토할-때)을 검토할 수 있다. `lab`은 메모리에서 가상 계정과 문서로 실습한다.

## 1분 실습

Python 3.9 이상을 사용한다. 로컬 소스 검사의 키 후보 탐지에는 별도로 설치된 [Gitleaks](https://github.com/gitleaks/gitleaks/tree/v8.30.1)가 필요하다. [브라우저 예시](build.md#브라우저-전달-경로-검사)에는 Node.js·Playwright와 Chromium이 필요하다. 준비한 검사 기록 검토에는 Python 표준 라이브러리만 사용한다.

[설치 및 연결](../../START-HERE.md)에서 Codex, Claude Code 또는 터미널 사용 방법을 선택하세요. 아래 명령은 각 도구의 대화창에 입력합니다.

### 실행 예시

| Codex CLI | Claude Code | 확인할 내용 |
|---|---|---|
| `$hipot:init 준비` | `/hipot:init 준비` | 기존 설정을 기준으로 빠진 자료, 다음 행동과 앱별 제출 위치를 확인한다. |
| `$hipot:scan 범위만` | `/hipot:scan 범위만` | 프로젝트 파일 내용을 열지 않고 선택 수, 제외 사유와 다음 행동을 확인한다. |
| `$hipot:scan 미리보기` | `/hipot:scan 미리보기` | 프로젝트 유형과 검사할 파일 수를 확인한다. |
| `$hipot:scan` | `/hipot:scan` | 현재 프로젝트의 소스·설정에서 키 후보와 공개 환경변수 이름을 점검한다. |
| `$hipot:scan demo parallel` | `/hipot:scan demo parallel` | 내장된 가상 검사 4종을 병렬로 대조한다. |
| `$hipot:scan parallel 미리보기` | `/hipot:scan parallel 미리보기` | 실행할 검사와 선택하지 않은 범위를 확인한다. |
| `$hipot:scan parallel` | `/hipot:scan parallel` | [병렬 검사](scan.md#병렬-검사)로 현재 소스와 준비된 기록을 함께 확인한다. |
| `$hipot:scan demo build` | `/hipot:scan demo build` | [가상 빌드](build.md#테스트-빌드의-전달-경로-검사)의 소스맵에만 남은 서버용 표식을 찾는다. |
| `$hipot:scan build 미리보기` | `/hipot:scan build 미리보기` | 테스트 빌드의 배포 목록과 검사 기록을 대조한다. |
| `$hipot:scan build` | `/hipot:scan build` | 준비된 테스트 빌드의 공개 예정 파일별로 서버용 표식이 전달되는지 확인한다. |
| `$hipot:scan demo browser` | `/hipot:scan demo browser` | 내장 합계 화면을 오프라인 Chromium에서 열어 정상 응답과 503 오류 경로를 비교한다. |
| `$hipot:scan browser 미리보기` | `/hipot:scan browser 미리보기` | 배포 목록, 빌드 기록과 브라우저 기록의 연결만 대조한다. |
| `$hipot:scan browser` | `/hipot:scan browser` | 준비된 빌드와 브라우저 기록을 대조해 일곱 위치의 전달 여부를 확인한다. |
| `$hipot:scan demo egress` | `/hipot:scan demo egress` | 내장 화면이 만든 요청과 메모리 모의 수신 결과를 비교한다. |
| `$hipot:scan egress 미리보기` | `/hipot:scan egress 미리보기` | 빌드·브라우저·전송 기록과 선택한 집계의 연결을 확인한다. |
| `$hipot:scan egress` | `/hipot:scan egress` | [외부 전송 검사](build.md#외부-전송-검사)로 요청, 전송 전 차단과 수신 결과를 구분한다. |
| `$hipot:init 미리보기` | `/hipot:init 미리보기` | 만들 파일과 빠진 자료를 확인한다. 파일은 만들지 않는다. |
| `$hipot:init` | `/hipot:init` | 새 작업 폴더에 기능 목록을 만들고 검사 범위를 확인한다. |
| `$hipot:lab` | `/hipot:lab` | 자료 분리 규칙과 가상 계정 4명의 권한을 비교한다. 회원이 초대를 만들거나 회수한 계정으로 자료가 열리는 사례도 확인한다. |
| `$hipot:review evaluate` | `/hipot:review evaluate` | [hipot 자체 평가](evaluation.md#hipot-자체-평가)로 12개 영역에서 판정과 이력이 가상 사례의 기대값에 맞는지 확인한다. |
| `$hipot:review benchmark` | `/hipot:review benchmark` | [솔빛 탐지 품질 평가](evaluation.md#솔빛-탐지-품질-평가)에서 12개 영역별 탐지·오탐·미탐·미검사율과 복합 사례의 판단 오류를 확인한다. |
| `$hipot:review benchmark 비교` | `/hipot:review benchmark 비교` | 직접 지정한 이전 솔빛 `benchmark.json`과 같은 사례의 판정 변화를 비교한다. |
| `$hipot:gitleaks` | `/hipot:gitleaks` | [기존 Gitleaks 보고서](keys.md#gitleaks-보고서-연결)를 키·파일 목록에 연결한다. |
| `$hipot:review demo gitleaks` | `/hipot:review demo gitleaks` | 소스와 빌드에서 발견된 키의 보류·차단·허용을 구분한다. |
| `$hipot:review demo apps` | `/hipot:review demo apps` | 고객용 웹, 관리자 웹, 공유 페이지, 위젯의 누락과 조치 순서를 비교한다. |
| `$hipot:review demo project` | `/hipot:review demo project` | 기능 목록을 기준으로 12개 영역의 조치·검사 누락·확인 질문과 제외 근거를 확인한다. |
| `$hipot:review demo accounts` | `/hipot:review demo accounts` | 8개 조회 중 B사 관리자의 A사 견적서 열람만 잘못 허용됐다. |
| `$hipot:review demo history` | `/hipot:review demo history` | [세 번의 검사 결과](history.md#이전-검사와-비교)에서 신규 발견·지속·해결·재발과 확인 필요를 구분한다. |
| `$hipot:review demo ci` | `/hipot:review demo ci` | [JUnit 검사](ci.md#계정-회귀-검사와-ci)의 정상·오류·미실시·타사 접근 허용을 구분한다. |
| `$hipot:review demo invite` | `/hipot:review demo invite` | [팀 초대](accounts.md#역할별-권한과-세션-회수)의 거절 뒤 저장, 승인 뒤 복수 생성, 가입·접근 미확인을 확인한다. |
| `$hipot:review demo revocation` | `/hipot:review demo revocation` | [초대 취소와 권한 회수](accounts.md#초대-취소와-권한-회수)에서 재사용 차단, 남은 접근 권한과 기존 정상 권한을 구분한다. |
| `$hipot:review demo sessions` | `/hipot:review demo sessions` | [다중 기기 세션 회수와 로그인 복구](accounts.md#다중-기기-세션-회수와-로그인-복구)에서 재로그인 뒤 다시 열린 기존 세션을 확인한다. |
| `$hipot:review demo admin` | `/hipot:review demo admin` | [관리자 인증 정책](accounts.md#관리자-인증-정책)에서 다중 인증이 필수인데도 관리자 권한이 열린 사례를 확인한다. |
| `$hipot:review demo exports` | `/hipot:review demo exports` | [내보내기 한도](privacy.md#개인정보-내보내기-한도)를 넘어서 거부된 요청에 파일과 1행이 전달된 사례를 확인한다. |
| `$hipot:review demo volume` | `/hipot:review demo volume` | [누적 조회량이 기준을 넘은 뒤](privacy.md#개인정보-대량-조회-경보) 경보는 5초 만에 발생했지만 담당자가 42초 뒤에 수신한 사례를 확인한다. |
| `$hipot:review demo noise` | `/hipot:review demo noise` | [대량 조회 경보 오탐 검증](privacy.md#대량-조회-경보-오탐-검증)에서 정상 조회, 고객사가 다른 조회, 사용자가 다른 조회를 구분한다. |
| `$hipot:review ci accounts` | `/hipot:review ci accounts` | 계정 회귀 검사를 앱·환경별로 집계한다. [역할별 권한과 세션 회수](accounts.md#역할별-권한과-세션-회수)도 정책에 따라 포함한다. |
| `$hipot:review demo sharing` | `/hipot:review demo sharing` | 저장된 입력의 표시, 공유 철회 뒤 남은 미리보기, OAuth 연동 해제 뒤 접근에 문제가 있다. |
| `$hipot:review demo grants` | `/hipot:review demo grants` | [신규 권한 경보](sharing.md#외부-연동-신규-권한-경보)에 잘못 표시된 고객사와 수신 지연을 구분한다. |
| `$hipot:review demo downloads` | `/hipot:review demo downloads` | [다운로드 경보](sharing.md#비정상-다운로드-경보)가 같은 파일 반복 시험에서는 제때 도착하고 여러 파일 시험에서는 12초 늦은 사례를 확인한다. |
| `$hipot:review demo suspension` | `/hipot:review demo suspension` | [파일 일괄 공유 중지](sharing.md#파일-일괄-공유-중지) 후 남은 미리보기와 함께 차단된 다른 파일의 정상 공유를 확인한다. |
| `$hipot:review demo restoration` | `/hipot:review demo restoration` | [파일 접근 정책 복원](sharing.md#파일-접근-정책-복원) 뒤 승인본과 다른 열람 권한, 다시 열린 미리보기와 소유자 열람 장애를 확인한다. |
| `$hipot:review demo operations` | `/hipot:review demo operations` | PDF 발급 서비스의 배포 권한, 이미지 버전, 고객사 한도, 알림 지연을 검토한다. |
| `$hipot:review demo alerts` | `/hipot:review demo alerts` | [모의 경보 전달](operations.md#모의-경보-전달-점검)에서 기한 내 수신, 지연과 관찰 시간 부족을 구분한다. |
| `$hipot:review demo recovery` | `/hipot:review demo recovery` | [감사 로그 복구](operations.md#감사-로그-복구-점검)에서 새 기록의 도착과 중단 구간에 남은 누락을 구분한다. |
| `$hipot:review demo ai` | `/hipot:review demo ai` | 최종 답변에서 보이지 않는 타사 문서의 모델 입력과 승인 수신자 불일치를 확인한다. |
| `$hipot:review demo` | `/hipot:review demo` | 고객용 웹의 공개용 키는 허용한다. 관리자 웹은 읽기만 승인했는데 쓰기 권한도 있고, 공유 페이지는 이전 빌드를 제출해 배포를 보류한다. |
| `$hipot:review demo impact` | `/hipot:review demo impact` | [키별 영향과 조치](keys.md#키별-영향과-조치)에서 두 앱이 쓰는 키와 이전 사고의 키를 구분한다. |
| `$hipot:review demo fix` | `/hipot:review demo fix` | 수정 빌드와 배포 기록은 일치한다. 과거에 노출된 키의 폐기 증빙이 남아서 사고는 미종결이다. |
| `$hipot:review demo document` | `/hipot:review demo document` | 고객사 분리와 정상 조회는 통과한다. 계정 회수 후 세션 차단과 분석 이벤트의 이메일 필드는 수정이 필요하다. |
| `$hipot:review demo purposes` | `/hipot:review demo purposes` | [필드 사용 목적과 승인 근거](documents.md#필드-사용-목적과-승인-근거)에서 승인 번호 누락, 목적 불일치와 불필요한 필드 허용을 구분한다. |
| `$hipot:review demo exposure` | `/hipot:review demo exposure` | [개인정보 노출 후 복구](documents.md#개인정보-노출-후-복구)에서 과거 영향 대상 집계와 수정본에 남은 필드를 확인한다. |
| `$hipot:review demo 결과 저장해줘` | `/hipot:review demo 결과 저장해줘` | 같은 예시의 CSV, HTML, JSON 원장을 새 폴더에 저장한다. |
| `$hipot:review 결과를 CSV로 저장해줘` | `/hipot:review 결과를 CSV로 저장해줘` | 제출한 자료를 검토하고 [CSV와 원본 보고서](history.md#저장과-검증)를 함께 저장한다. |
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
