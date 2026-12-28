# 배포와 운영 및 사고 대응

[사용 설명서 목차](../README.md)

## 견적서 PDF 운영 점검

가상 문항 20번은 고객용 웹에서 발급하는 PDF를 다룬다. 승인 담당자가 [operations-policy.json](../examples/operations/operations-policy.json)에 기준을 정하고 검사 담당자가 [operations-checks.json](../examples/operations/operations-checks.json)의 `results`에 실행별 결과를 넣는다. 두 파일만 `security-reports/`에 두고 `$hipot:review` 또는 `/hipot:review`로 검토할 수 있다. 데모는 `demo operations`로 실행한다.

| 담당 영역 | 승인 기준 | 대조할 기록 |
|---|---|---|
| 08 배포 환경 | `deploy_source`, 공개 범위 상한 `visibility`, 허용 권한 `grants` | 배포 증빙 `receipt`, 실제 공개 범위와 부여 권한, 정상 동작 `healthy` |
| 09 공급망 | `components`의 구성요소 번호·종류·승인 버전 | 배포 목록의 완전성 `inventory`, 구성요소별 버전과 보안 패치 확인 `patch` |
| 10 자원·비용 | `limits`의 사용자·고객사별 시간당 발급 한도, 동시 작업 수, 월 예산 경보 기준 | 적용한 수치, 정상 발급과 초과 차단 시험, 예산 경보 수신 |
| 12 탐지·대응 | `drill.id`와 수신 기한 `drill.max_seconds` | 권한 확인 오류 처리, 감사 기록, 민감값 제거, 담당자 알림 수신과 후속 조치 |

**배포본과 권한** · 검사 실행의 `source`와 `run`은 공통 증빙 기준을 따른다. 배포 증빙은 별도로 `receipt.source`가 승인된 `deploy_source`와 일치해야 하며 `evidence` 번호와 검사본의 `build`, `artifact`가 필요하다. 웹 배포 자료가 있다면 같은 대상의 [배포 목록과 배포 기록](followup.md#배포-기록-대조)도 확인한다. 예시는 [수정 배포 사례](../examples/fix/rollout.json)와 같은 납품본이다.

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

**프로젝트에 적용하기** · 운영 담당자는 시험 전에 [승인 기준](../examples/alerts/alerts-policy.json)을 정한다. 테스트 담당자는 격리된 환경의 모의 사건, 경보 시스템 기록, 지정 수신처에서 확인한 내역을 [검사 기록](../examples/alerts/alerts-checks.json)으로 정리한다. 두 파일을 `security-reports/` 또는 여러 앱의 `security-reports/apps/번호/`에 두고 `review`를 실행한다. hipot은 제출 자료만 읽는다. 실제 로그, 연락처, 토큰, 경보 본문은 넣지 않는다.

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

**준비할 자료** · [모의 경보](#모의-경보-전달-점검)와 같은 파일을 사용한다. [승인 기준](../examples/recovery/alerts-policy.json)의 최상위와 [검사 기록](../examples/recovery/alerts-checks.json)의 해당 `results` 행에 각각 `recovery`를 추가한다. 기존 자료에 둘 다 없으면 경보만 평가한다. 시험용 번호는 1~9자리 양의 정수다. 로그 원문이나 실제 식별자를 넣지 않는다.

1. 기준의 `gap_seconds`는 중단 시작부터 측정한 구간 길이다. `expected`는 해당 구간에 원본 시스템이 발행한 시험 로그 번호의 전체 목록이다. 복구 결과와 독립적으로 준비한다. 구간이 끝난 뒤 사용할 새 로그 번호 `probe`와 발행 후 미도착을 인정할 최소 관찰 시간 `wait_seconds`도 지정한다.
2. 검사 기록의 `collection`과 `backfill`에 각각 `drills.audit_gap.event`와 같은 사건 번호 `id`와 수집원 번호 `stream`을 넣는다. 각 단계의 증빙 번호 `receipt`는 경보 수신 기록을 포함해 파일 전체에서 고유해야 한다.
3. `collection`에는 승인한 `probe`, 발행 시각 `sent_seconds`, 도착 또는 관찰 종료 시각 `seconds`를 중단 시작부터 센 경과 초로 기록한다. 상태 `status`는 `received`나 `absent`다. 발행 이후 지정한 시간만큼 관찰하기 전에 끝낸 미도착은 미확인이다. 도착을 확인하면 해당 시험의 수집 재개만 인정한다. 수집 지연 목표나 지속적인 정상 동작은 별도로 확인한다.
4. `backfill`에는 같은 `gap_seconds`와 복구 전후의 수집 기록 번호 목록 `before`·`after`를 넣는다. `status`가 `complete`이면 두 목록의 관찰이 끝났다는 뜻이다. 일부만 확인했다면 `partial`을 쓴다. 두 시험 모두 `skip`·`error`는 미확인이다.

복구 전의 모든 번호가 복구 후에도 남아 있어야 한다. 중복 번호, 원본에 없는 번호, 기존 번호의 소실은 충돌이다. 명시적으로 확인한 빈 목록은 `[]`로 제출한다. 목록을 생략하면 0건으로 집계하지 않는다. 남은 기록 중 복구 불가로 확인한 번호만 선택 항목 `backfill.unrecoverable`에 넣는다. 복구 불가로 보고해도 잔여 건수에 포함한다.

**보고서와 재검증** · 12번 영역에 수집 재개와 중단 구간 복구가 따로 표시된다. 원장은 `alerts.evidence`에 해당하는 `alerts.records[]`의 `areas`, `conflicts`, `recovery`를 확인한다. `backfill`에 원본·최초 누락·보충·잔여·복구 불가 보고 건수만 남기고 개별 번호는 출력하지 않는다. 같은 중단 사건과 배포본에서 새 실행과 증빙으로 다시 확인한다. 수집 재개에는 새 시험 로그가 필요하며, 누락 기록 복구에는 동일한 원본과 복구 전 목록이 필요하다. hipot은 자료를 대조하며 로그를 발행하거나 복원하지 않는다.
