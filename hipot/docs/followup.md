# 수정 후 확인과 기존 지적

[사용 설명서 목차](../README.md)

## 수정 배포와 기존 사고

이전 빌드에 서버 전용 값이 포함됐다면 배포 후보의 키 검사, 배포 후 산출물 대조, 사고 조치 상태를 따로 읽는다. 가상 예시 `--demo-fix`의 결과는 **수정 배포 가능 · 기존 사고 미종결**이다. 빌드 41에서 발견된 값이 빌드 42의 검사에서 사라졌고 배포 기록도 일치한다. 키 교체는 확인됐지만 이전 키의 폐기 증빙이 빠졌다.

### 배포 기록 대조

1. [배포 목록](../examples/fix/deployment.json)의 대상마다 배포 기록을 제공하는 시스템을 `deploy_source`에, 사고 조치 증빙을 제공하는 시스템을 `incident_source`에 지정한다. 담당자가 두 출처를 독립적으로 확인한다.
2. [검사 기록](../examples/fix/coverage.json)으로 해당 후보를 검토한다. 배포 전에는 배포 기록을 생략한다. **배포 후 확인 대기** 상태는 수정 배포를 막지 않는다.
3. 배포 후 [rollout.json](../examples/fix/rollout.json)에 `project`와 `results`를 넣는다. 앱별로 `app`, `environment`, `build`, `artifact`, `source`, `evidence`를 기록한다. 검사된 산출물과 일치하고 출처와 증빙 번호가 확인돼야 대조를 마친다. 누락·중복·불일치는 확인 필요로 남는다.

### 수정 전과 수정 후 증빙

[incidents.json](../examples/fix/incidents.json)의 `project`와 `cases`에 과거 서버 전용 키 지적을 넣는다. 다음 검토에서도 추적 중인 건을 포함한다. hipot은 이전 원장을 자동으로 불러오지 않는다. 입력에서 사라진 건의 종결 여부는 판단할 수 없다.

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

[가상 조치 17번](../examples/impact/incidents.json)에서 교체 키 권한 제한, 알림 수신과 정상 기능은 통과하지만 노출 키의 폐기는 미확인이다. 원장의 `followup.incidents[].checks`에서 항목별 결과를 보고, 소유자가 확인한 키와 연결된 건은 `keys.impacts[].incidents[].defense`에서도 네 결과를 확인한다. hipot은 제출한 시험 결과를 검토한다. 알림을 보내거나 키를 사용하지 않는다.

공개 전 차단이 확인됐다면 폐기 증빙을 요구하지 않는다. 과거 공개 여부가 불명확하면 확인 전까지 미종결이다. 이전 서버 전용 값이 같은 앱·환경의 저장소 이력에만 남았고 과거 공개 기록과 출처가 일치하면 과거 사고로 추적한다. 현재 설정에서도 발견되면 보류하고 공개 파일이나 브라우저 전달 결과에 남았다면 차단한다. 저장소 이력에만 남은 값도 소유자가 악용을 확인한 기록(`confirmed_abuse`)이 있으면 배포를 보류한다. 담당자가 키 사용 중단과 영향 범위를 확인해야 한다.

수정 후보의 키 검사가 `clear`이고 배포 기록 전체가 일치하며 해당 건의 필수 증빙이 갖춰지면 **종결 검토 가능**으로 표시한다. 최종 승인은 담당자가 맡는다. 결과는 원장의 `followup.rollout`과 `followup.incidents`에 각각 남는다. 원문 증빙 번호는 입력 파일의 조치 번호와 행 순서로 찾는다.

## 기존 지적을 검토할 때

다음 원본은 배포 자료와 함께 넣거나 기존 방식대로 따로 사용할 수 있다. 재검증 결과에는 대응하는 원본 지적이 필요하다.

| 파일 | 입력 방식 |
|---|---|
| [external.json](../examples/external.json) | 외부 감사 결과의 요약 배열 |
| [internal.json](../examples/internal.json) | 내부 리뷰나 Claude Security 결과를 아래 공통 형식으로 정리한 배열 |
| [findings.json](../examples/findings.json) | [Cloudflare 보고서 스키마](https://github.com/cloudflare/security-audit-skill/blob/main/skills/security-audit/report-schema.json)의 배열에서 `fingerprint`, `verdict`, `title`, `severity.overall_severity`만 읽는다. 예시는 이 필드만 발췌한 가상 입력이다. |
| [recheck.json](../examples/recheck.json) | 선택 사항. 한 버전에 대해 따로 수행한 회귀 검사 결과와 증빙 번호를 넣는다. |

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
