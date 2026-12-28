# Guard · 보안 조치 검토

고객사 자료가 섞이는 문제를 고치다가 정상 고객의 조회까지 막았다면 어떻게 알 수 있을까? Guard의 `lab`은 가상 문서로 두 조건을 함께 검사한다. `review`는 이미 받은 외부 보안 감사와 내부 코드 리뷰를 합쳐 우선순위, 조치 방법, 남은 검증 항목을 보여준다.

## 1분 실습

Python 3.9 이상을 사용한다. 추가 패키지 없이 Codex와 Claude Code에서 같은 검사 코드를 실행한다.

### Codex CLI

HQ 루트라면 먼저 `cd career/projects/sec-plugin`으로 이동한다. 배포 ZIP을 풀었다면 `.agents/`와 `guard/`가 함께 있는 폴더에서 시작한다. [Codex 로컬 마켓플레이스](https://developers.openai.com/plugins/build/plugins#add-a-marketplace-from-the-cli)로 한 번 등록한 뒤 새 세션을 연다. 설치한 플러그인은 이후 다른 작업 폴더에서도 사용할 수 있다.

```sh
codex plugin marketplace add .
codex plugin add guard@guard-local
codex plugin list --marketplace guard-local
codex
```

아래 표의 명령은 **Codex 대화창**에 입력한다. [스킬 선택 메뉴](https://learn.chatgpt.com/docs/build-skills)에서 `$`를 입력한 뒤 `guard:lab`이나 `guard:review`를 선택해도 된다.

### Claude Code

같은 폴더에서 [Claude Code 로컬 플러그인](https://code.claude.com/docs/en/plugins/create)으로 불러온다.

```sh
claude --plugin-dir ./guard
```

### 실행 예시

| Codex CLI | Claude Code | 확인할 내용 |
|---|---|---|
| `$guard:lab` | `/guard:lab` | 수정 전, 전체 차단, 소속별 조회를 비교한다. 세 번째 규칙만 정상 이용과 자료 분리를 모두 만족한다. |
| `$guard:review demo` | `/guard:review demo` | 가상 원본 6건에서 중복 1건과 기각 1건을 제외하고 4건을 검토한다. |
| `$guard:review demo 결과 저장해줘` | `/guard:review demo 결과 저장해줘` | 같은 예시의 HTML과 JSON 원장을 새 폴더에 저장한다. |
| `$guard:review` | `/guard:review` | 현재 작업 폴더의 `security-reports/`에서 실제로 제출된 결과만 요약한다. |

**Python만으로도 실행할 수 있다.** 이 파일이 있는 `guard/` 폴더에서 아래 명령을 사용한다. HTML은 브라우저에서 열고 각 항목의 ‘근거’를 펼쳐 원본 번호를 확인한다. 기존 파일을 덮어쓰지 않는다.

```sh
python3 -I -B scripts/review.py --lab
python3 -I -B scripts/review.py --demo --html demo.html
```

## 기존 결과를 검토할 때

고객 저장소 밖에 별도 작업 폴더를 두고, 한 프로젝트의 한 검토 건마다 하위 폴더 `security-reports/`를 새로 준비한다. 아래 원본 중 하나 이상을 넣는다. CLI에서는 `python3 -I -B scripts/review.py /path/to/reports`처럼 원본이 있는 폴더를 직접 지정할 수 있다.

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
- 파일은 UTF-8 JSON, 파일당 최대 4 MiB다. ID, 버전, 증빙 번호는 영문·숫자로 시작하며 `._:/@+-`도 사용 가능하다. 증빙 번호는 원본을 찾기 위한 참조값이다. 프로그램이 해당 주소나 파일을 열지 않는다.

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

확정된 지적은 필수 결과가 모두 `pass`일 때만 재검증 통과로 표시한다. `fail`이 하나라도 있으면 실패, 그 밖에 `skip`이나 누락이 있으면 증빙 부족이다. 재검증 기록 자체가 없으면 조치 필요로 남긴다.

**검토 범위** · 이 도구는 제출된 결과를 정리한다. 실제 코드와 증빙의 진위, 이전 실행에서 사라진 항목, 현재 배포 버전과의 일치 여부는 자동 확인하지 않는다. 새 버전을 검토할 때 이전 증빙을 재사용하지 않는다. 서비스 접속, 코드 탐색, 패치, 독립 재시험을 수행하지 않는다.

## 저장과 검증

기본 실행은 원본의 제목·식별자·설명·코드를 콘솔에 표시하지 않는다. Codex와 Claude Code에는 분류와 번호가 포함된 요약이 전달된다. 모델에 요약도 보내지 않으려면 Python CLI만 사용한다.

저장을 요청하면 실행별 하위 폴더에 `ledger.json`과 `report.html`을 만든다. Guard의 Codex 저장 위치는 `${CODEX_HOME:-$HOME/.codex}/guard/reports`이며 쓰기 권한이 필요할 수 있다. Claude Code에서는 [플러그인 데이터 폴더](https://code.claude.com/docs/en/skills)를 사용한다. 원장에는 식별자와 증빙 번호가, HTML에는 제목도 들어간다. 원본 보고서와 같은 수준으로 취급한다. CLI의 `--save-to`는 절대 경로를 받는다.

```sh
python3 -I -B -m unittest discover -s tests -v
claude plugin validate . --strict
claude --plugin-dir . plugin details guard
```
