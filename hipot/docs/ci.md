# 계정 회귀 검사와 CI

[사용 설명서 목차](../README.md)

## 계정 회귀 검사와 CI

**직접 확인하기** · `$hipot:review demo ci` 또는 `/hipot:review demo ci`로 [가상 JUnit 결과](../examples/ci/account-junit.xml)를 검토한다. A사 회원은 정상이고 관리자는 시험 오류다. B사 회원은 미실시이고 관리자는 A사 자료까지 조회해 수정이 필요하다.

**연동하기** · 검사 실행마다 비어 있는 작업 폴더를 준비한다. 단일 앱이면 `security-reports/`, 여러 앱이면 해당 `security-reports/apps/번호/`에 [승인 기준](../examples/ci/account-policy.json)과 같은 실행의 `account-junit.xml`을 둔다. 기존 `account-checks.json`도 사용할 수 있다. 두 형식을 한 폴더에 함께 넣으면 중단한다. 일반 `review`도 두 형식을 자동으로 읽는다.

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
| testcase | `invite`, `write_A`, `write_B`, `after_logout`, `after_revoke` | [추가 권한·세션 검사](accounts.md#역할별-권한과-세션-회수)에서 선택한 동작별 기록 |
| testcase | `invite_response`, `invite_created`, `invite_matched` 등 | 초대와 쓰기별로 기존 분류를 대신할 수 있는 세 관찰값. [제출 방법](accounts.md#역할별-권한과-세션-회수)을 따른다. |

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

[pytest 예시](../examples/ci/pytest_accounts.py)는 네 계정의 정상 결과를 가상으로 만든다. 실제 서비스나 계정에 접속하지 않는다. pytest가 설치된 환경에서 `hipot/` 폴더를 열고 아래 명령을 실행한다. [pytest의 JUnit XML 기록 방법](https://docs.pytest.org/en/stable/how-to/output.html)을 사용한다. hipot으로 기존 XML만 읽을 때는 pytest가 필요 없다.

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
