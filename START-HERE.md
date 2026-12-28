# Hipot 시작하기

Hipot을 처음 설치할 때는 macOS 또는 Linux에서 Python 3.9 이상을 준비하세요. 별도의 Hipot 서버나 회사 계정 연동 없이 로컬에서 실행할 수 있습니다. Codex와 Claude Code의 로그인과 연결 요건은 각 도구의 설정을 따릅니다.

## Claude Code에서 바로 설치하기

Claude Code 대화창에서 다음 두 명령을 한 줄씩 실행하세요. 설치를 마친 뒤 검사할 프로젝트에서 새 세션을 열고 `/hipot:scan 범위만`을 실행하세요.

```text
/plugin marketplace add oeyh98/Hipot
/plugin install hipot@hipot
```

새 버전은 `/plugin marketplace update hipot`으로 목록을 갱신한 뒤 `/plugin update hipot@hipot`으로 설치하세요. 아래 절차는 ZIP 또는 로컬 소스를 사용하는 경우에 해당합니다.

## 1. 설치 폴더에서 예시 확인

검사할 저장소 **바깥**에 ZIP을 풀거나 저장소를 복제합니다. 숨김 폴더 `.agents/`와 `hipot/`가 함께 있는 이 문서의 폴더에서 터미널을 여세요. 아래 명령은 가상 자료만 읽고 결과를 저장하지 않습니다.

```sh
HIPOT_HOME="$PWD"
python3 -I -B "$HIPOT_HOME/hipot/scripts/review.py" --demo
```

`[가상 예시]`와 `배포 보류 · 웹 3개 중 2개 확인`이 보이면 준비됐다. 여기서 나온 지적은 내 프로젝트의 문제가 아니다. Python만으로 동작하며 Gitleaks나 브라우저는 필요 없다.

## 2. 한 가지 방식으로 시작

같은 터미널에서 `/path/to/project`를 **검사할 프로젝트의 실제 경로**로 바꾼다. `package.json`, `pyproject.toml`, `go.mod` 같은 설정 파일이 있는 폴더를 고른다. 모노레포는 루트에서 시작한다.

### Codex

먼저 `codex --version`과 `codex plugin --help`가 동작하는지 확인한다. `spawn … ENOENT`처럼 실행 파일을 찾을 수 없다고 나오면 `type -a codex`로 설치 경로를 확인한다. 여러 경로가 보이면 사용하던 정상 설치본을 선택해 같은 터미널에서 다시 확인한다. CLI를 준비하는 동안에도 [터미널만 사용](#터미널만-사용)으로 진행할 수 있다.

처음 설치할 때만 로컬 마켓플레이스를 등록한다. 이미 설치했다면 [다시 시작하거나 업데이트하기](#5-다시-시작하거나-업데이트하기)를 따른다.

```sh
cd "$HIPOT_HOME" &&
  codex plugin marketplace add . &&
  codex plugin add hipot@hipot-local &&
  codex plugin list --marketplace hipot-local
```

`hipot@hipot-local`이 `installed, enabled`로 표시되고 버전과 경로가 방금 푼 ZIP과 일치하면 프로젝트 폴더에서 새 세션을 연다.

```sh
cd "/path/to/project" && codex
```

대화창에 `$hipot:scan 범위만`을 입력한다. 범위를 확인하고 소스 검사를 원할 때 `$hipot:scan`을 실행한다.

### Claude Code

```sh
cd "/path/to/project" && claude --plugin-dir "$HIPOT_HOME/hipot"
```

대화창에 `/hipot:scan 범위만`을 입력한다. 범위를 확인하고 소스 검사를 원할 때 `/hipot:scan`을 실행한다. 다음 세션에서도 플러그인이 있는 경로로 시작한다.

### 터미널만 사용

```sh
cd "/path/to/project" && python3 -I -B "$HIPOT_HOME/hipot/scripts/scan.py" --metadata-only
```

범위를 확인하고 소스 검사를 원할 때 같은 폴더에서 아래 명령을 실행한다.

```sh
python3 -I -B "$HIPOT_HOME/hipot/scripts/scan.py"
```

### 범위 확인에서 멈춘 경우

**범위만** 실행하면 hipot은 프로젝트 파일의 이름·종류·크기 등으로 대상을 집계한다. 파일 내용을 열거나 보안 검사를 실행하지 않는다. 일반 `scan 미리보기`는 프레임워크를 구분하기 위해 `package.json`과 `requirements.txt`도 읽는다.

| 첫 화면 | 다음 행동 |
|---|---|
| 범위 집계 완료 | 선택 수와 기본 제외 항목이 의도한 범위에 맞는지 살펴본다. 보안 검사는 아직 시작하지 않았다. |
| 파일 수 한도 초과 | 아래 명령으로 설정 파일이 있는 하위 폴더를 찾아 앱 한 곳에서 `scan 범위만`을 다시 실행한다. 다른 앱과 공용 모듈은 따로 확인한다. |
| 링크 제외 | 링크로 빠진 항목을 범위에 포함해야 하는지 담당자와 확인한다. 루트 설정 파일이 모두 링크이면 하위 폴더를 집계하지 않는다. |
| 프로젝트 설정 파일 없음 | `package.json`, `manage.py`, `pyproject.toml` 등 지원하는 설정 파일이 있는 프로젝트 폴더를 확인한다. 하위 폴더는 아직 집계하지 않았다. |

**모노레포에서 어느 폴더를 골라야 할지 모를 때** 처음 집계한 프로젝트 폴더에서 아래 명령을 로컬 터미널에 직접 입력한다. 같은 터미널에 `HIPOT_HOME`을 설정해 둬야 한다. 경로가 표시되므로 출력은 공유하지 않는다.

```sh
python3 -I -B "$HIPOT_HOME/hipot/scripts/scan.py" --metadata-only --list-roots
```

한도 때문에 일부 항목이 빠진 폴더부터 최대 20곳을 보여준다. 공용 모듈이나 상위 폴더도 보일 수 있다. 설정 파일의 내용이나 실제 배포 대상인지는 확인하지 않는다. 목록이 일부만 집계됐거나 표시가 생략되면 보이지 않는 폴더가 더 있을 수 있다.

표시된 경로를 참고해 2절의 `/path/to/project`를 해당 앱의 실제 경로로 바꾼다. Codex와 Claude Code는 그 폴더에서 새 세션을 열고 각각 `$hipot:scan 범위만`, `/hipot:scan 범위만`을 실행한다. 터미널에서는 같은 앱 경로로 `--metadata-only` 명령을 반복한다. 두 집계의 대상이 겹칠 수 있으므로 더하지 않는다. 자체 설정 파일이 없는 공용 모듈은 지원되는 상위 프로젝트의 집계에 포함됐는지 확인할 때까지 미확인으로 둔다.

## 3. 첫 결과에서 읽을 것

- **후보**는 소스에서 확인한 단서다. 공개 의도가 있는 값인지 소유자와 확인한다. 기본 소스 검사에서 종료 1은 후보 발견, 2는 미완료 또는 오류다. 2여도 확인된 후보는 살펴본다. 0은 선택한 범위에서 후보가 없거나 미리보기가 끝났다는 뜻이다.
- **미완료**가 보이면 이유를 확인한다. Gitleaks가 설치되지 않았으면 비밀값 후보 검사가 빠진다. [지원 경로와 검사 범위](hipot/docs/scan.md#로컬-소스-검사)를 확인한다.
- **웹 산출물**은 알려진 출력 폴더에서 센 파일이다. 패키지에는 라이브러리도 섞인다. 이 숫자로 배포된 앱이나 키 노출 건수를 판단할 수 없다. 위치가 필요하면 로컬 터미널에서만 `scan.py --locations`로 다시 검사한다. 출력에 경로가 포함될 수 있으므로 채팅에 붙여 넣지 않는다.
- **다음 행동**을 확인한다. 여러 앱의 제출 자료가 이미 있다면 `$hipot:review apps` 또는 `/hipot:review apps`로 확인한다. 자료가 없는 경우 [초기 설정](hipot/docs/project.md#프로젝트-초기-설정)을 미리 볼 수 있다. 기본 검사에 초기 설정은 필요 없다.

**일반 `review`의 종료 코드 0은 검토 처리가 끝났다는 뜻이다.** 배포 차단이나 보류 사유가 있어도 0일 수 있다. 첫 줄의 판정과 남은 항목을 읽는다.

**보고서 저장** · `security-reports/`에 자료가 있다면 Codex에서 `$hipot:review 결과를 CSV로 저장해줘`, Claude Code에서 `/hipot:review 결과를 CSV로 저장해줘`를 요청한다. 새 폴더에 `report.csv`, `report.html`, `ledger.json`이 함께 생긴다. CSV에서 `구분`을 `지적`이나 `키 조치`로 필터링해 본다. 자료가 없으면 1절의 예시 명령 끝에 `--csv demo.csv`를 붙여 [CSV만 저장](hipot/docs/history.md#저장과-검증)할 수 있다.

**계정 CI**를 실행할 때는 Codex에서 `$hipot:review ci accounts`, Claude Code에서 `/hipot:review ci accounts`, 터미널에서 `review.py --ci-accounts`를 사용한다. [계정 CI 종료 코드](hipot/docs/ci.md#ci에서-종료-코드-사용하기)는 0이 계정 기준 충족, 1이 조치 필요, 2가 입력·저장 오류, 3이 확인 필요다. 웹 키 검사에 `배포 보류` 또는 `배포 차단`이 표시되면 그 사유를 따로 확인한다. 예를 들어 브라우저 기록 7/7을 제출했더라도 변경 검토가 0/5라면 프론트 소스, 공용 모듈, 빌드 설정, 공개 환경변수, 저장소 이력의 확인 기록이 필요하다.

**공개용 키에 ‘설정 권한은 승인 범위 내’가 표시되면** 소유자가 제출한 설정이 승인 목록을 벗어나지 않았다는 뜻이다. 실제 API 요청 성공 여부, 악용 여부와 배포 판단은 각각 별도 근거가 필요하다.

### 검사에 필요한 자료 확인

기존 설정이 있다면 프로젝트 폴더에서 Codex는 `$hipot:init 준비`, Claude Code는 `/hipot:init 준비`를 실행한다. 터미널에서는 아래 명령을 쓴다.

```sh
python3 -I -B "$HIPOT_HOME/hipot/scripts/initialize.py" --check-inputs
```

화면 위쪽의 **다음 행동**을 먼저 확인한다. 예를 들어 로그인 기능의 승인 기준은 있는데 검사 기록이 빠졌다면 `account-checks.json`과 전용 `account-junit.xml` 중 하나만 같은 위치에 준비한다. 준비한 뒤 같은 명령을 다시 실행한다. 기록 내용은 `review`로 대조한다.

이 명령은 `security-reports/`의 기능 목록과 배포 목록을 읽고, 증빙은 파일명과 종류·크기만 확인한다. 설정을 만들거나 자료를 덮어쓰지 않는다. 폴더가 없으면 `init 미리보기`부터 시작한다. 기존 폴더가 있다면 그대로 두고 [자료 위치와 종료 코드](hipot/docs/project.md#검사-준비-확인)를 확인한다. 기본 소스 검사에는 이 단계가 필요 없다.

## 4. 고친 뒤 확인

같은 프로젝트에서 기본 검사를 다시 실행한다. 소스 지적이 사라져도 브라우저 전달, 실제 권한과 기존 키 조치 여부는 별도 확인한다. 검사 기록은 [직전 원장과 비교](hipot/docs/history.md#이전-검사와-비교)할 수 있다. 지적 상태가 같아도 검토한 항목 수는 바뀔 수 있다. 예를 들어 `브라우저 기록 0/7 → 7/7`은 일곱 위치의 기록이 추가됐다는 뜻이다. 이 숫자만으로 문제가 해결됐다고 판단하지 않는다.

직접 만든 가상 자료로 전체 흐름을 살펴보려면 [여러 앱 검토 예시](hipot/docs/project.md#여러-앱-통합-검토)와 [재검사 예시](hipot/docs/history.md#이전-검사와-비교)를 사용한다. 실제 키·계정·고객 데이터를 채팅으로 보내지 않는다.

## 5. 다시 시작하거나 업데이트하기

**같은 버전으로 다시 시작할 때** Codex는 프로젝트 폴더에서 `codex`를 실행한다. ZIP으로 설치한 Claude Code와 터미널은 새 터미널을 열 때마다 **설치 폴더에서** `HIPOT_HOME="$PWD"`를 다시 설정한 뒤 2절에서 사용하는 방식을 따른다. 이 변수는 현재 셸에서만 유지된다.

**새 ZIP을 받았다면** 기존 폴더와 구분되는 새 폴더에 풀고 1절의 가상 예시부터 확인한다. 이전 설치 폴더는 유지한다. 버전은 새 설치 폴더의 `hipot/plugin.json`에서 확인한다.

- **Claude Code**는 `claude --plugin-dir "$HIPOT_HOME/hipot" plugin list --json`에서 `hipot@inline`의 버전과 경로를 확인한다. 2절처럼 새 경로로 세션을 시작한다.
- **터미널**은 새로 설정한 `HIPOT_HOME`을 그대로 사용한다.
- **Codex**는 `codex plugin marketplace list`로 `hipot-local`의 등록 경로를 확인한다. 등록이 없으면 2절에서 처음 설치한다. 다른 폴더의 등록이 남아 있으면 새 경로를 바로 추가할 때 충돌한다.

**기존 경로가 본인이 설치한 이전 hipot 전용 폴더인 경우에만** 새 설치 폴더에서 아래 명령으로 등록을 교체한다. 출처가 불분명하거나 다른 플러그인도 사용하는 등록이면 교체하지 않는다. 이 절차는 현재 Codex 설정의 기존 등록과 연결된 플러그인에 영향을 줄 수 있다.

```sh
cd "$HIPOT_HOME" &&
  test -f .agents/plugins/marketplace.json &&
  test -f hipot/plugin.json &&
  codex plugin marketplace remove hipot-local &&
  codex plugin marketplace add . &&
  codex plugin add hipot@hipot-local &&
  codex plugin list --marketplace hipot-local
```

`installed, enabled`와 새 버전, 새 설치 경로를 모두 확인한 뒤 프로젝트 폴더에서 새 세션을 연다. 중간에 실패하면 등록 경로를 다시 확인한다. 등록이 비어 있으면 이전 설치 폴더에서 1절과 2절을 따라 복구할 수 있다.

## Guard에서 이전하기

기존 Guard 설치를 사용했다면 새 이름은 `hipot`입니다. Codex에서는 `hipot@hipot-local`을 새로 등록하고, Claude Code에서는 새 폴더를 지정합니다. 이전 보고서는 원래 위치에 그대로 남습니다. 기존 `ledger.json`은 절대 경로로 지정해 비교할 수 있습니다.
