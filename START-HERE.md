# Guard 시작하기

Guard를 처음 설치하는 개발자용 안내다. macOS 또는 Linux에서 Python 3.9 이상을 사용한다. 회사 계정 연동이나 Guard 서버는 필요 없다. Codex와 Claude Code 자체의 로그인과 연결 요건은 별개다.

## 1. 설치 폴더에서 예시 확인

검사할 저장소 **바깥**에 ZIP을 푼다. 숨김 폴더 `.agents/`와 `guard/`가 함께 있는 이 문서의 폴더에서 터미널을 연다. 아래 명령은 가상 자료만 읽고 결과를 저장하지 않는다.

```sh
GUARD_HOME="$PWD"
python3 -I -B "$GUARD_HOME/guard/scripts/review.py" --demo
```

`[가상 예시]`와 `배포 보류 · 웹 3개 중 2개 확인`이 보이면 준비됐다. 여기서 나온 지적은 내 프로젝트의 문제가 아니다. Python만으로 동작하며 Gitleaks나 브라우저는 필요 없다.

## 2. 한 가지 방식으로 시작

같은 터미널에서 `/path/to/project`를 **검사할 프로젝트의 실제 경로**로 바꾼다. `package.json`, `pyproject.toml`, `go.mod` 같은 설정 파일이 있는 폴더를 고른다. 모노레포는 루트에서 시작한다.

### Codex

설치 폴더에서 로컬 마켓플레이스를 한 번 등록한다. 마지막 명령은 프로젝트 폴더에서 새 세션을 연다.

```sh
cd "$GUARD_HOME" &&
  codex plugin marketplace add . &&
  codex plugin add guard@guard-local &&
  codex plugin list --marketplace guard-local
```

```sh
cd "/path/to/project" && codex
```

대화창에 `$guard:scan 미리보기`를 입력하고 검사 범위를 확인한 뒤 `$guard:scan`을 실행한다.

### Claude Code

```sh
cd "/path/to/project" && claude --plugin-dir "$GUARD_HOME/guard"
```

대화창에 `/guard:scan 미리보기`를 입력하고 검사 범위를 확인한 뒤 `/guard:scan`을 실행한다. 다음 세션에서도 플러그인이 있는 경로로 시작한다.

### 터미널만 사용

```sh
cd "/path/to/project" && python3 -I -B "$GUARD_HOME/guard/scripts/scan.py" --preview
```

미리보기에서 작업 폴더와 파일 수를 확인한 뒤 같은 프로젝트 폴더에서 실행한다.

```sh
python3 -I -B "$GUARD_HOME/guard/scripts/scan.py"
```

## 3. 첫 결과에서 읽을 것

- **후보**는 소스에서 확인한 단서다. 공개 의도가 있는 값인지 소유자와 확인한다. 기본 소스 검사에서 종료 1은 후보 발견, 2는 미완료 또는 오류다. 2여도 확인된 후보는 살펴본다. 0은 선택한 범위에서 후보가 없거나 미리보기가 끝났다는 뜻이다.
- **미완료**가 보이면 이유를 확인한다. Gitleaks가 설치되지 않았으면 비밀값 후보 검사가 빠진다. [지원 경로와 검사 범위](guard/README.md#로컬-소스-검사)를 확인한다.
- **웹 산출물**은 알려진 출력 폴더에서 센 파일이다. 패키지에는 라이브러리도 섞인다. 이 숫자로 배포된 앱이나 키 노출 건수를 판단할 수 없다. 위치가 필요하면 로컬 터미널에서만 `scan.py --locations`로 다시 검사한다. 출력에 경로가 포함될 수 있으므로 채팅에 붙여 넣지 않는다.
- **다음 행동**을 확인한다. 여러 앱의 제출 자료가 이미 있다면 `$guard:review apps` 또는 `/guard:review apps`로 확인한다. 자료가 없는 경우 [초기 설정](guard/README.md#프로젝트-초기-설정)을 미리 볼 수 있다. 기본 검사에 초기 설정은 필요 없다.

## 4. 고친 뒤 확인

같은 프로젝트에서 기본 검사를 다시 실행한다. 소스 지적이 사라져도 브라우저 전달, 실제 권한과 기존 키 조치 여부는 별도 확인한다. 검사 기록은 [직전 원장과 비교](guard/README.md#이전-검사와-비교)할 수 있다.

직접 만든 가상 자료로 전체 흐름을 살펴보려면 [여러 앱 검토 예시](guard/README.md#여러-앱-통합-검토)와 [재검사 예시](guard/README.md#이전-검사와-비교)를 사용한다. 실제 키·계정·고객 데이터를 채팅으로 보내지 않는다.
