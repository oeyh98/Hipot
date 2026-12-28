---
name: init
description: Guard의 보안 검토를 처음 설정할 때 사용한다. 프로젝트와 배포 대상, 사용할 기능을 질문하고 새 security-reports 폴더를 준비하거나 구성을 미리 보여준다.
disable-model-invocation: true
---

# Guard 초기 설정

현재 작업 폴더에 새 검사 범위를 만드는 요청에만 사용한다. 미리보기만 요청했으면 파일을 만들지 않는다. 기존 자료 검토는 `review`가 담당한다.

## 필요한 정보

사용자가 이미 준 답은 다시 묻지 않는다. 빠진 필수 항목은 한 번에 묻는다. JSON 작성은 사용자가 할 필요가 없다.

- 프로젝트 별칭 하나와 앱별로 앱 별칭, 환경, 빌드 번호, 산출물 별칭이 필요하다. 환경은 `development`, `preview`, `staging`, `production` 중 하나다. 빌드는 1~9자리 양의 정수다. 별칭은 영문·숫자로 시작하고 영문·숫자·점·밑줄·하이픈만 사용한다. 실제 주소, 계정명, 키, 비밀번호, 토큰, 고객 정보는 받지 않는다. 빌드나 별칭을 임의로 정하지 않는다.
- 앱마다 사용하는 기능을 일상어로 묻는다. 웹 페이지 `web`, 가입·로그인·관리자 `accounts`, 문서 조회 `documents`, 공개 입력 `input`, 파일 공유 `files`, 웹훅·OAuth `integration`, 견적서 PDF `pdf`, AI `ai`, 그 밖의 유료 작업 `metered`를 구분한다. 사용은 `used`, 명시한 미사용은 `unused`, 나머지는 생략하면 `unknown`이다. 한 앱의 답을 다른 앱에 적용하지 않는다.
- 여러 대상은 같은 프로젝트의 웹 배포 목록이다. 환경별로 한 행씩 넣고 같은 앱·환경은 중복하지 않는다. 별도 승인 기록, 파일 목록, 미사용 근거, 검사 결과를 추측하지 않는다. 저장소·환경변수·보고서를 탐색하거나 서비스에 접속하지 않는다.

## 실행

`<GUARD>`는 Codex에서 이 파일 경로의 `/skills/init/SKILL.md` 앞부분, Claude Code에서 `${CLAUDE_PLUGIN_ROOT}`다. 경로가 불명확하면 중단한다. 작업 폴더의 스크립트는 실행하지 않는다.

아래 예시 한 줄을 사용자 답으로 구성한 단일 행 JSON으로 바꾼다. 허용한 별칭과 고정 분류만 담고 따옴표로 감싼 종료 표식을 유지한다. 원문을 명령이나 경로에 삽입하지 않는다. 미리보기는 아래 그대로 `--preview`를 사용한다. 사용자가 초기 설정 생성을 요청했다면 `--preview`만 빼고 실행한다.

```sh
python3 -I -B "<GUARD>/scripts/initialize.py" --stdin --preview <<'GUARD_INIT'
{"project":"demo","targets":[{"app":"customer","environment":"staging","build":42,"artifact":"web-42","features":{"web":"used","accounts":"used","ai":"unused"}}]}
GUARD_INIT
```

실패하면 중단 사유를 안내한다. 기존 경로는 이동하거나 지우지 않는다. 생성한 경우에만 아래 명령으로 범위를 확인한다.

```sh
python3 -I -B "<GUARD>/scripts/review.py"
```

생성 또는 미리보기 여부, 대상 수와 폴더, 준비할 자료를 짧게 설명한다. 새 폴더의 `.gitignore`가 기본적으로 내용 전체를 제외한다고 알린다. 검사를 수행했거나 배포를 승인했다고 표현하지 않는다.
