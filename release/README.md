# Guard 로컬 설치본 만들기

[설치하고 사용하기](../START-HERE.md) · [플러그인 사용법](../guard/README.md) · [모아 실습](../moa/README.md)

## 원본에서 만들기

프로젝트 루트에서 Python 3.9 이상으로 실행한다. Git에서 제외되는 `outputs/` 폴더가 비어 있어도 된다. 외부 다운로드나 이전 버전 ZIP은 필요 없다.

```sh
python3 -I -B release/package.py
python3 -I -B release/package.py --check
```

[생성기](package.py)는 [명시된 파일](files.txt)만 담는다. 기본 설치본에는 Codex 마켓플레이스와 두 호스트의 플러그인, 시작 안내가 들어간다. 모아 포함본은 여기에 `Makefile`과 `moa/`를 추가하고 모두 `Moa-Guard/` 아래에 둔다. 두 호스트의 이름·버전·설명이 일치해야 한다.

- `--output`으로 저장할 폴더를 따로 지정할 수 있다. 기존 ZIP이 원본과 일치하면 유지한다. 내용이 다르면 덮어쓰지 않고 중단한다.
- `--check`는 파일을 만들지 않고 두 ZIP의 항목 이름과 내용을 대조한다.
- 설치본에 새 파일이 필요하면 `files.txt`에 상대 경로를 넣고 정렬한다. 운영 자료, 로컬 실행 결과, 개인 설정은 포함하지 않는다. 배포 내용이 달라지면 두 플러그인 메타데이터의 버전을 함께 갱신한다.

## 실습용 파일과 회귀 시험

기본 설치본을 만든 다음 새 실습 ZIP을 각각 한 번만 만든다. 이미 있는 버전을 확인하려면 앞의 두 명령에 `--check`를 붙인다. [수정본 비교](../first-run/PILOT.md)에는 두 앱의 자료를 준비하는 `planning` 폴더가 있고, [직접 수정](../first-run/REPAIR.md)에는 편집할 `shop` 폴더가 있다.

```sh
python3 -I -B first-run/pilot.py
python3 -I -B first-run/repair.py
python3 -I -B -m unittest discover -s release
python3 -I -B -m unittest discover -s first-run
```

모아 포함 ZIP을 새 폴더에 풀고 [모아 실행 환경](../moa/README.md)을 준비하면 `Moa-Guard/`에서 `make check`와 `make browser`로 전체 회귀 시험을 실행할 수 있다. 브라우저 시험은 설치한 Chromium을 사용한다. 가상 환경의 Python 경로는 `make check PYTHON=/path/to/python`처럼 지정한다.
