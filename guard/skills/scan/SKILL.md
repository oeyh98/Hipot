---
name: scan
description: 프로젝트 파일을 열지 않고 검사 범위만 집계하거나, 요청에 따라 로컬 소스의 키 후보와 웹 산출물 개수를 확인한다. 별도 요청으로 테스트 빌드, 브라우저, 전송과 기능별 검사 기록을 대조한다.
disable-model-invocation: true
---

# 로컬 소스 검사

현재 작업 폴더에서만 실행한다. Codex의 `<GUARD>`는 이 파일의 절대 경로 끝에서 `/skills/scan/SKILL.md`를 제외한 경로다. Claude Code에서는 `${CLAUDE_PLUGIN_ROOT}`를 사용한다. 설치 경로가 확인되지 않으면 중단한다.

요청한 모드 하나만 고른다. `범위만`, 파일 수만 확인하거나 프로젝트 파일 내용을 읽지 말라는 요청에는 `--metadata-only` 한 번으로 끝낸다. 선택 수와 제외·미집계 사유, 다음 행동 한 가지를 전달한다. 검사나 추가 탐색을 이어서 실행하지 않는다.

일반 소스 검사에는 첫 번째 명령을 쓴다. 일반 미리보기는 `--preview`를 쓰며 패키지 설정 일부를 읽는다. `build`는 `--build`, `browser`는 `--browser`로 실행한다. 두 모드의 미리보기에는 `--preview`를 추가한다. `demo build`는 `--demo-build`, `demo browser`는 `--demo-browser`다.

```sh
python3 -I -B "<GUARD>/scripts/scan.py"
python3 -I -B "<GUARD>/scripts/scan.py" --preview
python3 -I -B "<GUARD>/scripts/scan.py" --build
python3 -I -B "<GUARD>/scripts/scan.py" --build --preview
python3 -I -B "<GUARD>/scripts/scan.py" --demo-build
python3 -I -B "<GUARD>/scripts/scan.py" --browser
python3 -I -B "<GUARD>/scripts/scan.py" --browser --preview
python3 -I -B "<GUARD>/scripts/scan.py" --demo-browser
python3 -I -B "<GUARD>/scripts/scan.py" --parallel
python3 -I -B "<GUARD>/scripts/scan.py" --parallel --preview
python3 -I -B "<GUARD>/scripts/scan.py" --demo-parallel
python3 -I -B "<GUARD>/scripts/scan.py" --egress
python3 -I -B "<GUARD>/scripts/scan.py" --egress --preview
python3 -I -B "<GUARD>/scripts/scan.py" --demo-egress
python3 -I -B "<GUARD>/scripts/scan.py" --metadata-only
```

- 외부 전송 검사 또는 `egress`는 `--egress`, 미리보기는 `--egress --preview`, `demo egress`는 `--demo-egress`다. 내장 예시만 일회용 오프라인 Chromium과 메모리 모의 수신기를 사용한다. 요청에 포함된 표식, 전송 전 차단과 테스트 수신을 구분한다. 0번은 공개용 대조값이다. TShark 집계는 선택 사항이다. 패킷 수나 이벤트만으로 본문 전달을 추정하지 않는다. 실제 외부 전송·운영 유출을 단정하지 않는다. 패킷 수집이나 원본 열람을 수행하지 않는다.
- 병렬 검사 또는 `parallel`을 요청하면 `--parallel`을 한 번 실행한다. 미리보기에는 `--preview`를 추가한다. `demo parallel`은 `--demo-parallel`로 내장된 가상 자료만 확인한다. 플러그인이 직접 동시 실행을 관리한다. 각 검사에서 확인한 조치와 미완료 항목, 미선택 범위를 구분한다. 종료 코드 2도 확인한 차단·조치·후보를 먼저 안내한다. 자료를 직접 보충하거나 별도로 앱과 다른 스킬을 실행하지 않는다.
- 브라우저는 신뢰하는 테스트에서 생성한 관찰 기록을 같은 빌드와 대조한다. 작업 폴더의 앱·스크립트는 실행하지 않는다. 가상 브라우저 예시만 내장 합계 화면을 일회용 오프라인 Chromium에서 실행한다. 누락된 구성요소가 있으면 미완료로 알린다.
- 브라우저 검사에서는 빌드 파일과 브라우저 위치 수를 따로 표시하고 정상·503 오류 경로, 발견 위치와 미완료 사유를 설명한다. 대조값이 누락된 위치는 통과로 세지 않는다. 브라우저도 빌드와 같은 종료 코드를 사용한다.
- 빌드는 현재 격리된 테스트 폴더에 준비된 배포 목록, 표식 검사 기록과 산출물만 사용한다. 미리보기는 두 기록만 대조한다. 가상 빌드 예시는 내장 파일의 소스맵에서 서버용 표식을 찾는 사례다. 실제 프로젝트의 결과와 구분한다.
- 빌드 결과는 공개 대조 표식 여부와 서버용 표식 번호, 배포 파일 번호·종류, 미확인 근거를 안내한다. 0은 미발견 또는 미리보기 완료, 1은 서버용 표식 발견, 2는 검사 미완료다. 2여도 서버용 표식이 확인되면 차단 권고를 우선 안내한다. 실제 키 유출이나 침해, 배포 여부는 알 수 없다.
- 기본 실행은 첫 줄의 소스 판정, 근거, 미확인 범위와 다음 행동 하나를 전달한다. 출력의 명령을 안내할 때 Codex는 `$guard:`, Claude Code는 `/guard:`를 붙인다. 추천 명령을 자동으로 실행하지 않는다.
- 웹 산출물은 알려진 출력 폴더의 파일 종류와 개수만 센다. 내용과 배포 포함 여부를 확인했다고 설명하지 않는다. 검사 기록도 기본 실행에서는 고정된 입력 이름과 파일 종류만 확인한다. 병렬에서 이력 관련 입력이 보여도 이전 원장 비교는 `review`에서 한다.
- 패키지가 여러 개면 출력 파일이 확인된 곳, 기본 폴더나 대상 파일이 없는 곳, 부분 집계를 구분한다. 패키지 번호를 배포 앱 번호와 연결하지 않는다. 파일 경로는 대화에 표시하지 않는다.
- 병렬 결과에서 여러 앱의 키 차단과 미검사가 함께 나오면 차단 대상부터 알린다. 앱별 폴더의 검토는 `review apps`, 최상위 기능 자료와 변환된 Gitleaks 기록의 검토는 `review`로 안내한다. 다른 검토를 자동 실행하지 않는다.
- 프로젝트 설정이나 필요한 기록이 없으면 사유를 알린다. 다른 폴더로 범위를 넓히거나 추가 탐색하지 않는다.
- 실행한 검사와 선택한 파일 수, 미검사 사유, 파일 번호와 행, 후보 종류를 설명한다. 미리보기는 검사 결과로 쓰지 않는다. 0은 선택 범위 내 후보 없음 또는 미리보기 완료, 1은 검토할 후보 있음, 2는 검사 미완료 또는 오류다. 2여도 발견한 후보를 함께 알린다.
- 후보는 소스에서 관찰한 단서다. 배포 포함, 실제 권한, 악용 여부는 확인되지 않았다. 공개 환경변수 이름만으로 차단·허용을 단정하지 않는다. 담당자가 해당 이름의 용도와 빌드 결과를 대조하도록 안내한다.
- 원문, 파일명, 키와 주변 코드를 채팅으로 가져오지 않는다. 상대 경로가 필요하면 사용자가 로컬 터미널에서 직접 `--locations`를 사용할 수 있다. 이 스킬에서는 사용하지 않는다.
- 프로젝트 명령, 패키지 설치, 네트워크 요청이나 키 사용을 추가하지 않는다. 누락된 도구는 미검사로 남긴다. 검사 기록이나 배포 승인을 대신 생성하지 않는다.
