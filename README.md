# hipot

플러그 서비스의 백엔드 개발자가 만든 보안 점검 플러그인입니다. 이름은 전기 절연이 높은 전압을 견디는지 확인하는 내전압 시험(hipot test)에서 따왔습니다.

Codex와 Claude Code에서 프로젝트의 보안 상태를 직접 점검하는 로컬 플러그인입니다. 웹에 공개될 수 있는 설정을 찾고, 제출한 검사 기록에서 권한과 고객사별 데이터 분리, 배포 범위 등 12개 영역의 점검 결과를 정리합니다.

[시작하기](START-HERE.md) · [사용 설명서](hipot/README.md) · [지원 범위와 한계](DEFENSE.md) · [설치 ZIP 만들기](release/README.md)

## 가상 보고서로 시작하기

macOS 또는 Linux, Python 3.9 이상에서 저장소 루트의 다음 명령을 실행합니다. 가상 자료만 사용하며 실제 계정이나 서비스 연결은 필요 없습니다.

```sh
python3 -I -B hipot/scripts/review.py --demo --save-to "$PWD/outputs"
```

`outputs/review-…/`에서 `report.html`을 열면 검토 결과를 볼 수 있습니다. `report.csv`의 `구분` 열에서 `지적`을 선택하면 위험도와 다음 조치를 한 건씩 볼 수 있습니다. `ledger.json`은 다음 검토에서 변경 사항을 비교할 때 사용합니다.

## 프로젝트에서 사용하기

[설치 안내](START-HERE.md)에 따라 이 저장소를 검사할 프로젝트 바깥에 두고 원하는 도구에 연결합니다. 검사할 프로젝트에서 새 세션을 열고 먼저 범위를 확인합니다.

| 작업 | Codex | Claude Code |
| --- | --- | --- |
| 파일 내용을 열지 않고 범위 확인 | `$hipot:scan 범위만` | `/hipot:scan 범위만` |
| 로컬 소스 검사 | `$hipot:scan` | `/hipot:scan` |
| 제출할 기록 확인 | `$hipot:init 준비` | `/hipot:init 준비` |
| 제출한 기록 검토와 보고서 저장 | `$hipot:review 결과를 CSV로 저장해줘` | `/hipot:review 결과를 CSV로 저장해줘` |

소스 검사는 별도 기록 없이 시작할 수 있습니다. 보고서 검토에는 [제출 자료](hipot/README.md#프로젝트-초기-설정)가 필요합니다. 미검사 항목과 확인된 위험을 구분하고, 실제 키·계정 정보와 프로젝트별 검사 결과는 저장소에 커밋하지 마세요.

## 개발과 검증

```sh
make test-hipot
python3 -I -B release/package.py
python3 -I -B release/package.py --check
```

- [첫 사용 실습](FIRST-RUN.md)에서 가상 보고서를 읽고 다음에 할 일을 정합니다.
- [모아 실습 앱](moa/README.md)에서 로컬 테스트 데이터로 권한과 브라우저 동작을 검증합니다.
- `make evaluate`와 `make benchmark`로 가상 사례의 기대 판정과 실제 결과를 대조합니다.
