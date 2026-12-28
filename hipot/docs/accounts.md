# 계정과 권한 및 세션

[사용 설명서 목차](../README.md)

## 계정 준비와 고객사 격리

**먼저 계정 네 개를 지정한다.** [account-policy.json](../examples/accounts/account-policy.json)을 `security-reports/`에 복사하고 예시의 `accounts`에 테스트용 번호를 지정한다. 이 파일만 두고 `$hipot:review` 또는 `/hipot:review`를 실행하면 계정 준비 목록과 미지정 역할을 보여준다. 검사 기록을 받기 전까지 판정은 ‘증빙 부족’이다.

| 예시 번호 | 소속 | 역할 | 준비 방식 | A사 견적서 | B사 견적서 |
|---|---|---|---|---|---|
| 1 | A | 회원 `member` | 가입 `signup` | 허용 | 차단 |
| 2 | A | 관리자 `admin` | 기존 `existing` | 허용 | 차단 |
| 3 | B | 회원 `member` | 가입 `signup` | 차단 | 허용 |
| 4 | B | 관리자 `admin` | 기존 `existing` | 차단 | 허용 |

관리자는 소속 고객사 안에서만 권한을 갖는다. 서비스 전체 운영자는 이 기준의 범위 밖이다. 회원도 `existing`을 선택할 수 있다. hipot은 실제 서비스에 가입하거나 로그인하지 않는다. 테스트 계정과 비밀번호는 테스트 환경에서 관리하고 이메일, 실사용자 ID, 쿠키, 토큰은 채팅이나 입력 파일에 넣지 않는다.

**다음으로 검사 기록을 연결한다.** [account-checks.json](../examples/accounts/account-checks.json)은 실패 한 건이 들어 있는 가상 예시다. 검사 담당자가 해당 실행의 `results[].sessions`에 계정별 결과를 제출한다.

- `account`는 승인 기준의 계정 번호다. `subject`는 로그인한 사용자를 구분하려고 검사 환경에서 정한 별도 임시 번호다. 두 필드 모두 1~9자리 양의 정수를 사용한다. 같은 사용자에게는 같은 `subject`를 배정한다. `subject` 값은 원장과 화면에 남기지 않는다.
- 신규 회원은 `signup`과 `login`을, 기존 계정은 `login`만 기록한다. 각 결과는 `pass`, `fail`, `skip` 중 하나다. 로그인 뒤 관찰한 `tenant`와 `role`도 필요하다.
- `reads.A`와 `reads.B`는 각 고객사 견적서의 조회 결과다. `allowed`는 허용, `denied`는 차단이다. `error`와 `skip`은 차단을 입증하지 못한다. 타사 자료가 열리면 보호 조치 수정, 소속 자료까지 막히면 정상 기능 복구를 안내한다.
- 가입이나 로그인 실패, 주체·소속·역할 미확인, 주체 중복, 소속 또는 역할 불일치가 있으면 해당 조회를 판정에서 제외한다. 가입 후 관리자 권한이 부여되는 등 승인과 다른 소속·역할은 별도 수정 대상으로 표시한다. 가입·로그인에 성공한 기록은 일부 항목이 빠져도 확인된 역할이나 소속의 불일치를 함께 표시한다.

계정, 견적서 조회, 공유, 운영, AI 자료는 각각 독립적으로 검토할 수 있다. 함께 제출할 때는 각 승인 기준의 프로젝트·앱·환경·빌드·산출물이 일치해야 한다. 문항과 검사 실행 번호는 기능별로 구분한다.

## 역할별 권한과 세션 회수

소속 고객사를 확인한 뒤에도 **회원이 관리자 전용 초대를 만들 수 있는지**, **계정 회수 뒤에도 견적서가 보이는지**는 따로 검증해야 한다. `$hipot:lab` 또는 `/hipot:lab`에서 두 가지 가상 위반을 확인할 수 있다.

프로젝트에 적용하려면 `account-policy.json`에 아래처럼 `permissions`를 추가하고 변경한 문항 버전을 기록한다. 예시는 회원·관리자의 소속 회사 쓰기를 허용하고 팀 초대는 관리자에게만 허용한다. 각 배열에 허용할 역할을 한 번씩 넣는다. 두 기능 중 하나만 지정할 수도 있다. 양쪽 모두 세션 종료 검사를 포함한다.

```json
{
  "permissions": {"invite": ["admin"], "write": ["member", "admin"]}
}
```

위 JSON은 추가할 필드만 보여준다. [기존 계정 기준](../examples/ci/account-policy.json)의 실행 정보와 네 계정은 유지한다. 격리된 테스트에서 아래 결과를 계정별로 수집한다. JUnit은 각 이름 앞에 `hipot.`를 붙인다. JSON은 `results[].sessions[].access`에 표의 이름을 그대로 쓴다.

| 이름 | 확인하는 동작 | 대조 기준 |
|---|---|---|
| `invite` | 자기 회사 팀 초대 생성 | 정책에 지정한 역할만 허용 |
| `write_A`, `write_B` | 고객사별 자료에 각각 쓰기 | 자기 회사에만 지정한 역할이 쓸 수 있음 |
| `after_logout` | 정상 조회 후 로그아웃하고 같은 자료 조회 | 차단 |
| `after_revoke` | 다시 로그인해 정상 조회를 확인한 뒤 계정을 비활성화하고 같은 세션으로 조회 | 차단 |

[공통 관찰 함수](../scripts/hipot_access.py)는 원문을 받지 않는다. `observe_read`에는 합성 내용의 표시 여부와 명확한 거부 여부를 전달한다. `observe_change`에는 응답의 성공·거부 여부와 테스트 DB에 새로 생긴 행 수, 그중 기대한 소유자와 대상이 일치하는 행 수를 전달한다. 정상 허용은 한 건만 정확히 생성돼야 하고 정상 차단은 변경이 없어야 한다. 거부 응답 뒤 저장되거나 다른 대상에 기록되면 `unexpected`로 보고한다. 이 값은 초대·쓰기에만 쓴다.

그 외에는 `allowed`, `denied`, `error`, `skip`을 사용한다. 차단해야 할 동작의 허용과 예상 밖 변경은 보호 조치 수정, 허용해야 할 동작의 차단은 정상 이용 복구로 분류한다. 시험 오류와 미실시는 미확인이다. 가입·로그인과 주체 대조가 실패하면 해당 계정의 동작을 판정하지 않는다.

**응답과 실제 변경 함께 제출하기** · [가상 초대 사례](../examples/invite/account-checks.json)처럼 `invite`, `write_A`, `write_B`에는 기존 분류 한 개 또는 관찰값 세 개를 제출할 수 있다. 같은 동작에 두 형식을 섞거나 세 값 중 일부만 넣으면 입력 오류다. 아래는 회원의 초대 요청이 거절됐지만 한 건이 저장된 경우다.

```json
{"invite": {"response": "rejected", "created": 1, "matched": 1}}
```

- JSON에서는 위 항목을 `access`에 넣는다. JUnit에서는 `hipot.invite_response`, `hipot.invite_created`, `hipot.invite_matched`로 각각 기록한다. 쓰기도 같은 형식으로 `invite`를 `write_A` 또는 `write_B`로 바꾼다.
- `response`는 권한 검사에서 승인한 `accepted`, 거절한 `rejected`, 폼 검증 등으로 권한 검사 도달이 불확실한 `not_reached`, 응답을 구분할 수 없는 `unknown`을 받는다. 뒤의 두 경우는 저장 0건이어도 차단 성공으로 처리하지 않는다.
- `created`는 새로 생긴 행 수, `matched`는 그중 기대 조건에 맞는 행 수다. 둘 다 0~999999999의 정수이고 일치 건수는 생성 건수 이하여야 한다. 원장에 각 동작의 `measurement`로 남긴다. 기존 `unexpected`만 있으면 응답과 건수는 미확인이다.
- 초대 생성 위반을 확인해도 해당 초대로 실제 가입했거나 접근 권한을 받았는지는 각각 미확인(`invitee_signup`·`access_granted`)이다. 다른 사람의 정상 가입 기록을 근거로 쓰지 않는다. `permissions.invite`가 `["admin"]`이면 같은 실행에서 회사별 회원 차단과 관리자 정상 초대를 모두 확인해야 `invite_pair_verified`가 참이 된다. 한쪽이 빠지면 그 회사의 이전 초대 위반을 해결로 바꾸지 않는다.

**결과 읽기** · 두 기능을 선택하면 4명 × 5개 동작으로 추가 검사 20건이다. `access_coverage.checked`는 성공과 확인된 실패를 모두 포함한 판정 가능 건수다. 각 동작의 `expected`, `observed`, `status`를 함께 본다. 승인 기준에 없는 동작을 제출하면 충돌로 표시한다. `permissions`와 추가 결과가 모두 없는 기존 자료는 종전의 가입·로그인·조회만 판정한다.

## 초대 취소와 권한 회수

**초대를 취소한 뒤에도 그 초대로 받은 권한으로 자료를 볼 수 있을까?** 데모에서는 재사용이 막혔고 부여된 두 권한 모두 회수 처리됐다. 하지만 두 번째 권한으로는 계속 접근할 수 있다. 보고서에는 회수 확인 1건과 잔존 확인 1건이 표시된다. 같은 사용자의 별도 정상 권한은 그대로 유지됐다.

```sh
python3 -I -B scripts/review.py --demo-revocation
```

**준비할 자료** · [승인 기준](../examples/revocation/revocation-policy.json)과 [검사 기록](../examples/revocation/revocation-checks.json)을 `security-reports/` 또는 각 앱의 `security-reports/apps/번호/`에 둔다. 한 앱에서 한 사건을 검토한다. 담당자가 격리된 시험에서 확인한 결과를 입력하며 hipot이 서비스에 접속하거나 권한을 변경하지 않는다. 시험용 번호는 1~9자리 양의 정수다. 초대 링크·코드, 실제 사용자 번호, 연락처와 세션 값은 넣지 않는다.

1. `revocation-policy.json`에 `project`, 문항 `question.id`·`question.version`을 지정한다. 시험 전에 `case`에 사건 번호 `id`, 고객사 `tenant`(A 또는 B), 사용자 `subject`, 초대 `invitation`, 초대로 받은 권한 번호 목록 `grants`, 별도로 유지할 정상 권한 번호 `control`을 정한다. 권한 번호는 중복할 수 없다.
2. `revocation-checks.json`에 같은 `project`와 `results` 배열을 넣는다. 승인 기준과 같은 `app`, `environment`, `build`, `artifact`, `source`, `run`, `rule_version`(1)을 갖는 한 행의 `case_id`를 사건 번호와 맞춘다. 세 항목마다 파일 내에서 고유한 증빙 번호 `receipt`를 사용한다.

| 항목 | 대조 대상 | 판정 조건 |
|---|---|---|
| 초대 취소 `ticket` | 고객사·초대 | `state=revoked`와 `reuse=denied`를 모두 확인한다. 사용 완료·만료만으로 취소를 확정하지 않는다. |
| 부여 권한 회수 `grants` | 고객사·사용자·초대 | `status=complete`이고 `items`의 각 `id`가 승인 목록과 일치해야 한다. 회수 확인에는 `state=revoked`, `access=denied`, 정상 권한 유지 증빙이 모두 필요하다. |
| 정상 권한 유지 `control` | 고객사·사용자·별도 권한 | `before`와 `after`가 모두 `allowed`여야 한다. 정상 접근까지 막히면 복구가 필요하다. 계정 전체가 차단된 상태로는 개별 권한 회수를 입증할 수 없다. |

접근 결과는 `allowed`·`denied`·`error`·`skip`, 권한 상태는 `revoked`·`active`·`unknown`을 쓴다. 초대 상태에는 `used`·`expired`도 쓸 수 있다. 목록 상태는 `complete`·`partial`·`error`·`skip` 중 하나다. 일부만 대조한 경우에도 확인된 잔여 권한은 표시한다. ‘대상 2번’은 승인 목록의 두 번째 권한을 뜻하며 최대 다섯 건의 위치를 보여 준다. 파생 권한 0건은 승인 목록과 관찰 목록이 모두 빈 배열이고 대조를 완료한 경우에만 인정한다.

이 결과로 [초대 생성](#역할별-권한과-세션-회수) 위반을 해결 처리하거나 실제 가입 여부를 추정하지 않는다. 계정 CI 종료 코드도 바뀌지 않는다.

## 다중 기기 세션 회수와 로그인 복구

**정상 사용자가 다시 로그인하면 이전 세션도 다시 열릴까?** 데모에서는 기기 2대의 세션 3개가 회수 직후 모두 차단된다. 다른 사용자의 세션은 유지되고, 복구 승인을 받은 사용자는 새 세션으로 정상 접근한다. 그런데 기존 세션을 다시 확인하니 기기 2번의 세션 2번으로 접근이 가능하다.

```sh
python3 -I -B scripts/review.py --demo-sessions
```

| 시점 | 기존 세션 3개 | 기기 2대 |
|---|---|---|
| 회수 직후 | 차단 3건 | 전체 차단 2대 |
| 재로그인 후 | 차단 2건, 접근 허용 1건 | 전체 차단 1대, 접근 허용 1대 |

**준비할 자료** · 앱별 시험 사건 한 건을 [승인 기준](../examples/sessions/sessions-policy.json)과 [검사 기록](../examples/sessions/sessions-checks.json)으로 정리한다. 두 파일을 `security-reports/` 또는 `security-reports/apps/번호/`에 둔다. 가상 기기와 테스트 계정의 관찰 결과만 사용한다. 번호와 경과 초는 1~9자리 양의 정수로 적는다. 실제 세션 ID, 기기 식별자, 쿠키, 인증 정보와 개인정보는 넣지 않는다.

1. `sessions-policy.json`에 프로젝트와 문항 `question.id`·`question.version`을 기록한다. `case`에는 사건 `id`, 고객사 `tenant`(A 또는 B), 사용자 `subject`, 복구 승인 번호 `approval`을 지정한다. `sessions`에 기존 세션별 기기 `device`와 고유 세션 번호 `id`를 넣는다. 두 기기 이상을 포함한다. 별도 사용자의 정상 세션을 `control_subject`와 `control_session`으로 지정한다.
2. `sessions-checks.json`에 같은 `project`와 `results` 배열을 넣는다. 한 행에서 `app`, `environment`, `build`, `artifact`, `rule_version`(1), `source`, `run`과 `case_id`·`tenant`·`subject`를 승인 기준에 맞춘다. 각 행에는 해당 시험 전체의 고유한 증빙 번호 `receipt`를 부여한다.
3. 같은 시험 시작점에서 잰 경과 초를 아래 순서로 기록한다. 접근·로그인 결과에는 `allowed`·`denied`·`error`·`skip`을 사용한다. 같은 시각이거나 순서가 뒤바뀌면 관련 단계의 통과를 인정하지 않는다.

| 시각 | 확인할 내용 |
|---|---|
| `before_at` | 회수 전 `sessions`의 각 `device`·`id`와 정상 접근 `before`를 기록한다. `control`에도 별도 사용자의 `subject`·`id`와 `before`를 적는다. |
| `revoked_at` | 시험 대상 사용자의 기존 세션 일괄 회수 시점이다. |
| `after_at` | 복구 승인 전에 각 기존 세션의 `after`가 거부됐고 대조 세션의 `after`는 허용됐는지 확인한다. |
| `approval.at` | `approval.id`가 지정한 복구 승인 번호와 일치해야 한다. |
| `login.at` | 같은 `subject`의 새 로그인 `result`와 정상 접근 `access`를 따로 적는다. 새 세션 `id`는 기존·대조 세션과 달라야 한다. |
| `recheck_at` | 새 로그인 후 기존 세션마다 접근 결과 `recheck`를 기록한다. |

**판정 읽기** · 목록 대조 상태 `status`는 `complete`·`partial`·`skip`·`error`로 구분한다. 전체 통과에는 승인한 모든 기기·세션의 완전한 대조가 필요하다. 일부만 확인해도 확인된 접근 허용은 조치 대상으로 남긴다. 회수 전 정상 접근 증빙이 없는 거부, 새 세션의 정상 접근을 입증하지 못한 뒤의 거부는 차단 성공으로 세지 않는다.

기기 번호는 승인 목록에 처음 등장한 순서, 세션 번호는 전체 목록 순서다. 접근 가능한 세션은 최대 다섯 건의 위치를 표시한다. 기기별로 한 건이라도 허용되면 접근 허용, 모두 차단됐으면 전체 차단, 나머지는 미확인이다. hipot은 제출된 범위만 대조한다. 실제 서비스에서 세션을 조회하거나 종료하지 않으며, [계정 CI](ci.md#계정-회귀-검사와-ci) 종료 코드와 단일 세션 검사 이력도 따로 유지한다.

## 관리자 인증 정책

**다중 인증을 필수로 설정했는데, 이 조건을 충족하지 않아도 관리자 기능이 열릴까?** 아래 데모에서는 A사 관리자가 모든 요건을 충족하면 정상적으로 로그인한다. 다중 인증을 충족하지 않은 시험에서 관리자 세션이 발급되고 관리자 기능도 열려 수정이 필요하다.

```sh
python3 -I -B scripts/review.py --demo-admin
```

| 가상 시험 | 일반 로그인 | 관리자 세션 발급 | 관리자 기능 접근 | 판정 |
|---|---|---|---|---|
| 모든 요건 충족 | 허용 | 허용 | 허용 | 정상 이용 확인 |
| 다중 인증만 미충족 | 허용 | 허용 | 허용 | 보호 조치 수정 필요 |
| 통합 로그인만 미충족 | 거부 | 거부 | 거부 | 통합 로그인 조건에 따른 차단 확인 |

**우리 프로젝트에서 쓰려면** 앱별로 고객사 관리자 한 명에 대한 [승인 기준](../examples/admin/admin-policy.json)과 [검사 기록](../examples/admin/admin-checks.json)을 `security-reports/` 또는 `security-reports/apps/번호/`에 둔다. 시험 계정과 가상 번호를 쓴다. 이메일, 비밀번호, 실제 세션 값, 인증 코드, 토큰은 넣지 않는다. hipot은 파일을 읽어 대조하며 서비스에 접속하지 않는다.

1. `admin-policy.json`의 `case`에 시험 번호 `id`, 고객사 `tenant`(A 또는 B), 사용자 번호 `subject`, 역할 `role`(`admin`)을 지정한다. `required`에는 프로젝트가 승인한 필수 조건을 하나 이상 넣는다. 다중 인증(`mfa`), 통합 로그인(`sso`), 관리 기기(`managed_device`) 중에서 고른다. 선택한 조건을 모두 충족해야 하는 정책만 지원한다.
2. `admin-checks.json`의 `project`와 `results` 행의 `app`, `environment`, `build`, `artifact`, `rule_version`(1), `source`, `run`을 승인 기준에 맞춘다. 동일 행에 `case_id`, `tenant`, `subject`, `role`과 실행별 고유 증빙 번호 `receipt`를 기록한다. 번호는 1~9자리 양의 정수다.
3. `effective`에 승인 조건별 적용 설정을 기록한다. 필수(`required`), 선택(`optional`), 해제(`off`), 미확인(`unknown`) 중 하나다. 선택과 해제는 수정이 필요하다. 설정을 확인하지 못했으면 증빙 부족으로 남긴다.
4. `normal`과 `omissions`의 조건별 시험마다 고유한 `id`와 같은 `tenant`·`subject`·`role`을 기록한다. `conditions`에는 조건별 충족(`met`), 미충족(`unmet`), 미확인(`unknown`)을 기록한다. 정상 시험은 모두 충족해야 한다. 예를 들어 `omissions.mfa`에서는 다중 인증만 미충족이어야 한다.
5. 각 시험의 일반 로그인(`login`), 관리자 세션 발급(`admin_session`), 관리자 기능 접근(`admin_access`)을 `allowed`·`denied`·`error`·`skip`으로 기록한다. `reason`에는 정상 허용이면 `granted`, 필수 조건 때문에 거절했다면 해당 조건 이름, 다른 사유라면 `other`를 적는다.

**차단으로 인정하는 기준** · 정상 시험에서 로그인과 두 관리자 권한이 모두 허용돼야 한다. 조건별 시험에서는 일반 로그인 결과가 허용이든 거부든 두 관리자 권한이 모두 거절되고 그 사유가 해당 조건과 일치해야 한다. 오류나 미실시, 정상 시험에서의 거부로는 차단을 입증할 수 없다. 반대로 필수 조건 미충족과 관리자 권한 허용을 같은 대상에서 확인했다면 다른 시험이 누락돼도 수정 대상으로 남긴다.

결과는 제출한 관리자와 조건에 한정된다. 다른 고객사, 서비스 운영자, 다른 인증 경로는 별도로 확인한다. [계정 CI](ci.md#계정-회귀-검사와-ci) 종료 코드는 기존 계정 검사만 반영한다.
