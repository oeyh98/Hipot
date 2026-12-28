"""Compare the approved and restored reader lists for one sharing incident."""

from collections import Counter

from hipot_evidence import Area, RESTORATION_AREAS
from hipot_inputs import positive_number, require

POLICY = "restore_policy"
REVOKED, CONTROL, OWNER = "restore_revoked", "restore_unaffected", "restore_owner"
PROBES = {"shared_restored", "owner_restored"}
FIELDS = {"approval", "receipt", "restored_at", "recheck_at"}


def validate_files(files, where):
    require(isinstance(files, list), f"{where} files 배열을 확인하세요.")
    for n, item in enumerate(files, 1):
        label = f"{where} 파일 {n}번"
        require(
            isinstance(item, dict)
            and item.keys() == {"file", "readers"}
            and isinstance(item["readers"], list),
            f"{label} file과 readers를 확인하세요.",
        )
        positive_number(item["file"], label)
        for reader in item["readers"]:
            positive_number(reader, label)
        require(len(set(item["readers"])) == len(item["readers"]), f"{label} 열람자 중복을 확인하세요.")


def validate(policy, rows, approved, receipts, has_probes):
    """Use a separate receipt counter so a bad restoration cannot erase the cutoff evidence."""
    if not has_probes and "restoration" not in policy and not any("restoration" in row for row in rows):
        return None
    if "restoration" in policy:
        plan = policy["restoration"]
        where = "suspension-policy.json restoration"
        require(
            isinstance(plan, dict) and plan.keys() == {"approval", "files"},
            f"{where} 필드를 확인하세요.",
        )
        positive_number(plan["approval"], where)
        validate_files(plan["files"], where)
        owners = {link["file"]: link["owner"] for _, link in approved.values()}
        require(
            len(plan["files"]) == len(owners)
            and {item["file"] for item in plan["files"]} == owners.keys()
            and all(owners[item["file"]] in item["readers"] for item in plan["files"]),
            f"{where}에 대상 파일을 한 번씩 넣고 소유자를 열람자에 포함하세요.",
        )
    used = receipts.copy()
    for n, row in enumerate(rows, 1):
        if "restoration" not in row:
            continue
        proof = row["restoration"]
        where = f"suspension-checks.json {n}번 restoration"
        require(
            isinstance(proof, dict) and proof.keys() <= FIELDS | {"files"},
            f"{where} 필드를 확인하세요.",
        )
        for key in FIELDS & proof.keys():
            positive_number(proof[key], where)
        validate_files(proof.get("files", []), where)
        if "receipt" in proof:
            used[proof["receipt"]] += 1
    return used


def compare_readers(area, expected, actual):
    frequencies = Counter(item["file"] for item in actual)
    readers = {item["file"]: set(item["readers"]) for item in actual}
    if len(readers) != len(actual) or readers.keys() - {item["file"] for item in expected}:
        area.issue("conflict", "복원한 파일 목록에 중복 또는 승인 범위 밖의 파일이 있음")
    passed = failed = 0
    for pos, item in enumerate(expected, 1):
        key = item["file"]
        if frequencies[key] != 1:
            continue
        wanted = set(item["readers"])
        extra, absent = readers[key] - wanted, wanted - readers[key]
        if not extra and not absent:
            passed += 1
            continue
        failed += 1
        # Report both directions even if the total number of readers is unchanged.
        if extra and "fix" not in area.problems:
            area.issue(
                "fix",
                f"파일 {pos}번 · 미승인 열람자 포함",
                "승인 범위를 벗어난 열람 권한을 회수하세요.",
            )
        if absent and "restore" not in area.problems:
            area.issue(
                "restore",
                f"파일 {pos}번 · 승인 열람자 누락",
                "승인된 열람자의 누락된 권한을 복구하세요.",
            )
    unknown = len(expected) - passed - failed
    if unknown:
        area.issue("missing", "파일별 복원 권한 기록 보완 필요")
    if "conflict" not in area.problems:
        return dict(required=len(expected), passed=passed, failed=failed, unknown=unknown)


def prepare(areas, counts, plan, row, used, baseline_error):
    areas.update({key: Area(label) for key, label in RESTORATION_AREAS.items()})
    proof = row.get("restoration", {})
    if baseline_error:
        issue = (baseline_error, "공유 중지 사건과 증빙·시각 확인 필요")
    elif not plan or not FIELDS <= proof.keys():
        issue = ("missing", "복원 승인본·승인 번호·증빙 또는 복원과 재확인 시각 미확인")
    elif (
        proof["approval"] != plan["approval"]
        or used[proof["receipt"]] != 1
        or not row["after_at"] < proof["restored_at"] < proof["recheck_at"]
    ):
        issue = ("conflict", "복원 승인 번호 불일치, 증빙 재사용 또는 복원 전후 순서 오류")
    else:
        result = compare_readers(areas[POLICY], plan["files"], proof.get("files", []))
        if result:
            counts[POLICY] = result
        return True
    for key in RESTORATION_AREAS:
        areas[key].issue(*issue)
    return False


def observation(probe, part):
    owner = part == OWNER
    current = probe.get("owner_restored" if owner else "shared_restored")
    before = probe.get("owner_before" if owner else "before")
    if part == REVOKED:
        if current == "allowed":
            return "failed"
        if probe.get("after") != "denied":
            return "unknown"
    elif current == "denied":
        return "failed"
    if before != "allowed" or current not in ("allowed", "denied"):
        return "unknown"
    return "passed"
