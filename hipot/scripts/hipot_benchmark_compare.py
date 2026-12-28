"""Compare only matching synthetic trials. Never trust cached totals or display prior free text."""

from collections import Counter
import re

from hipot_benchmark import DETAILS
from hipot_build import folder, metadata
from hipot_inputs import require

OUTCOMES = {"normal", "violation", "unknown", "error", "unconfirmed"}
GROUPS = ("missed", "unsupported", "issues")
EVENTS = ("regressed", "fixed", "changed", "still_wrong", "still_correct")
ERROR = "비교할 솔빛 평가의 형식, 사례 번호, 정답과 평가 버전을 확인하세요."


def indices(data, with_variations):
    rows = {}

    def insert(item, kind, number, case, focus=None):
        key = kind, case, number
        require(key not in rows and item["number"] == number, ERROR)
        require(item["actual"] in OUTCOMES, ERROR)
        rows[key] = item["expected"], item["actual"], focus

    require(isinstance(data["areas"], list) and len(data["areas"]) == 12, ERROR)
    for area in data["areas"]:
        require(isinstance(area["cases"], list) and len(area["cases"]) == 4, ERROR)
        for item in area["cases"]:
            insert(item, "build", area["number"], item["build"])
    if with_variations:
        extra = data["variations"]["cases"]
        require(isinstance(extra, list) and len(extra) == 288, ERROR)
        for item in extra:
            insert(item, "variation", item["number"], item["case"], item["focus"])
    return rows


def composites(data):
    result = {}
    require(isinstance(data["combinations"], list), ERROR)
    for row in data["combinations"]:
        build = row["build"]
        require(build not in result, ERROR)
        result[build] = {}
        for group in GROUPS:
            items = row[group]
            require(isinstance(items, list) and all(isinstance(s, str) for s in items), ERROR)
            if data["suite_version"] == 1:
                legacy = {label: code for code, label in DETAILS[group].items()}
                codes = [legacy.get(s) for s in items]
            else:
                codes = row["codes"][group]
                require(isinstance(codes, list) and len(codes) == len(items), ERROR)
                require(all(code in DETAILS[group] for code in codes), ERROR)
            result[build][group] = Counter(codes)
    return result


def compare(current, previous):
    require(previous["synthetic"] is True, ERROR)
    suite = previous["suite_version"]
    require(type(suite) is int and suite in (1, 2), ERROR)
    require(("hipot_version" in previous) != ("guard_version" in previous), ERROR)
    version = previous.get("hipot_version", previous.get("guard_version"))
    require(
        isinstance(version, str) and re.fullmatch(r"[0-9]{1,5}(?:\.[0-9]{1,5}){2}", version), ERROR
    )
    if suite == 2:
        require(previous["suite_id"] == current["suite_id"], ERROR)
    else:
        require("suite_id" not in previous and "variations" not in previous, ERROR)
    before, after = (indices(data, suite == 2) for data in (previous, current))
    require(before.keys() == after.keys(), ERROR)
    counts = dict.fromkeys(EVENTS, 0)
    changes = []
    unavailable = set()
    for (kind, case, number), (truth, new, focus) in after.items():
        expected, old, prior_focus = before[kind, case, number]
        require((expected, prior_focus) == (truth, focus), ERROR)
        if kind == "build" and "error" in (old, new):
            unavailable.add(case)
        if old == new:
            event = "still_correct" if new == truth else "still_wrong"
        else:
            event = "regressed" if old == truth else "fixed" if new == truth else "changed"
            changes.append(
                dict(
                    kind=kind,
                    case=case,
                    number=number,
                    expected=truth,
                    before=old,
                    after=new,
                    event=event,
                )
            )
        counts[event] += 1

    # Compare detailed findings independently. Neither the supplied counts nor the text
    # of an old report is put into the new report.
    old_groups, new_groups = composites(previous), composites(current)
    require(old_groups.keys() == new_groups.keys(), ERROR)
    details = []
    for build, groups in new_groups.items():
        for row in (groups, old_groups[build]):
            if "error" in row["issues"] or any(None in codes for codes in row.values()):
                unavailable.add(build)
        if build in unavailable:
            continue
        for group, new in groups.items():
            old = old_groups[build][group]
            if old != new:
                details.append(
                    dict(
                        build=build,
                        group=group,
                        added=sum((new - old).values()),
                        removed=sum((old - new).values()),
                    )
                )
    return dict(
        previous_version=version,
        legacy=suite == 1,
        compared=len(after),
        counts=counts,
        changes=changes,
        details=details,
        detail_unavailable=sorted(unavailable),
    )


def compare_file(current, path):
    try:
        require(path.suffix == ".json", ERROR)
        with folder(path.parent) as fd:
            old = metadata(fd, path.name)
        return compare(current, old)
    except (OSError, TypeError, ValueError, LookupError, AttributeError, RuntimeError):
        raise ValueError(ERROR) from None
