"""Shared validation for hipot's local, size-limited report inputs."""

import json
import re

MAX_SIZE = 4 * 1024 * 1024


def require(ok, message):
    if not ok:
        raise ValueError(message)


def positive_number(value, where):
    require(type(value) is int and 1 <= value <= 999999999, f"{where}에 1~9자리 양의 정수가 필요합니다.")


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "중복된 JSON 키가 있습니다.")
        result[key] = value
    return result


def read_bytes(path, *, label=None):
    # Fixed file names only. Never follow paths supplied inside a report.
    label = label or path.name
    require(not path.is_symlink(), f"{label} 심볼릭 링크는 지원하지 않습니다.")
    if not path.exists():
        return None
    require(path.is_file(), f"{label} 일반 파일이 필요합니다.")
    with path.open("rb") as stream:
        raw = stream.read(MAX_SIZE + 1)
    require(len(raw) <= MAX_SIZE, f"{label} 크기가 4 MiB를 넘습니다.")
    return raw


def load(path):
    raw = read_bytes(path)
    return parse_json(raw, path.name) if raw is not None else None


def parse_json(raw, label):
    require(len(raw) <= MAX_SIZE, f"{label} 크기가 4 MiB를 넘습니다.")
    try:
        data = json.loads(
            raw.decode("utf-8-sig"),
            object_pairs_hook=unique_object,
            parse_constant=lambda _: require(False, "유효하지 않은 숫자"),
        )
    except (ValueError, RecursionError):
        raise ValueError(f"{label} UTF-8 JSON 문법과 중복 키를 확인하세요.") from None
    require(data is not None, f"{label}에 null을 사용할 수 없습니다.")
    return data


def identifier(row, key, where):
    value = row.get(key)
    require(
        isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,511}", value),
        f"{where}의 {key} 식별자를 확인하세요.",
    )
    return value


def choice(value, options, where):
    require(
        isinstance(value, str) and value in options,
        f"{where} 값은 {', '.join(options)} 중 하나여야 합니다.",
    )
    return value
