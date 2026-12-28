"""Collect evidence exclusively for the three files emitted by the local Moa demo."""

import os
import re
import stat

from frontend import FILES

SAMPLE = re.compile(rb"MOA_FIXTURE_ONLY_([0-9]{3})_END")


def emit(work, assets):
    if assets.keys() != FILES.keys():
        raise ValueError("모아 빌드와 배포 파일 목록이 다릅니다.")
    dist = work / "dist"
    dist.mkdir()
    for name, content in assets.items():
        with (dist / name).open("xb") as stream:
            stream.write(content)
    return [{"id": name, "kind": FILES[name]} for name in assets]


def inspect_file(directory, name, expected):
    # Only open regular files with one link in the already opened build directory.
    try:
        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            return dict(id=name, status="failed", reason="unsupported")
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(fd, "rb") as stream:
            if not os.path.samestat(info, os.fstat(fd)):
                return dict(id=name, status="failed", reason="other")
            raw = stream.read(len(expected) + 1)
    except OSError:
        return dict(id=name, status="failed", reason="unreadable")
    if raw != expected:
        return dict(id=name, status="failed", reason="other")
    refs = sorted({f"sample-{int(number)}" for number in SAMPLE.findall(raw)})
    return dict(id=name, status="checked", refs=refs)


def inspect_build(work, assets):
    directory = os.open(work / "dist", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if set(os.listdir(directory)) - FILES.keys():
            raise ValueError("모아 배포 목록에 없는 파일이 있습니다. 빌드 구성을 확인하세요.")
        return [inspect_file(directory, name, assets[name]) for name in FILES]
    finally:
        os.close(directory)
