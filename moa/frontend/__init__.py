"""Build Moa's two local ES modules and a line-level source map without external tools."""

import json
from pathlib import Path

SRC = Path(__file__).parent / "src"
FILES = {"main.js": "js", "chunk.js": "chunk", "main.js.map": "map"}


def marker(number):
    # The build never takes key material from environment variables or configuration files.
    if type(number) is not int or not 1 <= number <= 999:
        raise ValueError("모아 실습 번호가 필요합니다.")
    return f"MOA_FIXTURE_ONLY_{number:03d}_END"


def render(*, entry=1, chunk=None, source_note=None):
    """Only the default build is served. Variants are created inside isolated tests."""
    return _modules(
        marker(entry),
        marker(chunk) if chunk is not None else None,
        marker(source_note) if source_note is not None else None,
    )


def _modules(guide, chunk, source_note, *, annotation=None):
    """Shared renderer. The probe adapter supplies only generated, nonfunctional labels."""
    source = (SRC / "main.js").read_text(encoding="utf-8")
    lazy = (SRC / "chunk.js").read_text(encoding="utf-8")
    if chunk is not None:
        lazy += f"\n// build annotation {chunk}\n"
    if source_note is not None:
        source += f"\n// build annotation {source_note}\n"
    # Strip the trailing build annotation, retaining the original input in the map.
    main = source.partition("\n// build annotation ")[0].rstrip().replace("__MOA_GUIDE_ID__", guide)
    if annotation is not None:
        main += f"\n// test build {annotation}"
    mapping = {
        "version": 3,
        "file": "main.js",
        "sources": ["src/main.js"],
        "sourcesContent": [source],
        "names": [],
        "mappings": "AAAA" + ";AACA" * (len(main.splitlines()) - 1),
    }
    return {
        "main.js": (main + "\n//# sourceMappingURL=main.js.map\n").encode(),
        "chunk.js": lazy.encode(),
        "main.js.map": json.dumps(mapping, ensure_ascii=False).encode(),
    }
