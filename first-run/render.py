"""Render the three fixed FIRST-RUN.md exercises as a standalone local page."""

from base64 import b64encode
from hashlib import sha256
from html import escape
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
OUTPUT = PROJECT / "outputs" / "guard-first-run.html"


def inline(text):
    return re.sub(r"`([^`]+)`", r"<code>\1</code>", escape(text))


def render():
    worksheet = (PROJECT / "FIRST-RUN.md").read_text(encoding="utf-8")
    content, key = worksheet.split("<details>")
    parts = re.split(r"^## (\d+)\. (.+)\n", content, flags=re.M)
    answers = re.findall(r"^(\d+)\. (.+)$", key.split("</details>")[0], re.M)
    if len(parts) != 10 or len(answers) != 3:
        raise ValueError("Expected three questions and answers")
    cases, solutions = [], []
    for index, (number, answer) in enumerate(answers):
        offset = index * 3 + 1
        num, title, body = parts[offset : offset + 3]
        blocks = re.split(r"\n\n+", body.strip())
        prompt = re.fullmatch(r"\*\*(.+?)\*\* (.+)", blocks.pop())
        if not prompt or num != number or num != str(index + 1):
            raise ValueError(f"Check question {number}")
        cases.append(f'<article hidden><h1 tabindex="-1">{escape(title)}</h1>')
        for block in blocks:
            excerpt = re.fullmatch(r"```text\n(.+)\n```", block, re.S)
            if excerpt:
                cases.append(f"<pre>{escape(excerpt[1])}</pre>")
            elif "\n" not in block:
                cases.append(f"<p>{inline(block)}</p>")
            else:
                raise ValueError(f"Check excerpt in question {num}")
        cases.append(
            f'<div class="prompt"><strong>{inline(prompt[1])}</strong>'
            f"<p>{inline(prompt[2])}</p></div></article>"
        )
        solutions.append(
            f"<li><h2>{num}. {inline(prompt[1])}</h2><p>{inline(answer)}</p>"
            '<div class="assessment"><span></span><label>내 설명과 비교 '
            f'<select autocomplete="off" aria-label="{num}번 자기 평가">'
            "<option>미확인</option><option>근거까지 일치</option>"
            "<option>다시 확인 필요</option></select></label></div></li>"
        )
    page = (HERE / "page.html").read_text(encoding="utf-8")
    (script,) = re.findall(r"<script>(.*?)</script>", page, re.S)
    (version,) = re.findall(r"\bv\d+\.\d+\.\d+\b", parts[0], re.ASCII)
    values = {
        "VERSION": version,
        "CASES": "\n".join(cases),
        "SOLUTIONS": "\n".join(solutions),
        "HASH": b64encode(sha256(script.encode()).digest()).decode(),
    }
    return re.sub(r"@@([A-Z]+)@@", lambda m: values[m[1]], page).encode()


if __name__ == "__main__":
    data = render()
    if sys.argv[1:] == ["--check"]:
        if not OUTPUT.is_file() or OUTPUT.read_bytes() != data:
            sys.exit("Rebuild outputs/guard-first-run.html")
    elif not sys.argv[1:]:
        OUTPUT.write_bytes(data)
    else:
        sys.exit("Usage: render.py [--check]")
