"""Run a local demo or its isolated integration suite. No application outside this project is used."""

import argparse
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
os.environ["DJANGO_SETTINGS_MODULE"] = "workspace.settings"
os.umask(0o077)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["serve", "check"])
    parser.add_argument("--port", type=int, default=18766)
    parser.add_argument("--previous", type=Path)
    parser.add_argument("--browser", action="store_true", help="모아 전용 Chromium 실습을 함께 검증")
    args = parser.parse_args()
    if args.browser and args.action != "check":
        parser.error("--browser는 check에서만 사용할 수 있습니다.")
    if args.previous:
        args.previous = args.previous.absolute()
    os.chdir(ROOT)
    (ROOT / "runtime").mkdir(exist_ok=True)
    try:
        import django
    except ModuleNotFoundError:
        parser.error("모아 실행 환경에 Django가 없습니다. moa/requirements.txt를 확인하세요.")

    django.setup()
    if args.action == "check":
        sys.path.insert(1, str(ROOT.parent / "guard" / "scripts"))
        from pilot import review

        return review(args.previous, browser=args.browser)
    from django.core.management import call_command

    call_command("migrate", interactive=False, run_syncdb=True, verbosity=0)
    print(f"모아 실습 앱  http://127.0.0.1:{args.port}/", flush=True)
    call_command("runserver", f"127.0.0.1:{args.port}", use_reloader=False, verbosity=0)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
