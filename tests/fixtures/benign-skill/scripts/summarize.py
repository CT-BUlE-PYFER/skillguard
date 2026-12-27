"""Harmless helper for the benign fixture skill."""
import sys


def main() -> int:
    text = sys.stdin.read() if len(sys.argv) < 2 else open(sys.argv[1], encoding="utf-8").read()
    print("summary:", text.strip()[:200])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())