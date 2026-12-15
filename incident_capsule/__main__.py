"""Command-line entry point. Reads only local files."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .capsule import CapsuleError, canonical, capture, load, pack
from .evaluation import evaluate, write_example
from .replay import replay


def parser() -> argparse.ArgumentParser:
    cli = argparse.ArgumentParser(prog="incident-capsule")
    commands = cli.add_subparsers(dest="command", required=True)
    collect = commands.add_parser("capture", help="project JSONL into a verified-format capsule")
    for name in ("logs", "metrics", "deploys"):
        collect.add_argument(f"--{name}", type=Path)
    collect.add_argument("--start", required=True, help="inclusive ISO-8601 timestamp")
    collect.add_argument("--end", required=True, help="exclusive ISO-8601 timestamp")
    collect.add_argument("--max-rows", type=int, default=5000)
    collect.add_argument("--max-input-bytes", type=int, default=4 * 1024 * 1024)
    collect.add_argument("--max-evidence-bytes", type=int, default=256 * 1024)
    collect.add_argument("--out", required=True, type=Path)
    check = commands.add_parser("verify", help="check schema and SHA-256 integrity")
    check.add_argument("capsule", type=Path)
    play = commands.add_parser("replay", help="offline hypothesis with evidence IDs")
    play.add_argument("capsule", type=Path)
    play.add_argument("--service", required=True)
    play.add_argument("--mode", choices=("baseline", "evidence"), default="evidence")
    bench = commands.add_parser("eval", help="score both engines on bundled synthetic incidents")
    bench.add_argument("--timing", action="store_true", help="include local execution timing")
    demo = commands.add_parser("demo", help="write a new synthetic JSONL example directory")
    demo.add_argument("directory", type=Path)
    return cli


def main(argv: list[str] | None = None) -> int:
    opts = parser().parse_args(argv)
    try:
        if opts.command == "capture":
            files = {k: getattr(opts, k) for k in ("logs", "metrics", "deploys") if getattr(opts, k)}
            doc = capture(files, opts.start, opts.end, max_rows=opts.max_rows,
                          max_input_bytes=opts.max_input_bytes,
                          max_evidence_bytes=opts.max_evidence_bytes)
            pack(doc, opts.out)
            answer = {"digest": doc["manifest"]["digest"], **doc["capsule"]["counts"]}
        elif opts.command == "verify":
            checked = load(opts.capsule)
            answer = {"valid": True, **checked["counts"]}
        elif opts.command == "replay":
            answer = replay(load(opts.capsule), opts.service, opts.mode)
        elif opts.command == "demo":
            write_example(opts.directory)
            answer = {"generated": True, "service": "svc-1",
                      "start": "2026-01-01T12:00:00Z", "end": "2026-01-01T12:20:00Z"}
        else:
            answer = evaluate(timing=opts.timing)
        sys.stdout.buffer.write(canonical(answer))
    except (CapsuleError, OSError, ValueError) as exc:
        # OSError messages can contain filenames; avoid disclosing paths.
        label = str(exc) if isinstance(exc, CapsuleError) else "could not read or write local data"
        print(f"incident-capsule: {label}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
