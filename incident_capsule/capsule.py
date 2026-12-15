"""Capture an allowlisted projection of telemetry; verify before replay."""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

MAX_LINE = 16_384
MAX_INPUT_BUDGET = 16 * 1024 * 1024
MAX_OUTPUT_BUDGET = 1024 * 1024
MAX_ROWS = 20_000
MAX_WINDOW = timedelta(hours=24)

LOG_CODES = frozenset({
    "HTTP_5XX", "DEPLOY_ERROR", "POOL_TIMEOUT", "DISK_FULL",
    "QUOTA_DENIED", "POLICY_DENIED", "UPSTREAM_TIMEOUT", "TASK_FAILED",
    "SCHEDULER_LOST", "RECOVERED", "HEALTHCHECK_OK",
})
METRIC_NAMES = frozenset({
    "error_rate", "connection_utilization", "filesystem_utilization",
    "queue_age_s", "scheduler_heartbeat_age_s", "upstream_error_rate",
})
DEPLOY_CODES = frozenset({"ROLLOUT_STARTED", "ROLLOUT_COMPLETE", "ROLLBACK_COMPLETE"})
FIELDS = {
    "logs": ("code", LOG_CODES),
    "metrics": ("name", METRIC_NAMES),
    "deploys": ("change", DEPLOY_CODES),
}
TS = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})", re.ASCII)
SERVICE = re.compile(r"svc-(?:0|[1-9][0-9]{0,3})", re.ASCII)


class CapsuleError(ValueError):
    """Operational errors safe to display without echoing input values."""


def timestamp(value: object) -> datetime:
    if not isinstance(value, str) or not TS.fullmatch(value):
        raise CapsuleError("timestamp must be ISO 8601 with an explicit offset")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise CapsuleError("invalid timestamp") from None


def iso(value: datetime) -> str:
    return value.isoformat(timespec="microseconds").replace("+00:00", "Z")


def canonical(data: object) -> bytes:
    return (json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def _unique_object(items: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in items:
        if key in result:
            raise CapsuleError("JSON contains duplicate keys")
        result[key] = value
    return result


def decode(raw: bytes) -> object:
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except (ValueError, RecursionError):
        raise CapsuleError("invalid UTF-8 JSON or duplicate keys") from None


def _value(name: str, value: object) -> float:
    if type(value) not in (int, float) or not 0 <= value <= 86_400:
        raise CapsuleError("invalid metric value")
    if not math.isfinite(value) or (
        (name.endswith("_rate") or name.endswith("_utilization")) and value > 1
    ):
        raise CapsuleError("invalid metric value")
    return round(float(value), 4) or 0.0


def project(source: str, row: int, data: object) -> dict | None:
    if not isinstance(data, dict):
        raise CapsuleError("expected a JSON object")
    clock = iso(timestamp(data.get("ts")))
    field, allowed = FIELDS[source]
    code = data.get(field)
    service = data.get("service")
    # Raw IDs, strings and free-form messages never pass this small schema.
    if not isinstance(code, str) or code not in allowed:
        return None
    if not isinstance(service, str) or not SERVICE.fullmatch(service):
        return None
    result = {
        "id": f"{source}:{row}",
        "source": source,
        "row": row,
        "ts": clock,
        "service": service,
        field: code,
    }
    if source == "metrics":
        result["value"] = _value(code, data.get("value"))
    return result


def _window(start: str, end: str) -> tuple[str, str]:
    since, until = timestamp(start), timestamp(end)
    if not timedelta(0) < until - since <= MAX_WINDOW:
        raise CapsuleError("capture window must be greater than zero and at most 24 hours")
    return iso(since), iso(until)


def capture(paths: dict[str, Path], start: str, end: str, *, max_rows: int = 5000,
            max_input_bytes: int = 4 * 1024 * 1024, max_evidence_bytes: int = 256 * 1024) -> dict:
    start, end = _window(start, end)
    if not paths or not paths.keys() <= FIELDS.keys():
        raise CapsuleError("at least one supported source is required")
    if not 1 <= max_rows <= MAX_ROWS or not 1 <= max_input_bytes <= MAX_INPUT_BUDGET:
        raise CapsuleError("input budget outside permitted range")
    if not 1 <= max_evidence_bytes <= MAX_OUTPUT_BUDGET:
        raise CapsuleError("evidence byte budget outside permitted range")
    evidence = []
    seen = used = skipped = evidence_bytes = 0
    for source in sorted(paths):
        path = paths[source]
        if not path.is_file():
            raise CapsuleError(f"{source} source must be a regular file")
        with path.open("rb") as stream:
            row = 0
            while raw := stream.readline(min(MAX_LINE, max_input_bytes - used) + 1):
                row += 1
                seen += 1
                used += len(raw)
                if seen > max_rows or used > max_input_bytes or len(raw) > MAX_LINE:
                    raise CapsuleError("capture budget exceeded; no partial capsule emitted")
                if not raw.strip():
                    skipped += 1
                    continue
                try:
                    entry = project(source, row, decode(raw))
                except CapsuleError as exc:
                    raise CapsuleError(f"{source}:{row}: {exc}") from None
                if entry is None or not start <= entry["ts"] < end:
                    skipped += 1
                    continue
                evidence_bytes += len(canonical(entry))
                if evidence_bytes > max_evidence_bytes:
                    raise CapsuleError("evidence budget exceeded; no partial capsule emitted")
                evidence.append(entry)
    evidence.sort(key=lambda event: (event["ts"], event["source"], event["row"]))
    capsule = {
        "schema": 1,
        "window": {"start": start, "end": end},
        "sources": sorted(paths),
        "counts": {"input_rows": seen, "input_bytes": used, "dropped": skipped,
                   "evidence_rows": len(evidence), "evidence_bytes": evidence_bytes},
        "evidence": evidence,
    }
    return {"capsule": capsule, "manifest": {"algorithm": "sha256",
            "digest": hashlib.sha256(canonical(capsule)).hexdigest()}}


def pack(data: dict, path: Path) -> None:
    """Publish a complete file, without overwriting prior evidence."""
    raw = canonical(data)
    if len(raw) > MAX_OUTPUT_BUDGET + MAX_ROWS + 4096:
        raise CapsuleError("capsule exceeds outer file limit")
    fd, name = tempfile.mkstemp(prefix=".capsule-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(raw)
        os.link(name, path)
    except FileExistsError:
        raise CapsuleError("output already exists; choose a new filename") from None
    finally:
        Path(name).unlink(missing_ok=True)


def load(path: Path) -> dict:
    if not path.is_file():
        raise CapsuleError("capsule must be a regular file")
    with path.open("rb") as stream:
        raw = stream.read(MAX_OUTPUT_BUDGET + MAX_ROWS + 4097)
    if len(raw) > MAX_OUTPUT_BUDGET + MAX_ROWS + 4096:
        raise CapsuleError("capsule exceeds outer file limit")
    data = decode(raw)
    if not isinstance(data, dict) or set(data) != {"capsule", "manifest"}:
        raise CapsuleError("invalid capsule envelope")
    p, manifest = data["capsule"], data["manifest"]
    if not isinstance(p, dict) or set(p) != {"schema", "window", "sources", "counts", "evidence"}:
        raise CapsuleError("invalid capsule body")
    if type(p["schema"]) is not int or p["schema"] != 1:
        raise CapsuleError("unsupported capsule schema")
    try:
        expected = {"algorithm": "sha256", "digest": hashlib.sha256(canonical(p)).hexdigest()}
    except (TypeError, ValueError, RecursionError):
        raise CapsuleError("invalid capsule content") from None
    if manifest != expected:
        raise CapsuleError("manifest checksum mismatch")
    window = p["window"]
    if not isinstance(window, dict) or set(window) != {"start", "end"}:
        raise CapsuleError("invalid capture window")
    start, end = _window(window["start"], window["end"])
    if window != {"start": start, "end": end}:
        raise CapsuleError("non-canonical capture window")
    sources, evidence, counts = p["sources"], p["evidence"], p["counts"]
    if (not isinstance(sources, list) or not sources or
        any(not isinstance(s, str) or s not in FIELDS for s in sources) or
        sources != sorted(set(sources)) or not isinstance(evidence, list) or len(evidence) > MAX_ROWS):
        raise CapsuleError("invalid evidence sources or rows")
    evidence_bytes = sum(len(canonical(row)) for row in evidence)
    count_keys = {"input_rows", "input_bytes", "dropped", "evidence_rows", "evidence_bytes"}
    if (not isinstance(counts, dict) or set(counts) != count_keys or
        any(type(v) is not int or v < 0 for v in counts.values()) or
        counts["input_rows"] > MAX_ROWS or counts["input_bytes"] > MAX_INPUT_BUDGET or
        counts["input_rows"] != counts["dropped"] + len(evidence) or
        counts["evidence_rows"] != len(evidence) or counts["evidence_bytes"] != evidence_bytes or
        evidence_bytes > MAX_OUTPUT_BUDGET):
        raise CapsuleError("invalid evidence counts")
    refs = set()
    previous = None
    for event in evidence:
        if not isinstance(event, dict):
            raise CapsuleError("invalid evidence row")
        source, row = event.get("source"), event.get("row")
        if (source not in sources or type(row) is not int or not 1 <= row <= counts["input_rows"] or
            canonical(event) != canonical(project(source, row, event)) or not start <= event["ts"] < end):
            raise CapsuleError("evidence row violates the output schema or window")
        key = (event["ts"], source, row)
        if (source, row) in refs or (previous is not None and key < previous):
            raise CapsuleError("evidence references are duplicated or out of order")
        refs.add((source, row))
        previous = key
    return p
