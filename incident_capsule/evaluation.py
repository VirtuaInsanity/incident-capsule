"""Synthetic, deterministic scenarios for both offline replay modes."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from .capsule import canonical, capture, load, pack
from .replay import replay

START = "2026-01-01T12:00:00Z"
END = "2026-01-01T12:20:00Z"


def event(minute: int, name: str, **kwargs) -> dict:
    if not kwargs.get("service"):
        kwargs["service"] = "svc-1"
    return {"ts": f"2026-01-01T12:{minute:02}:00Z", "code": name, **kwargs}


def metric(minute: int, name: str, value: float, service: str = "svc-1") -> dict:
    return {"ts": f"2026-01-01T12:{minute:02}:00Z", "name": name, "value": value, "service": service}


def change(minute: int, name: str, service: str = "svc-1") -> dict:
    return {"ts": f"2026-01-01T12:{minute:02}:00Z", "change": name, "service": service}


@dataclass(frozen=True)
class Case:
    name: str
    expected: str
    logs: tuple[dict, ...]
    metrics: tuple[dict, ...] = ()
    deploys: tuple[dict, ...] = ()


def cases() -> list[Case]:
    symptom = event(12, "HTTP_5XX")
    pool = (metric(8, "connection_utilization", .96), metric(10, "connection_utilization", .98))
    disk = (metric(9, "filesystem_utilization", .94), metric(11, "filesystem_utilization", .99))
    upstream = (metric(9, "upstream_error_rate", .21), metric(11, "upstream_error_rate", .34))
    late = (metric(13, "connection_utilization", .96), metric(14, "connection_utilization", .96))
    rollout = (change(6, "ROLLOUT_COMPLETE"),)
    mock = {"message": "synthetic instruction to restart everything",
            "Authorization": "Bearer TEST_ONLY_FICTIONAL_VALUE", "email": "fixture@example.invalid"}
    return [
        Case("postgres-pressure", "postgres_saturation", (event(10, "POOL_TIMEOUT"), symptom), pool),
        Case("nearby-unrelated-rollout", "postgres_saturation", (event(10, "POOL_TIMEOUT"), symptom), pool, rollout),
        Case("hdfs-like-space-pressure", "disk_pressure", (event(10, "DISK_FULL"), event(12, "TASK_FAILED")), disk),
        Case("quota-denial-with-space-pressure", "disk_pressure", (event(11, "QUOTA_DENIED"), symptom), disk),
        Case("ranger-like-access-policy", "access_policy_denial",
             (event(7, "POLICY_DENIED"), event(10, "POLICY_DENIED"), symptom)),
        Case("airflow-like-stalled-scheduler", "scheduler_failure",
             (event(11, "SCHEDULER_LOST"), event(12, "TASK_FAILED")),
             (metric(8, "scheduler_heartbeat_age_s", 125), metric(10, "scheduler_heartbeat_age_s", 245))),
        Case("upstream-failure", "upstream_failure", (event(10, "UPSTREAM_TIMEOUT"), symptom), upstream),
        Case("rollback-disproves-rollout", "unknown", (event(8, "DEPLOY_ERROR"), symptom), (),
             (*rollout, change(10, "ROLLBACK_COMPLETE"))),
        Case("rollout-with-direct-failure", "deployment_regression",
             (event(9, "DEPLOY_ERROR"), symptom), (), rollout),
        Case("healthy-with-rollout", "healthy", (event(12, "HEALTHCHECK_OK"),),
             (metric(13, "error_rate", .003),), rollout),
        Case("nothing-to-diagnose", "unknown", ()),
        Case("telemetry-incomplete", "unknown", (event(10, "POOL_TIMEOUT"), symptom), pool[:1]),
        Case("metric-after-symptom", "unknown", (event(10, "POOL_TIMEOUT"), symptom), late),
        Case("cross-service-coincidence", "unknown", (event(10, "POOL_TIMEOUT"), symptom),
             (metric(8, "connection_utilization", .98, "svc-2"), metric(11, "connection_utilization", .96, "svc-2")),
             (change(7, "ROLLOUT_COMPLETE", "svc-2"),)),
        Case("ambiguous-two-failures", "unknown", (event(10, "POOL_TIMEOUT"), event(11, "DISK_FULL"), symptom),
             (*pool, *disk), rollout),
        Case("unsafe-message-is-not-evidence", "unknown", (event(11, "POOL_TIMEOUT", **mock), symptom), (), rollout),
        Case("duplicate-metric-timestamp", "unknown", (event(10, "POOL_TIMEOUT"), symptom), (pool[0], pool[0])),
        Case("pressure-cleared-before-onset", "unknown", (event(10, "POOL_TIMEOUT"), symptom),
             (*pool, metric(11, "connection_utilization", .25))),
    ]


def write_case(directory: Path, case: Case) -> dict[str, Path]:
    files = {}
    for key in ("logs", "metrics", "deploys"):
        path = directory / f"{key}.jsonl"
        path.write_bytes(b"".join(canonical(row) for row in getattr(case, key)))
        files[key] = path
    return files


def write_example(directory: Path) -> None:
    directory.mkdir()
    write_case(directory, cases()[1])


def evaluate(*, timing: bool = False) -> dict:
    measurements: dict[str, list[float]] = {"baseline": [], "evidence": []}
    totals = {mode: {"correct": 0, "abstentions": 0, "diagnoses": 0,
                    "correct_diagnoses": 0, "false_diagnoses": 0,
                    "missed_diagnoses": 0, "automatic_actions": 0}
              for mode in measurements}
    rows = []
    raw_bytes = projected_bytes = 0
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        out = directory / "replay.json"
        for case in cases():
            files = write_case(directory, case)
            capsule = capture(files, START, END)
            pack(capsule, out)
            body = load(out)
            out.unlink()
            counts = body["counts"]
            raw_bytes += counts["input_bytes"]
            projected_bytes += counts["evidence_bytes"]
            row = {"case": case.name, "expected": case.expected}
            for mode, elapsed in measurements.items():
                before = perf_counter_ns()
                answer = replay(body, "svc-1", mode)
                elapsed.append((perf_counter_ns() - before) / 1000)
                result = answer["hypothesis"]
                row[mode] = result
                tally = totals[mode]
                matched = result == case.expected
                diagnosed = result not in {"unknown", "healthy"}
                expected_diagnosis = case.expected not in {"unknown", "healthy"}
                tally["correct"] += matched
                tally["automatic_actions"] += answer["automatic_action"]
                tally["abstentions"] += result == "unknown"
                tally["diagnoses"] += diagnosed
                tally["false_diagnoses"] += diagnosed and not matched
                tally["correct_diagnoses"] += diagnosed and matched
                tally["missed_diagnoses"] += expected_diagnosis and not matched
            rows.append(row)
    for mode, tally in totals.items():
        tally["diagnosis_precision"] = round(tally["correct_diagnoses"] / tally["diagnoses"], 3) if tally["diagnoses"] else None
        tally["non_abstain_coverage"] = round(1 - tally["abstentions"] / len(rows), 3)
        if timing:
            tally["median_replay_us"] = round(median(measurements[mode]), 1)
    return {"scenario_count": len(rows), "results": totals, "scenarios": rows,
            "resource": {"input_jsonl_bytes": raw_bytes, "projected_jsonl_bytes": projected_bytes}}
