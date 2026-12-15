"""Explain which local observations support a hypothesis, or abstain."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from .capsule import CapsuleError, SERVICE, timestamp

SYMPTOMS = {"HTTP_5XX", "TASK_FAILED"}
LABELS = {
    "deployment_regression", "postgres_saturation", "disk_pressure",
    "access_policy_denial", "upstream_failure", "scheduler_failure",
    "healthy", "unknown",
}


@dataclass(frozen=True)
class Rule:
    label: str
    signal: str
    metric: str | None = None
    threshold: float = 0.0


RULES = (
    Rule("postgres_saturation", "POOL_TIMEOUT", "connection_utilization", .90),
    Rule("disk_pressure", "DISK_FULL", "filesystem_utilization", .92),
    Rule("disk_pressure", "QUOTA_DENIED", "filesystem_utilization", .92),
    Rule("access_policy_denial", "POLICY_DENIED"),
    Rule("upstream_failure", "UPSTREAM_TIMEOUT", "upstream_error_rate", .10),
    Rule("scheduler_failure", "SCHEDULER_LOST", "scheduler_heartbeat_age_s", 90),
    Rule("deployment_regression", "DEPLOY_ERROR"),
)
CHECK = {
    "postgres_saturation": "Inspect connection-pool demand and database wait metrics.",
    "disk_pressure": "Compare free capacity, configured quota, and recent write volume.",
    "access_policy_denial": "Compare the denied operation with the approved access policy.",
    "upstream_failure": "Check dependency status and compare timeout timing.",
    "scheduler_failure": "Inspect scheduler health and queue backlog.",
    "deployment_regression": "Review rollout health against the last known good release.",
}


def replay(body: dict, service: str, mode: str = "evidence") -> dict:
    if not SERVICE.fullmatch(service):
        raise CapsuleError("target must be a synthetic svc-N alias")
    if mode not in {"baseline", "evidence"}:
        raise CapsuleError("invalid replay mode")
    rows = [row for row in body["evidence"] if row["service"] == service]
    symptom = next((row for row in rows if row.get("code") in SYMPTOMS), None)

    def result(label: str, facts: list[dict], reason: str) -> dict:
        return {
            "mode": mode, "service": service, "hypothesis": label, "reason": reason,
            "evidence_ids": [row["id"] for row in facts],
            "next_check": CHECK.get(label),
            "needs_operator": label != "healthy",
            "automatic_action": False,
        }

    if symptom is None:
        healthy = [r for r in rows if r.get("code") == "HEALTHCHECK_OK"]
        normal = [r for r in rows if r.get("name") == "error_rate" and r["value"] <= .01]
        warning = [r for r in rows if r.get("code") in {rule.signal for rule in RULES}]
        if healthy and normal and not warning:
            return result("healthy", [healthy[-1], normal[-1]], "health_signals_agree")
        return result("unknown", (healthy + normal + warning)[:4], "insufficient_health_evidence")

    onset = timestamp(symptom["ts"])
    causal_window = [r for r in rows if onset - timedelta(minutes=10) <= timestamp(r["ts"]) <= onset]
    changes = [r for r in causal_window if r.get("change") == "ROLLOUT_COMPLETE"]
    if mode == "baseline":
        if changes:
            return result("deployment_regression", [symptom, changes[-1]], "recent_rollout_heuristic")
        for rule in RULES:
            signal = next((r for r in causal_window if r.get("code") == rule.signal), None)
            if signal is not None:
                return result(rule.label, [symptom, signal], "single_log_heuristic")
        return result("unknown", [symptom], "no_matching_signal")

    candidates: dict[str, list[dict]] = {}
    for rule in RULES:
        signals = [r for r in causal_window if r.get("code") == rule.signal]
        if not signals:
            continue
        if rule.metric:
            points = [r for r in causal_window if r.get("name") == rule.metric]
            distinct = {r["ts"]: r for r in points if r["value"] >= rule.threshold}
            # A healthy later sample supersedes earlier high points.
            if len(distinct) >= 2 and points and points[-1]["value"] >= rule.threshold:
                candidates[rule.label] = [signals[-1], *list(distinct.values())[-2:]]
        elif rule.label == "deployment_regression":
            if changes and changes[-1]["ts"] <= signals[-1]["ts"] and not any(
                r.get("change") == "ROLLBACK_COMPLETE" and r["ts"] >= changes[-1]["ts"]
                for r in causal_window
            ):
                candidates[rule.label] = [changes[-1], signals[-1]]
        else:
            # Access denial needs repeated independent observations, not a single log.
            repeats = {r["ts"]: r for r in signals}
            if len(repeats) >= 2:
                candidates[rule.label] = list(repeats.values())[-2:]
    if len(candidates) == 1:
        label, facts = next(iter(candidates.items()))
        return result(label, [symptom, *facts], "corroborating_signals")
    if candidates:
        return result("unknown", [symptom, *(facts[0] for facts in candidates.values())],
                      "conflicting_hypotheses")
    return result("unknown", [symptom], "missing_corroboration")
