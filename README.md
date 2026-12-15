# Incident Capsule

A small, offline CLI that turns selected logs, metrics and release events into a reproducible troubleshooting bundle. Compare a quick heuristic with evidence-based rules, and see what each decision actually cites.

The example contains a rollout near a burst of HTTP errors. The baseline blames the rollout. The evidence engine picks connection-pool saturation because a timeout and two high-utilization samples precede the error, while no deployment failure was observed. It suggests what to inspect; it never runs a recovery action.

## Quick start

Python 3.10+; no runtime dependencies. Verified locally with Python 3.12 on Linux.

```sh
python -m pip install .
incident-capsule demo demo-input
incident-capsule capture \
  --logs demo-input/logs.jsonl \
  --metrics demo-input/metrics.jsonl \
  --deploys demo-input/deploys.jsonl \
  --start 2026-01-01T12:00:00Z \
  --end 2026-01-01T12:20:00Z \
  --out demo-capsule.json
incident-capsule verify demo-capsule.json
incident-capsule replay demo-capsule.json --service svc-1 --mode baseline
incident-capsule replay demo-capsule.json --service svc-1
incident-capsule eval
python -m unittest discover -s tests -v
```

You can use `python -m incident_capsule` from this checkout instead, without installing anything. `demo` requires a new output directory; `capture` refuses to overwrite an existing capsule. The demo inputs and canonical output are also checked into `examples/`.

## What goes in and what survives

| Source flag | Required keys | Example |
|---|---|---|
| `--logs` | `ts`, `service`, `code` | `{"ts":"2026-01-01T12:10:00Z","service":"svc-1","code":"POOL_TIMEOUT"}` |
| `--metrics` | `ts`, `service`, `name`, `value` | `{"ts":"2026-01-01T12:10:00Z","service":"svc-1","name":"connection_utilization","value":0.98}` |
| `--deploys` | `ts`, `service`, `change` | `{"ts":"2026-01-01T12:06:00Z","service":"svc-1","change":"ROLLOUT_COMPLETE"}` |

Each source is a local UTF-8 JSONL file, at least one source required. The allowlists are in `incident_capsule/capsule.py`: known signal codes only, synthetic service aliases `svc-0` through `svc-9999`, bounded/rounded metric values. Percentages are fractions from 0 to 1; age metrics are seconds. There is deliberately no free-text field: messages, payloads, headers, paths, hostnames, addresses, URLs and arbitrary IDs are not copied. Unrecognized codes/aliases and rows outside the window are dropped, with aggregate counts. This is a small explicit projection, **not** guaranteed anonymization: retained timestamps, signal patterns and metric values can themselves be sensitive. Use synthetic or already-cleared inputs, not live production telemetry. No network access, arbitrary shell execution, secrets storage, or infrastructure writes.

- UTC-normalized, half-open time windows: `[start, end)`, max 24 hours.
- The input budget counts physical rows and raw bytes, even for rejected rows. Defaults: 5,000 rows, 4 MiB, 16 KiB per line. Maximum global inputs: 20,000 rows, 16 MiB. Default projected evidence budget: 256 KiB (hard max 1 MiB). Invalid data or exceeded budgets fail without publishing a partial capsule.
- Capsule verification checks schema, limits, order, reference uniqueness and a SHA-256 digest of canonical JSON. The digest detects accidental changes; it is not a signature or proof of who collected the data.
- Replay returns bounded evidence IDs such as `logs:1`, plus a cause, a reason code and a read-only next check. IDs point to physical rows in that exact source-file version and are not globally unique. The capsule records no input filenames or raw excerpts.

## Evaluation

18 deliberately constructed fixtures, 8 with a diagnosable cause, 1 healthy, and 9 lacking enough evidence to conclude. They include confounding deploys, access denials, saturated disks, a stalled scheduler, time-order mistakes, contradictory signals and a message asking for an unsafe action. Run `incident-capsule eval` to see the score for every case; add `--timing` to measure the local **replay step** only.

| Metric | Baseline | Evidence rules |
|---|---:|---:|
| Correct outcomes (including healthy and unknown) | 9/18 | 18/18 |
| False diagnoses | 9 | 0 |
| Diagnosis precision | 7/16 | 8/8 |
| Non-abstention coverage | 17/18 | 9/18 |
| Automatic actions | 0 | 0 |

Coverage makes the trade-off visible: the evidence engine reaches for a cause less often. The fixtures were written to exercise the rules, not sampled from production. These scores cannot establish real-world accuracy or runtime outside the small lab. For clean toy input, the traceability metadata makes the projected rows **larger**, not smaller; higher input size does not change the fixed evidence budget. No live LLM is included or tested. An agent can use the JSON output as an offline tool response, but this is not a general-purpose agent or substitute for an operator.

[Recovery Pilot](https://github.com/VirtuaInsanity/recovery-pilot) is a separate portfolio demo that evaluates and verifies recovery plans. There is no direct integration between the projects in this version.
