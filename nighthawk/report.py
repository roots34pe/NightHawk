from __future__ import annotations

from pathlib import Path

from nighthawk.engine import load_case


def build_report(case_dir: str | Path) -> str:
    _, data = load_case(case_dir)
    lines = [
        f"# NIGHTHAWK report: {data['case_id']}",
        "",
        f"- Target: {data['target']}",
        f"- Status: {data['status']}",
        f"- Created: {data['created_at']}",
        f"- Updated: {data['updated_at']}",
        "",
        "## Task progress",
        "",
        "| ID | Phase | Status | Task |",
        "|---|---|---|---|",
    ]
    for task in data["tasks"]:
        title = task["title"].replace("|", "\\|")
        lines.append(f"| {task['id']} | {task['phase']} | {task['status']} | {title} |")
    lines.extend(["", "## Structured observations", ""])
    for kind in ("finding", "fact", "hypothesis", "assumption"):
        items = [item for item in data["memory"] if item["kind"] == kind]
        if not items:
            continue
        lines.append(f"### {kind.title()}")
        lines.append("")
        for item in items:
            evidence = ", ".join(item["evidence_ids"]) or "no evidence linked"
            lines.append(
                f"- **{item['confidence'].upper()}** {item['text']} "
                f"(source: {item['source']}; evidence: {evidence})"
            )
        lines.append("")
    candidates = data.get("candidates", [])
    lines.extend(["", "## Candidate triage", ""])
    if not candidates:
        lines.append("No candidates registered.")
    else:
        lines.extend([
            "| ID | Title | Service | Version match | Authentication | Status | Failures |",
            "|---|---|---|---|---|---|---:|",
        ])
        for candidate in candidates:
            title = candidate["title"].replace("|", "\\|")
            lines.append(
                f"| {candidate['id']} | {title} | {candidate['service']} | "
                f"{candidate['match_quality']} | {candidate['authentication']} | "
                f"{candidate['status']} | {candidate['failures']} |"
            )
            for attempt in candidate.get("attempts", []):
                reason = attempt["reason"].replace("|", "\\|")
                lines.append(
                    f"  - {attempt['recorded_at']}: {attempt['outcome']} — {reason}"
                )
    decisions = data.get("manual_decisions", [])
    lines.extend(["", "## Manual exploit / privilege-escalation decisions", ""])
    if not decisions:
        lines.append("No manual decisions recorded.")
    else:
        lines.extend([
            "| ID | Stage | Decision | Candidate | Evidence | Operator | Time | Record hash |",
            "|---|---|---|---|---|---|---|---|",
        ])
        for item in decisions:
            evidence_ids = ", ".join(item.get("evidence_ids", []))
            lines.append(
                f"| {item['id']} | {item['stage']} | {item['decision']} | "
                f"{item.get('candidate_id') or '—'} | {evidence_ids} | "
                f"{item['operator']} | {item['created_at']} | {item['record_hash'][:16]} |"
            )
            reason = item.get("reason", "").replace("|", "\\|")
            lines.append(f"  - {reason}")
    lines.extend(["", "## Action history", ""])
    for action in data["actions"]:
        lines.append(
            f"- {action['id']}: {action['tool']} — {action['status']} "
            f"({action['fingerprint'][:12]}) {action['result_summary']}"
        )
    lines.extend(["", "## Evidence", "", "| ID | File | SHA-256 | Size |", "|---|---|---|---:|"])
    for item in data["evidence"]:
        lines.append(
            f"| {item['id']} | {item['path']} | {item['sha256']} | {item['size_bytes']} bytes |"
        )
    lines.extend([
        "",
        "## Limitations",
        "",
        "This report reflects only the structured case data recorded in NIGHTHAWK. "
        "It is not an independent confirmation of authorization, exploitability, or completeness.",
        "",
    ])
    return "\n".join(lines)


def write_report(case_dir: str | Path, output: str | Path | None = None) -> Path:
    case_path = Path(case_dir).expanduser().resolve()
    destination = Path(output).expanduser().resolve() if output else case_path / "report.md"
    if destination != case_path / "report.md" and case_path not in destination.parents:
        raise ValueError("Report output must remain inside the case directory.")
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(build_report(case_path), encoding="utf-8")
    return destination
