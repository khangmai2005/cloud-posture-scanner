"""Turns scan results into text, JSON or Markdown."""
import json
from collections import Counter

from .models import SEVERITIES


def _summary(findings):
    counts = Counter(f.severity for f in findings)
    return ", ".join(f"{counts[s]} {s.lower()}" for s in SEVERITIES)


def to_text(findings, errors):
    lines = [f"{len(findings)} findings ({_summary(findings)})", ""]
    for f in findings:
        lines += [f"[{f.severity}] {f.check_id} {f.resource}",
                  f"    {f.issue}", f"    Fix: {f.fix}", ""]
    for e in errors:
        lines.append(f"[NOT CHECKED] {e['check']}: {e['error']}")
    return "\n".join(lines).rstrip()


def to_json(findings, errors):
    return json.dumps(
        {"findings": [f.to_dict() for f in findings], "errors": errors}, indent=2)


def to_markdown(findings, errors):
    lines = ["# AWS security scan", "", f"**{len(findings)} findings:** {_summary(findings)}",
             "", "| Severity | Check | Resource | Issue | Fix |", "|---|---|---|---|---|"]
    lines += [f"| {f.severity} | {f.check_id} | `{f.resource}` | {f.issue} | {f.fix} |"
              for f in findings]
    if errors:
        lines += ["", "## Not checked", ""]
        lines += [f"- `{e['check']}`: {e['error']}" for e in errors]
    return "\n".join(lines)


FORMATS = {"text": to_text, "json": to_json, "markdown": to_markdown}
