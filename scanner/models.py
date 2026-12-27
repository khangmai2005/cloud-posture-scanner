"""The data every check returns."""
from dataclasses import asdict, dataclass

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


@dataclass(frozen=True)
class Finding:
    check_id: str
    severity: str
    resource: str
    issue: str
    fix: str

    def to_dict(self):
        return asdict(self)


def sort_findings(findings):
    """Most severe first, then grouped by check and resource."""
    return sorted(
        findings,
        key=lambda f: (SEVERITIES.index(f.severity), f.check_id, f.resource),
    )
