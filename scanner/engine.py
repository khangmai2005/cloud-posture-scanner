"""Runs the checks and keeps one failure from stopping the scan."""
from botocore.exceptions import BotoCoreError, ClientError

from .checks import ALL_CHECKS
from .models import sort_findings


def run_scan(session, checks=ALL_CHECKS):
    """Return (findings, errors). An errored check is never counted as a pass."""
    findings, errors = [], []
    for check in checks:
        try:
            findings.extend(check(session))
        except (ClientError, BotoCoreError) as err:
            errors.append({"check": check.__name__, "error": str(err)})
    return sort_findings(findings), errors
