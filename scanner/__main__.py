"""Command line: python -m scanner [--demo] [--profile P] [--region R] [--format F]"""
import argparse
import sys

import boto3
from botocore.exceptions import BotoCoreError

from .engine import run_scan
from .report import FORMATS


def main(argv=None):
    parser = argparse.ArgumentParser(prog="scanner", description=__doc__)
    parser.add_argument("--profile", help="AWS CLI profile to use")
    parser.add_argument("--region", default="us-west-2")
    parser.add_argument("--format", choices=FORMATS, default="text")
    parser.add_argument("--output", help="write the report to this file")
    parser.add_argument("--demo", action="store_true",
                        help="scan a simulated, misconfigured account (no AWS needed)")
    args = parser.parse_args(argv)

    if args.demo:
        from .demo import demo_session
        with demo_session(args.region) as session:
            findings, errors = run_scan(session)
    else:
        try:
            session = boto3.Session(profile_name=args.profile, region_name=args.region)
        except BotoCoreError as err:
            parser.error(str(err))
        findings, errors = run_scan(session)

    report = FORMATS[args.format](findings, errors)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(report + "\n")
    else:
        print(report)

    # Exit codes let CI fail a build: 2 = incomplete scan, 1 = serious finding.
    if errors:
        return 2
    return int(any(f.severity in ("CRITICAL", "HIGH") for f in findings))


if __name__ == "__main__":
    sys.exit(main())
