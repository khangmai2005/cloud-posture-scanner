# Cloud Posture Scanner

A read-only command line tool that checks an AWS account for common security
mistakes, ranks them by severity, and says how to fix each one.

## Try it without an AWS account

```
python -m venv .venv
.venv\Scripts\activate          # Windows (macOS/Linux: source .venv/bin/activate)
pip install -r requirements.txt
python -m scanner --demo
```

Demo mode builds a fake, misconfigured account in memory with
[moto](https://github.com/getmoto/moto) and scans it. Nothing touches real AWS.

## Checks

| ID | Severity | What it finds |
|---|---|---|
| S3-01 | High | Buckets without all four Block Public Access settings |
| IAM-01 | Critical | Root user without MFA |
| IAM-02 | High | Console users without MFA |
| IAM-03 | Medium | Active access keys older than 90 days |
| IAM-04 | High | Customer-managed policies allowing `*` on `*` |
| EC2-01 | High / Critical | SSH, RDP or database ports (or all ports) open to the internet |
| EC2-02 | Low | EBS encryption by default turned off |
| LOG-01 | High | No multi-region CloudTrail logging |

## Scan a real account

Only scan accounts you own or have permission to test. Use credentials with the
AWS-managed `SecurityAudit` policy, not root or admin keys.

```
python -m scanner --profile my-profile --region us-west-2
python -m scanner --format markdown --output report.md
```

Exit codes: `0` nothing serious, `1` a high or critical finding, `2` a check
could not run. That lets it fail a CI build.

## How it works

- `checks.py`: one function per check. Each takes a session and yields findings.
- `engine.py`: runs every check. One that errors is reported as "not checked",
  so missing permissions never look like a pass.
- `report.py`: text, JSON and Markdown output.
- `demo.py`: the simulated account.

Run the tests with `python -m pytest`.

## Limits

- EC2 checks cover one region per run.
- S3-01 looks at bucket settings only, so a bucket protected at the account level
  is still flagged. A finding means "not blocked", not "confirmed public".
- IAM-04 covers customer-managed policies, not inline or AWS-managed ones.
