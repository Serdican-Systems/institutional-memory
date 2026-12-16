# Postmortem INC-2026-021 - Leaked AWS key -> cryptomining in an unused region
Date: 2026-06-17 | Severity: High | Status: Closed | Author: Lin Zhou

## Summary
An IAM access key for `svc-reporting` (key ID AKIACORVIDSVCREPT001) was committed to a public
GitHub repo by a contractor. Within 40 minutes it was used from 198.51.100.61 (AS9009 M247) to call
`GetCallerIdentity`, `DescribeRegions`, then `RunInstances` for 12 x c5.4xlarge in **sa-east-1**,
a region Corvid never uses. Mining ran for 3 days (USD 18,400) before a billing alarm fired.

## ATT&CK
T1552.001 (credentials in files), T1078.004 (valid cloud accounts), T1580 (cloud infra discovery),
T1535 (unused/unsupported cloud regions), T1496 (resource hijacking).

## IOCs
- Key ID AKIACORVIDSVCREPT001 (deactivated)
- IP 198.51.100.61 (AS9009 M247)
- Pattern: GetCallerIdentity -> DescribeRegions -> RunInstances (large compute) in a never-used region

## Root cause
- Long-lived IAM user keys; no secret scanning on repos.
- No guardrail against unused regions.

## Remediation
- Key deactivated & deleted; instances terminated. (done)
- SCP `p-regionlock` attached to OU `Workloads` - deny outside us-east-1/eu-west-1. (done)
  NOTE: the SCP is attached at the OU level; accounts moved out of `Workloads` lose it.
- GitHub secret scanning + push protection on all org repos. (done)
- Migrate remaining IAM-user keys (incl. `ci-deploy`) to OIDC/roles. (OPEN - backlog)
- Alert on API calls from never-seen ASNs for IAM users. (OPEN - backlog)

## Lessons
The attacker toolkit is fully automated: from key leak to mining in under an hour.
Any remaining long-lived key is a ticking clock. M247 VPS ranges keep showing up.
