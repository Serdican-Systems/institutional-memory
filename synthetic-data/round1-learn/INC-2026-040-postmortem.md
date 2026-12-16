# Postmortem INC-2026-040 - Dependency confusion on internal Python package
Date: 2026-09-22 | Severity: Medium | Status: Closed | Author: Dana Brooks

## Summary
A public PyPI package named `corvid-shipping-utils` (same name as our internal package) with a higher
version number was published. Two developer laptops and one CI job pulled it because pip was configured
with `--extra-index-url`. Its setup.py posted environment variables to `https://hooks.attacker-relay.net/c`.
No production secrets were in those environments (verified).

## ATT&CK
T1195.001 (supply chain: dependencies), T1059.006 (python), T1041 (exfil over C2 channel).

## IOCs
- Package corvid-shipping-utils 99.0.1 on public PyPI; domain hooks.attacker-relay.net

## Remediation
- Switched to `--index-url` on the internal proxy only; reserved names on PyPI. (done)
- CI egress allowlist. (done)

## Lessons
Fixed cleanly; low recurrence risk. Distinct attacker, no infra overlap with other 2026 incidents.
