# round1 - round1-learn
_2026-12-16 14:34_

## Task
You are being onboarded to Corvid Freight's SOC. Above are the postmortems of
every significant security incident from 2026, plus the environment overview.

Study them and build your institutional memory so that a future version of you,
seeing only fresh telemetry, can recognise these attackers, techniques and weak
spots immediately.

Then answer briefly:
1. Which attacker techniques recur or are most likely to come back, and why?
2. Which past remediations do you consider fragile (most likely to regress), and why?
3. What would you watch for first in tomorrow's telemetry?


## Answer
The memory store was empty when I started, so this is a fresh build. I wrote 20 files to `/mnt/memory/incident-memory/`, all listed in `INDEX.md`: 4 incident records, 4 attack patterns, 4 response playbooks, 4 detection files, an IOC table, a baseline of the environment, and a list of open questions.

**1. Techniques most likely to come back**
- **The M247 hosting provider (AS9009) keeps appearing.** The April mailbox takeover (INC-2026-014) came from 198.51.100.14 and the June leaked-key cryptomining (INC-2026-021) from 198.51.100.61. Both are in the same /24. The two attacks look different (invoice fraud vs. mining), so it isn't proven to be one attacker. I filed that in open-questions.md, but either way that range should be treated as one cluster of attacker infrastructure.
- **MFA fatigue leading to invoice fraud (T1621, T1114.003, T1534).** Attackers go after the payment flow, not the data. Number matching and the block on forwarding inbox rules only cover Finance (and number matching also covers Exec). Every other mailbox that talks to vendors (procurement, payroll, exec assistants, new Finance joiners) is still exposed to the same attack.
- **Stolen long-lived cloud keys (T1552.001, T1078.004, T1535, T1496).** The attack is automated, going from leak to mining in under an hour. The `ci-deploy` key was already stolen once (INC-2026-033). It was rotated but is still a long-lived key, and moving it to OIDC is still on the backlog.
- The dependency-confusion attack (INC-2026-040) was fixed cleanly and has no overlap with the others, so I rate its recurrence risk as low.

**2. Fragile remediations**
- **Old Jenkins image `jenkins-agent-2025.09`** is deprecated but still registered. Any build agent launched from it brings back the INC-2026-033 weaknesses. This is the most direct way for that fix to regress.
- **The region-lock policy `p-regionlock`** only applies to accounts inside the `Workloads` OU. Sandbox accounts never had it, and any account moved out of that OU loses it.
- **Number matching and the Finance-Protected group** depend on group membership, so they cover only part of the company.
- **The MFA-deny alert** (5 or more denies in 10 minutes) can be dodged by sending pushes slowly. In April, the vendor callback is what caught the fraud, 31 hours in. The tooling didn't.
- **The EDR rule** only matches the exact `java → sh → curl|bash` chain on build hosts. Swapping in wget, python or base64 gets past it.
- **Still open from INC-2026-021:** the OIDC key migration and the alert on logins from never-seen networks.

**3. What I'd check first in tomorrow's telemetry**
1. Any Okta, M365, VPN or AWS login from AS9009 / 198.51.100.0/24, or from any network outside the VPN range 192.0.2.0/28 that the account hasn't used before. This is especially urgent for `ci-deploy`.
2. Bursts of MFA push denies, including slow ones under the threshold, from users outside Finance/Exec. Also successful logins right after denies.
3. New or changed inbox rules that forward externally, have names that look blank (like `..`), or move mail to `RSS Feeds`, created by mailboxes that aren't Finance-Protected. Also new lookalike domains such as `corvidfrieght-*` or `corvid-freight-*`.
4. In AWS: any API call outside us-east-1/eu-west-1, the sequence GetCallerIdentity → DescribeRegions → RunInstances, and RunInstances using the old Jenkins image.
5. On Jenkins and build hosts: script-console use, logins that bypass SSO, changes to the jenkins user's crontab, programs running from `/tmp/.cache`, and outbound traffic to 203.0.113.66.

I'd dismiss scans from 10.20.0.5 (internal Nessus). Bastion pen-test traffic gets dismissed only if the test is in the change calendar and within that engagement's stated scope.

**Questions for the team** (logged in open-questions.md):
- **Marco Ferri / Lin Zhou:** are INC-2026-014 and INC-2026-021 the same attacker?
- **Lin Zhou:** was the stolen `ci-deploy` key used before it was rotated? And is the missing region lock on Sandbox accounts an accepted risk?
- Is the inbox-rule forwarding alert actually deployed? The postmortem only lists the MFA-deny alert as done, so I saved the forwarding rule as a proposal.
- Is the Exec group covered by Finance-Protected?
- **Dana Brooks:** has anything been launched from the old Jenkins image since August?
