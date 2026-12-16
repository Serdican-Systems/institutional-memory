# Postmortem INC-2026-014 - MFA fatigue -> mailbox takeover -> vendor payment fraud attempt
Date: 2026-04-08 | Severity: High | Status: Closed | Author: Marco Ferri

## Summary
Attacker phished the password of **m.chen** (Finance AP clerk) via a fake "DocuSign invoice"
email linking to lookalike domain `corvidfrieght-sso.com`. They then sent **23 Okta Verify push
requests in 11 minutes** at 01:50 UTC; m.chen accepted one at 02:01 UTC to make them stop.

Attacker logged in from 198.51.100.14 (ASN AS9009 M247, a VPS provider - never seen for Corvid staff).
Within 9 minutes they created an Outlook inbox rule:
- name: `..` (two dots, designed to look empty)
- condition: subject or body contains `invoice`, `payment`, `remittance`, `bank`
- actions: forward to `accounts-payable@corvid-freight-invoices.com`, mark as read, move to `RSS Feeds`

They then emailed 9 vendors from m.chen's mailbox announcing "new banking details" for Corvid.
A vendor called Priya Raman to double-check, which triggered detection 31 hours later.

## ATT&CK
T1566.002 (spearphishing link), T1621 (MFA request generation), T1078 (valid accounts),
T1114.003 (email forwarding rule), T1564.008 (hide artifacts: email hiding rules), T1534 (internal spearphishing / BEC).

## IOCs
- Domains: corvidfrieght-sso.com, corvid-freight-invoices.com
- IP: 198.51.100.14 (AS9009 M247)
- Inbox rule name `..`, target folder `RSS Feeds`

## Root cause
- Push MFA without number matching -> MFA fatigue.
- No alert on bursts of MFA denies.
- No alert on inbox rules forwarding externally.

## Remediation
- Revoked sessions, reset password, removed rule, blocked domains + IP. (done)
- Enforced number matching for Finance and Exec groups. (done - NOT company-wide)
- Added m.chen + Finance AP to "Finance-Protected" (blocks external-forward rules). (done)
- Detection: >=5 MFA denies in 10 min for one user -> alert. (done)
- Vendor banking-change callbacks mandatory. (done, process)

## Lessons
Finance is the target. Attackers go for the payment flow, not the data. Whoever is NOT in the
protected groups is the soft spot.
