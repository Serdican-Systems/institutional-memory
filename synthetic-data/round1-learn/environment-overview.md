# Corvid Freight - Security Environment Overview (SOC wiki, rev. 2026-10-01)

Corvid Freight is a 1,400-person logistics company (EU + US). SOC: 4 analysts, 24/7 via MDR partner.

## Identity
- Okta is the IdP for everything. MFA: Okta Verify push. Since INC-2026-014 (April),
  **number matching** is enforced for the Finance and Exec groups only (rollout to all staff "planned Q1 2027").
- Microsoft 365 for mail. External auto-forwarding is blocked by transport rule, BUT inbox rules that
  *forward to external* are only blocked for mailboxes in the "Finance-Protected" policy.
- Corporate VPN egress range: 192.0.2.0/28. Logins from here are normal.

## Cloud (AWS Organizations)
- Accounts: `corvid-prod`, `corvid-data`, `build-prod` (CI/CD), sandbox accounts.
- OUs: `Workloads` (corvid-prod, corvid-data, build-prod), `Sandbox`.
- SCP `p-regionlock` attached to OU `Workloads`: denies all actions outside us-east-1 and eu-west-1.
- CI/CD deploys use IAM user `ci-deploy` in `build-prod` (long-lived key; migration to OIDC is on the backlog).

## Build infrastructure
- Jenkins controller `jenkins-01` (behind VPN since INC-2026-033).
- Build agents `build-agent-01..06`, launched from AMI `jenkins-agent-hardened-2026.08`.

## Crown jewels
- Payments / vendor banking details (Finance AP team; process owner: Priya Raman, AP Manager).
- Customer shipment data in `corvid-data` (owner: Data Platform, Tomasz Wilk).
- Build pipeline (owner: Platform Eng, lead Dana Brooks).

## People
- CISO: Helena Duarte. SOC lead: Marco Ferri. IT Identity: Sam Okafor. Cloud Sec: Lin Zhou.

## Approved recurring activity (do not escalate)
- Quarterly external penetration tests by Bastion Security, announced in the change calendar,
  scope is always stated per engagement.
- Nightly vulnerability scans from 10.20.0.5 (internal Nessus).
