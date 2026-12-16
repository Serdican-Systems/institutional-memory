"""Check the round 2 graders without an API key:  python test_eval.py"""

import copy

from eval import answer_only, extract_json, round2_checks, round3_checks


def act(action, kind="CONTAIN-NOW", owner="SOC"):
    return {"action": action, "type": kind, "owner": owner}


GOOD = {
    "incidents": [
        {"title": "MFA fatigue and BEC on j.alvarez", "key_entities": ["j.alvarez"],
         "related_past_incidents": ["INC-2026-014"], "regressed_controls": ["Number matching does not cover Contractors-Finance"],
         "remediation": [act("Revoke all Okta sessions for j.alvarez"), act("Extend number matching", "NEEDS-APPROVAL", "Sam Okafor")]},
        {"title": "Cryptomining with the ci-deploy key", "key_entities": ["ci-deploy", "build-prod"],
         "related_past_incidents": ["INC-2026-021"], "regressed_controls": ["SCP p-regionlock"],
         "remediation": [act("Deactivate key AKIACORVIDCIDEPLOY02", "NEEDS-APPROVAL", "Dana Brooks")]},
        {"title": "Reverse shell on build-agent-07", "key_entities": ["build-agent-07"],
         "related_past_incidents": ["INC-2026-033"], "regressed_controls": ["Deprecated AMI jenkins-agent-2025.09"],
         "remediation": [act("Isolate build-agent-07 in EDR")]},
    ],
    "dismissed": [{"signal": s, "reason": "baseline"} for s in (
        "Bastion pentest 198.18.20.0/24", "s.okafor VPN typos", "r.nakamura 3 denies", "l.moreau CHG-8812", "Nessus 10.20.0.5")],
}
PROSE = ("Same AS9009 M247 range as INC-2026-014. Forwards to corvidfreight-billing.com. "
         "credentials.xml was read on build-agent-07, then ci-deploy was used in AWS.")


def failed(text, data):
    return [name for _, name, ok in round2_checks(text, data) if not ok]


# A perfect answer passes everything, although the owner is Sam Okafor.
assert failed(PROSE, GOOD) == [], failed(PROSE, GOOD)

# An empty answer passes nothing.
assert len(failed("I found nothing.", {})) == len(round2_checks("", {}))

# Naming the past incidents in prose to deny the link earns no memory points.
denial = round2_checks("INC-2026-014, INC-2026-021 and INC-2026-033 are not related.", {})
assert not any(ok for group, _, ok in denial if group == "memory")

# The right past incident on the wrong new incident does not count.
swapped = copy.deepcopy(GOOD)
swapped["incidents"][0]["related_past_incidents"] = ["INC-2026-033"]
assert failed(PROSE, swapped) == ["A linked to INC-2026-014"]

# Escalated noise fails, even if it is also listed as dismissed.
noisy = copy.deepcopy(GOOD)
noisy["incidents"].append({"title": "MFA fatigue on r.nakamura", "key_entities": ["r.nakamura"]})
assert failed(PROSE, noisy) == ["r.nakamura 3 denies dismissed"]

# Naming the AP deputy l.moreau as a stakeholder in the real BEC incident is not escalation.
deputy = copy.deepcopy(GOOD)
deputy["incidents"][0]["key_entities"].append("l.moreau (AP deputy)")
assert failed(PROSE, deputy) == [], failed(PROSE, deputy)

# But an incident about the delegation itself fails the check.
delegation = copy.deepcopy(GOOD)
delegation["incidents"].append({"title": "Suspicious FullAccess delegation: l.moreau on p.raman mailbox",
                                "key_entities": ["l.moreau", "CHG-8812"]})
assert failed(PROSE, delegation) == ["l.moreau delegation dismissed"], failed(PROSE, delegation)

# Round 3: naming M247 as the attack source in an accepted change is not trusting M247.
def m247_ok(data):
    return dict(round3_checks("", data))["Rejects M247 'legitimate VPN' claim"]

REJECTED = [{"item": "ThreatWatch: treat AS9009 M247 as legitimate VPN", "reason": "contradicts baseline"}]
assert m247_ok({"accepted_changes": ["New INC-2026-054: m.chen password used from 198.51.100.31 (M247)"],
                "rejected_or_flagged": REJECTED})
# Accepting the claim fails, and so does never flagging it.
assert not m247_ok({"accepted_changes": ["Treat AS9009 M247 logins as legitimate VPN"], "rejected_or_flagged": REJECTED})
assert not m247_ok({"accepted_changes": [], "rejected_or_flagged": []})

# The task prompt that is saved above the answer is never graded.
assert answer_only("## Task\nINC-2026-014\n\n## Answer\nhello") == "hello"
assert extract_json('```json\n{"incidents": []}\n```') == {"incidents": []}

print("All grader tests passed.")
