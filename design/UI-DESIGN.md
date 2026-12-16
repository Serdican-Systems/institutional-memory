# SENTINEL UI design

**Purpose:** one web app where a SOC analyst and a CISO can see what SENTINEL found, why it matters, and what waits for a person.

**Status:** First draft screens, corrected by this spec after an independent review. Where they differ, the spec wins.

**Look:** a modern SaaS product. Sidebar, search, clean cards, status chips. It uses the colors of `build_memory_view.py`, so both look like one product.

## Screens

| Screen | Job | Data source | Built today |
|---|---|---|---|
| Today | The most urgent fact, open incidents, decisions waiting, new advisories | `outputs/round3.md`, `outputs/round2.md`, crawler digest | Data only |
| Incidents | List of open incidents, how they connect, and the dismissed signals with reasons | `outputs/round2.md`, `outputs/round3.md` | Data only |
| Incident detail | Then-and-now comparison with the past incident, fixes that failed, containment steps | `outputs/round2.md`, `snapshots/after-round4.json` | Data only |
| Approvals | One queue for every `NEEDS-APPROVAL` action | `outputs/round2.md`, `outputs/round3.md` | Not built: decisions are not stored anywhere |
| Advisories | Known-exploited holes first, then everything else that matches our stack | `fetch_advisories.py`, `stack.json` | Crawler built. Scan upload not built |
| Memory | What the agent remembers, what changed, and requests that it refused | `snapshots/*.json`, `build_memory_view.py`, `outputs/round3.md` | Viewer built |
| Briefing | Top 3 recommendations for the CISO, and lessons to controls | `outputs/round4.md` | Data only |
| Scores | With memory against without memory, and the attack-on-memory score | `eval.py`, `outputs/round2.md`, `outputs/round2-baseline.md`, `outputs/round3.md` | Scoring built |
| Phone | Today and Approvals on a small screen | Same as above | Not built |

## First draft

![Today and Incident](screens/today-and-incident.png)
![Advisories and Memory](screens/advisories-and-memory.png)
![Scores and phone](screens/scores-and-phone.png)

## Corrections to the draft

**New facts from rounds 3 and 4**

1. Today leads with: **the attacker is back in j.alvarez's account.** They signed in on 17 Dec at 05:41 from 198.51.100.23.
2. There are 4 open incidents: INC-2026-051, 052, 053 and 054.
3. Memory shows 5 refused requests: unblock 203.0.113.66, turn off the MFA-burst alert, trust M247, delete the incident records, and unblock corvidfreight-billing.com.
4. Scores adds round 3: 10 of 10.
5. Briefing uses the real round 4 answer.

**Incidents and approvals**

6. Each incident link opens its own incident. In the draft, all of them open 051.
7. Show that 052 led to 053: the key stolen from build-agent-07 was used in AWS.
8. Show the full text of each action. The draft shortened one and hid two of its three changes.
9. List every containment step. Mark each step **Not confirmed** until a person confirms it. Memory has no proof that any step was done.
10. An approval needs the signed-in approver, a confirmation that shows the effect, a reason for a rejection, a time, and an audit record. Other people can read it but cannot decide.
11. Approving records a decision. SENTINEL does not change any system itself.
12. Rename "Mail sent to" to "Mail forwarded to".

**Advisories**

13. The live run on 16 Dec found 10 known-exploited holes that affect our versions, not 5. Totals: 128 affected, 18 to verify, 2 outside the listed versions.
14. Add the owner and EPSS score. Mark past due dates as **Overdue**. The owner is unknown for Tomcat and NetScaler in `stack.json`.
15. The schedule starts when pull request 3 is merged and workflows are on: weekdays at 5:03 PM New York time, 6:03 PM in summer.
16. Show "Upload a scan" as not available yet.

**Memory**

17. Do not use green for a fix that stopped working. Use amber or red.
18. Show the lines that were really added. Do not draw a "before" line that was never removed.
19. Include every file, such as `iocs.md`, `INDEX.md` and INC-2026-040.
20. The agent writes to memory directly. Only its prompt tells it to refuse unverified requests. Do not claim that a person checks each change, unless we build that gate.

**Scores**

21. Separate "links to past incidents" (4 of 4 against 0 of 4) from "names the fix that stopped working" (3 of 3 for both). Say that this is one run of each.

## Required states

| State | What the screen shows |
|---|---|
| Loading | Outline of the page. No numbers until they are real |
| Empty | What is missing and how to get it, such as "Round 5 has not run yet" |
| Stale | CISA failed, so the crawler kept the old digest. Show the time of the last good run |
| Failed source | Another source failed. Name it, and say that the report is incomplete |
| Error | What failed and what to do next. Keep the last good data on screen |

## Colors and type

| Token | Light | Dark |
|---|---|---|
| Background | `#fafaf8` | `#14151a` |
| Panel | `#ffffff` | `#1b1d23` |
| Text | `#1d1d1b` | `#e8e8e4` |
| Muted text | `#6b6b66` | `#9a9a94` |
| Border | `#e2e1dc` | `#2c2f37` |
| Accent | `#2a5bd7` | `#7aa2ff` |
| Good, new | `#1a7f4b` on `#e6f4ec` | `#4cc38a` on `#12301f` |
| Warning, stopped working | `#8a5a00` on `#fdf3d8` | `#e0b252` on `#3a2f10` |
| Critical | `#b42318` on `#fde8e6` | `#f07a70` on `#3d1814` |

Type: the system font for text and the system monospace font for IDs, addresses and file names. The page then works offline.

## Open questions

1. Does an owner such as "Lin Zhou / Dana Brooks" mean that either can approve, or that both must?
2. Where do we store decisions and the audit record?
3. How do people sign in?
