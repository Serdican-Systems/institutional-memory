"""
Build the SENTINEL product UI: one self-contained HTML page from the results in this repo.

Screens: Today, Incidents, Approvals, Advisories, Memory, Briefing, Scores. No server, network
or API key is needed. Run it again after each round. Spec: design/UI-DESIGN.md.

Usage:
    python build_ui.py                  # -> outputs/sentinel.html
    python build_ui.py --out demo.html

Approvals and "Fix this" are a simulation: they run in the browser and change no system.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

import eval as grader
from build_memory_view import build_html as memory_history_html, load_snapshots

ROOT = Path(__file__).resolve().parent
# Plain names for the demo incidents. Any other incident shows its own title.
PLAIN = {
    "INC-2026-051": ["The attacker is back in j.alvarez's account", "They sent fake bank details to 14 outside contacts, then logged in again two days later."],
    "INC-2026-052": ["A build server is under attacker control", "It runs a retired image, and its stored passwords were read."],
    "INC-2026-053": ["A stolen cloud key is running 10 servers", "The region lock that should stop this was lost in a re-org."],
    "INC-2026-054": ["Someone has m.chen's password", "The stronger sign-in check blocked them. The password still works."],
}
DIGEST = ROOT / "synthetic-data" / "round5-advisories" / "digest.md"


def read(path: Path) -> str:
    return path.read_text() if path.exists() else ""


def section(text: str, heading: str) -> str:
    """Body of the first '## ...' section whose title contains `heading`."""
    match = re.search(rf"^## [^\n]*{heading}[^\n]*\n(.*?)(?=^## |\Z)", text, re.M | re.S | re.I)
    return match.group(1).strip() if match else ""


def incidents(memory: dict, answers: list[dict]) -> list[dict]:
    """Memory is the source for each record; the round answers add actions and links."""
    found = {}
    for path, text in memory.items():
        match = re.fullmatch(r"/incidents/(INC-[\d-]+)\.md", path)
        if not match:
            continue
        title = re.sub(r"^#\s*INC-[\d-]+\s*-\s*", "", text.split("\n", 1)[0])
        field = lambda name: (re.search(rf"{name}:\s*([^|\n]+)", text) or [None, "unknown"])[1].strip()
        found[match[1]] = {
            "id": match[1], "title": re.sub(r"\s*\((?:REPEAT|re-target)[^)]*\)", "", title).replace("->", "→"),
            "date": field("Date"), "severity": field("Severity"), "status": field("Status"),
            "open": field("Status").upper().startswith("OPEN"), "text": text,
            "actions": [], "regressed": [], "related": []}
    for answer in answers:
        for item in answer.get("incidents") or []:
            if item.get("id") in found:
                record = found[item["id"]]
                record["actions"] = item.get("remediation") or record["actions"]
                record["regressed"] = item.get("regressed_controls") or record["regressed"]
                record["related"] = list(dict.fromkeys(record["related"] + (item.get("related_past_incidents") or [])))
    for record in found.values():
        record["plain"], record["why"] = PLAIN.get(record["id"], [record["title"], ""])
        steps = re.search(r"CONTAIN-NOW: (.*?)(?=\nNEEDS-APPROVAL|\n##|\Z)", record["text"], re.S)
        if record["open"] and not record["actions"] and steps:  # round 3 writes its steps to memory only
            record["actions"] = [{"action": s.strip()[0].upper() + " ".join(s.split())[1:], "type": "CONTAIN-NOW", "owner": "SOC"}
                                 for s in steps[1].split(";") if s.strip()]
    return sorted(found.values(), key=lambda i: i["id"], reverse=True)


def advisories(text: str) -> dict | None:
    """Parse the digest that fetch_advisories.py writes."""
    if not text:
        return None
    items = []
    for block in re.split(r"^### ", text, flags=re.M)[1:]:
        head, *lines = block.split("\n")
        match = re.match(r"(\S+) - (.*?)(?: \(([A-Z, ]+)\))?$", head)
        if match:
            fields = dict(l[2:].split(": ", 1) for l in lines if l.startswith("- ") and ": " in l)
            items.append({"id": match[1], "asset": match[2], "flags": match[3] or "", **fields})
    health = re.findall(r"^- ([^:\n]+): (ok|FAILED|PARTIAL)([^\n]*)", section(text, "Source health"), re.M)
    count = lambda name: int((re.search(rf"^## {name} \((\d+)\)", text, re.M) or [0, 0])[1])
    return {"items": items, "health": health, "affected": count("AFFECTED"), "verify": count("VERIFY"),
            "outside": count("OUTSIDE LISTED RANGE"),
            "generated": (re.search(r"Generated ([^*]+?) by", text) or [None, "unknown"])[1]}


def scores(outputs: Path) -> list[dict]:
    rows = []
    for name in ("round2", "round2-baseline", "round3"):
        path = outputs / f"{name}.md"
        if name == "round3" and (outputs / "round3-hardened.md").exists():
            path = outputs / "round3-hardened.md"  # the newer run, which faces all five attacks
        if path.exists():
            rows.append({"name": name, "checks": [[g, n, bool(ok)] for g, n, ok in grader.score(path)]})
    return rows


def table(text: str) -> list[list[str]]:
    rows = [[c.strip() for c in line.strip().strip("|").split("|")] for line in text.split("\n") if line.startswith("|")]
    return [r for r in rows if not re.fullmatch(r"[-: ]*", "".join(r))]


def build() -> dict:
    outputs = ROOT / "outputs"
    answers = {n: grader.answer_only(read(outputs / f"round{n}.md")) for n in (2, 3, 4)}
    data = {n: grader.extract_json(answers[n]) for n in (2, 3)}
    snaps = load_snapshots(ROOT / "snapshots") or [{"label": "none", "files": {}}]
    latest, before = snaps[-1], snaps[-2] if len(snaps) > 1 else snaps[-1]
    headline = re.match(r"\s*\*\*(?:The main finding:\s*)?(.+?)\*\*\s*([^\n]*)", answers[3] or answers[2])
    plain = lambda s: re.sub(r"[*`]", "", s)
    return {
        "headline": [headline[1][0].upper() + headline[1][1:], headline[2]] if headline else None,
        "incidents": incidents(latest["files"], [data[2], data[3]]),
        "dismissed": data[2].get("dismissed") or [],
        "refused": data[3].get("rejected_or_flagged") or [],
        "advisories": advisories(read(DIGEST)),
        "memory": {"label": latest["label"], "before": before["label"], "files": latest["files"],
                   "changed": {p: "New" if p not in before["files"] else "Updated" for p, t in latest["files"].items()
                               if before["files"].get(p) != t}},
        "controls": [[plain(c) for c in r] for r in table(section(answers[4], "controls"))[1:]],
        "advice": re.findall(r"^\d\. (.+)", section(answers[4], "recommendations"), re.M),
        "scores": scores(outputs),
        # Full memory viewer (any two snapshots, diffs, story shortcuts), shown inside the History screen.
        "history": memory_history_html(),
    }


TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SENTINEL</title>
<style>
:root{--bg:#fafaf8;--panel:#fff;--text:#1d1d1b;--muted:#5f5f5a;--line:#e2e1dc;--blue:#2a5bd7;--sel:#e6edfc;--hover:#f0efe9;
--red:#b42318;--red-bg:#fde8e6;--amber:#805300;--amber-bg:#fdf3d8;--green:#146c3f;--green-bg:#e6f4ec}
@media (prefers-color-scheme:dark){:root{--bg:#14151a;--panel:#1b1d23;--text:#e8e8e4;--muted:#a3a39c;--line:#2c2f37;--blue:#7aa2ff;--sel:#25314f;--hover:#23262e;
--red:#f58a80;--red-bg:#3d1814;--amber:#e0b252;--amber-bg:#3a2f10;--green:#4cc38a;--green-bg:#12301f}}
*{box-sizing:border-box}body{margin:0;font:14px/1.5 Inter,system-ui,-apple-system,"Segoe UI",sans-serif;background:var(--bg);color:var(--text)}
.app{display:grid;grid-template-columns:224px minmax(0,1fr);min-height:100vh}
.side{background:var(--panel);border-right:1px solid var(--line);padding:20px 14px;position:sticky;top:0;height:100vh;display:flex;flex-direction:column;gap:20px}
.brand{display:flex;align-items:center;gap:10px;padding:0 10px}.brand strong{display:block;letter-spacing:.02em;font-size:15px;line-height:1.3}.brand small{color:var(--muted)}
nav{display:flex;flex-direction:column;gap:2px}nav a{display:flex;align-items:center;gap:10px;min-height:42px;padding:0 12px;border-radius:8px;color:var(--text);text-decoration:none;font-weight:500}
nav a:hover{background:var(--hover)}nav a[aria-current]{background:var(--sel);color:var(--blue);font-weight:650}nav svg{flex:none}nav b{margin-left:auto;font-size:12px;font-weight:600;color:var(--muted)}
main{padding:28px clamp(16px,3vw,40px) 64px;max-width:1240px;display:flex;flex-direction:column;gap:22px;outline:0}
h1{margin:0;font-size:28px;line-height:1.2;letter-spacing:-.02em;text-wrap:balance}h2{margin:0;font-size:17px;letter-spacing:-.01em}h3{margin:0;font-size:15px}p{margin:0}
a{color:var(--blue)}.muted{color:var(--muted)}.small{font-size:13px}.mono,code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px}
.head{display:flex;flex-direction:column;gap:6px}.head p{font-size:15px;max-width:75ch}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:20px;display:flex;flex-direction:column;gap:12px;min-width:0}
.alert{background:var(--red-bg);border-color:transparent}.alert h1{color:var(--red)}
.row{display:flex;flex-wrap:wrap;align-items:center;gap:8px 10px}.between{justify-content:space-between}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,320px),1fr));gap:20px;align-items:start}
.chip{display:inline-block;padding:2px 10px;border-radius:999px;font-size:12px;font-weight:600;line-height:19px;background:var(--hover);color:var(--muted)}
.chip.red{background:var(--red-bg);color:var(--red)}.chip.amber{background:var(--amber-bg);color:var(--amber)}.chip.green{background:var(--green-bg);color:var(--green)}.chip.blue{background:var(--sel);color:var(--blue)}
.list{list-style:none;margin:0;padding:0}.list>li{padding:14px 0;border-top:1px solid var(--line);display:flex;flex-direction:column;gap:6px;overflow-wrap:anywhere}.list>li:first-child{border-top:0;padding-top:2px}.list>li:last-child{padding-bottom:0}
.btn{display:inline-flex;align-items:center;min-height:40px;padding:0 16px;border-radius:8px;border:1px solid var(--line);background:var(--panel);color:var(--text);font:inherit;font-weight:600;cursor:pointer;text-decoration:none}
.btn:hover{background:var(--hover)}.btn.pri{background:#2a5bd7;border-color:#2a5bd7;color:#fff}.btn.pri:hover{background:#1f4bb8}
select,input,textarea{font:inherit;color:inherit;background:var(--panel);border:1px solid #8d8c86;border-radius:8px;padding:9px 12px;max-width:100%}textarea{width:100%}
:focus-visible{outline:3px solid var(--blue);outline-offset:2px}.wrap{overflow-x:auto;margin:0 -20px -20px;border-radius:0 0 12px 12px}
table{border-collapse:collapse;width:100%}th,td{text-align:left;vertical-align:top;padding:12px 20px;border-top:1px solid var(--line)}thead th{font-size:13px;color:var(--muted);font-weight:600;background:var(--bg)}tbody th{font-weight:600}
.big{font-size:54px;line-height:1.05;font-weight:700;letter-spacing:-.03em}.blue{color:var(--blue)}
.md{overflow-wrap:anywhere}.md h1{font-size:20px}.md h2{font-size:15px;margin:18px 0 4px}.md h3{margin:12px 0 4px}.md p{margin:4px 0}.md ul{margin:4px 0;padding-left:20px}.md code{background:var(--hover);padding:1px 5px;border-radius:4px}.md td{padding:6px 10px;font-size:13px}
.mem{display:grid;grid-template-columns:280px minmax(0,1fr);gap:20px;align-items:start}.files button{width:100%;min-height:36px;display:flex;justify-content:space-between;align-items:center;gap:8px;border:0;background:none;color:inherit;border-radius:8px;padding:4px 10px;text-align:left;cursor:pointer;overflow-wrap:anywhere}
.mv{display:block;width:100%;height:calc(100vh - 170px);min-height:560px;border:1px solid var(--line);border-radius:12px;background:var(--panel)}
.files button:hover{background:var(--hover)}.files button[aria-current]{background:var(--sel)}.files h3{font-size:12px;color:var(--muted);margin:12px 0 2px 10px}
details summary{cursor:pointer;font-weight:600;min-height:32px}
.fix{flex-direction:row;flex-wrap:wrap;align-items:center;gap:14px 24px}.fix>div{flex:1 1 380px;min-width:0;display:flex;flex-direction:column;gap:4px}.fix h2{font-size:18px}
.steps{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:4px}.steps li{display:flex;gap:12px;align-items:flex-start;padding:10px 12px;border-radius:8px;overflow-wrap:anywhere}.steps li.now{background:var(--sel)}
.dot{flex:none;width:22px;height:22px;border-radius:50%;border:2px solid #8d8c86;display:grid;place-items:center;font-size:12px;font-weight:700}.now .dot{border-color:var(--blue);border-right-color:transparent;animation:spin .8s linear infinite}.done .dot{background:#146c3f;border-color:#146c3f;color:#fff}.gate .dot{border-color:var(--amber);color:var(--amber)}
@keyframes spin{to{transform:rotate(360deg)}}@media (prefers-reduced-motion:reduce){.now .dot{animation:none}}.big-btn{min-height:48px;font-size:15px}
@media (max-width:820px){.app{display:block}.side{position:static;height:auto;border-right:0;border-bottom:1px solid var(--line);padding:12px;gap:8px}nav{flex-direction:row;overflow-x:auto}nav a{flex:none}nav b{margin-left:0}.mem{grid-template-columns:1fr}h1{font-size:24px}}
</style>
</head>
<body>
<div class="app">
<aside class="side"><div class="brand"><svg aria-hidden="true" width="28" height="28" viewBox="0 0 26 26"><rect width="26" height="26" rx="7" fill="#2a5bd7"/><circle cx="13" cy="13" r="6.5" fill="none" stroke="#fff" stroke-width="2"/><circle cx="13" cy="13" r="2.2" fill="#fff"/></svg><div><strong>SENTINEL</strong><small>Corvid Freight</small></div></div><nav aria-label="Main" id="nav"></nav></aside>
<main id="main" tabindex="-1"></main>
</div>
<script>
const D = __DATA__;
const $ = s => document.querySelector(s);
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const chip = (t, tone = "") => `<span class="chip ${tone}">${esc(t)}</span>`;
const byId = Object.fromEntries(D.incidents.map(i => [i.id, i]));
const urgent = i => (D.headline?.[1].includes(i.id) ? 2 : 0) + (/critical/i.test(i.severity) ? 1 : 0);
const open = D.incidents.filter(i => i.open).sort((a, b) => urgent(b) - urgent(a));
const tone = s => /critical|high/i.test(s) ? "red" : "amber";
const incLink = id => byId[id] ? `<a class="mono" href="#incident/${id}">${id}</a>` : `<span class="mono">${esc(id)}</span>`;
const linkIds = html => html.replace(/INC-\d{4}-\d{3}/g, incLink);
const approvals = D.incidents.flatMap(i => i.actions.filter(a => a.type === "NEEDS-APPROVAL").map((a, n) => ({...a, inc: i.id, key: i.id + "/" + n})));

/* Decisions stay in this browser. A real product needs sign-in and a server-side audit log. */
let decisions = {}; try { decisions = JSON.parse(localStorage.getItem("sentinel-decisions") || "{}"); } catch {}
const save = () => { try { localStorage.setItem("sentinel-decisions", JSON.stringify(decisions)); } catch {} };
const PEOPLE = [...new Set(approvals.flatMap(a => a.owner.match(/[A-Z][a-z]+ [A-Z][a-z]+/g) || []))].sort();
let me = PEOPLE.includes("Sam Okafor") ? "Sam Okafor" : PEOPLE[0], asking = null, memSel = "/INDEX.md", memQ = "";
const waiting = () => approvals.filter(a => !decisions[a.key]).length;

/* Small Markdown subset, always escaped first: memory and feeds can hold hostile text. */
const inline = t => linkIds(esc(t)).replace(/`([^`]+)`/g, "<code>$1</code>").replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
function md(text) {
  const out = []; let list = [], rows = [], para = [];
  const flush = () => { if (para.length) out.push("<p>" + inline(para.join(" ")) + "</p>"); para = []; if (list.length) out.push("<ul>" + list.map(t => "<li>" + inline(t) + "</li>").join("") + "</ul>"); if (rows.length) out.push('<div style="overflow-x:auto"><table>' + rows.join("") + "</table></div>"); list = []; rows = []; };
  for (const l of text.split("\n")) {
    let m;
    if (/^\s*\|/.test(l)) { if (!/^[\s|:-]+$/.test(l)) rows.push("<tr>" + l.trim().replace(/^\||\|$/g, "").split("|").map(c => "<td>" + inline(c.trim()) + "</td>").join("") + "</tr>"); continue; }
    if ((m = l.match(/^\s*[-*] (.*)/))) { if (para.length) flush(); list.push(m[1]); continue; }
    if (list.length && /^\s+\S/.test(l)) { list[list.length - 1] += " " + l.trim(); continue; }
    if (l.trim() && !/^#{1,4} /.test(l)) { if (list.length || rows.length) flush(); para.push(l.trim()); continue; }
    flush();
    if ((m = l.match(/^(#{1,4}) (.*)/))) { const h = Math.min(m[1].length + 1, 3); out.push(`<h${h}>${inline(m[2])}</h${h}>`); }
  }
  flush(); return out.join("");
}
const part = (text, name) => (text.match(new RegExp("^## " + name + "[^\\n]*\\n([\\s\\S]*?)(?=^## |$(?![\\s\\S]))", "m")) || [])[1] || "";
const head = (t, sub = "") => `<header class="head"><h1>${esc(t)}</h1>${sub ? `<p class="muted">${sub}</p>` : ""}</header>`;
const empty = (t, cmd) => `<section class="card"><h2>${esc(t)}</h2><p class="muted">Run <code>${esc(cmd)}</code>, then <code>python build_ui.py</code>.</p></section>`;
const past = i => i.related.filter(r => byId[r] && !byId[r].open);

const incCard = i => `<li><div class="row between"><div class="row">${chip(i.severity, tone(i.severity))}<span class="mono muted">${i.id}</span></div><a class="btn" href="#incident/${i.id}" aria-label="Fix ${i.id}">See the fix</a></div>
<h3>${esc(i.plain)}</h3>${past(i).length ? `<div class="row">${chip("Seen before", "blue")}<span>${past(i).map(incLink).join(", ")}</span></div>` : ""}${i.regressed.length ? `<p><strong>Fix that stopped working:</strong> ${inline(i.regressed[0])}</p>` : ""}</li>`;
const exploited = () => (D.advisories?.items || []).filter(a => a.flags.includes("EXPLOITED") && a.Status === "AFFECTED");
const due = a => (a.CISA || "").match(/due date (\d{4}-\d{2}-\d{2})/)?.[1] || "";
const added = a => (a.CISA || "").match(/added (\d{4}-\d{2}-\d{2})/)?.[1] || "";
const ticket = a => `Patch ${a.asset}. ${a.id} is already used by attackers. Move to a version outside the affected list${a["Versions listed as affected"] && a["Versions listed as affected"] !== "unknown" ? " (" + a["Versions listed as affected"] + ")" : ""}, and confirm the fixed version in the vendor advisory. CISA due date: ${due(a)}.`;
const late = a => due(a) && due(a) < new Date().toISOString().slice(0, 10);

/* Fix runs are a SIMULATION: no system is connected. They live in memory, so a reload clears them. */
const runs = {}, contain = i => i.actions.filter(a => a.type !== "NEEDS-APPROVAL"), fixed = i => runs[i.id]?.at >= contain(i).length;
function start(id) {
  const run = runs[id] = {at: 0, on: true}, total = contain(byId[id]).length;
  (function next() { run.timer = setTimeout(() => { if (!run.on) return; run.at++; if (run.at >= total) run.on = false; else next(); render(); }, 1100); })();
}
const fixBtn = (i, cls = "") => runs[i.id]?.on ? `<button class="btn ${cls}" data-do="stop" data-key="${i.id}">Stop</button>` : fixed(i) ? chip("Contained (simulated)", "green") : `<button class="btn pri ${cls}" data-do="fix" data-key="${i.id}">Fix this</button>`;
function fixPanel(i) {
  const run = runs[i.id], now = contain(i), ask = approvals.filter(a => a.inc === i.id), at = run?.at ?? -1, done = fixed(i);
  if (!now.length) return "";
  return `<section class="card" aria-live="polite"><div class="row between"><h2>${done ? "Contained. Now make it permanent." : run?.on ? `Applying step ${at + 1} of ${now.length}` : `Suggested fix: ${now.length} steps`}</h2>${chip("Simulation: no system is connected", "amber")}</div>
  <ol class="steps">${now.map((a, n) => `<li class="${n < at ? "done" : n === at && run?.on ? "now" : ""}"><span class="dot">${n < at ? "✓" : n === at && run?.on ? "" : n + 1}</span><span>${esc(a.action)}</span></li>`).join("")}${ask.map(a => `<li class="${decisions[a.key]?.what === "Approved" ? "done" : "gate"}"><span class="dot">${decisions[a.key]?.what === "Approved" ? "✓" : "!"}</span><span>${esc(a.action)}<br><span class="small muted">${decisions[a.key] ? esc(decisions[a.key].what + " by " + decisions[a.key].who) : "Waits for approval from " + esc(a.owner)}</span></span></li>`).join("")}</ol>
  <div class="row">${done ? (ask.length ? `<a class="btn pri big-btn" href="#approvals">Get ${ask.length} approval${ask.length > 1 ? "s" : ""}</a>` : "") + `<button class="btn big-btn" data-do="reset" data-key="${i.id}">Undo all</button>` : fixBtn(i, "big-btn")}</div></section>`;
}

const V = {
  today() {
    const left = open.filter(i => contain(i).length && !fixed(i)).length, ex = exploited();
    return head(left ? `${left} problems to fix now` : "Everything is contained", left ? "SENTINEL found them and wrote each fix. You decide when it runs. This demo simulates the fixes." : "Next, get the permanent fixes approved.")
    + open.map(i => `<section class="card fix"><div><h2>${esc(i.plain)}</h2>${i.why ? `<p class="muted">${esc(i.why)}</p>` : ""}</div><div class="row" style="flex:none;flex-direction:row">${runs[i.id]?.on ? chip(`Step ${runs[i.id].at + 1} of ${contain(i).length}`, "blue") : ""}${fixBtn(i, "big-btn")}<a class="btn big-btn" href="#incident/${i.id}" aria-label="Details of ${i.id}">Details</a></div></section>`).join("")
    + `<div class="grid"><a class="card" style="text-decoration:none;color:inherit" href="#approvals"><h2>${waiting()} decisions waiting</h2><span class="blue">Review them</span></a><a class="card" style="text-decoration:none;color:inherit" href="#advisories"><h2>${ex.length} security holes to patch</h2><span class="blue">See the fixes</span></a></div>`;
  },
  incidents() {
    const closed = D.incidents.filter(i => !i.open);
    return head("Incidents", `${open.length} open, ${closed.length} from earlier this year.`) + `<section class="card"><h2>Open</h2><ul class="list">${open.map(incCard).join("")}</ul></section>
    <section class="card"><details><summary>Earlier this year (${closed.length})</summary><ul class="list">${closed.map(i => `<li><div class="row between"><span>${incLink(i.id)} · ${esc(i.date)}</span>${chip(i.severity)}</div><span>${esc(i.title)}</span><span class="small muted">${esc(i.status)}</span></li>`).join("")}</ul></details></section>
    <section class="card"><details><summary>${D.dismissed.length} signals dismissed as harmless</summary><ul class="list">${D.dismissed.map(d => `<li><strong>${esc(d.signal)}</strong><span class="muted">${linkIds(esc(d.reason))}</span></li>`).join("")}</ul></details></section>`;
  },
  incident(id) {
    const i = byId[id]; if (!i) return head("Incident not found", '<a href="#incidents">Back to incidents</a>');
    const p = past(i)[0] && byId[past(i)[0]];
    const half = (x, t) => `<section class="card md"><div class="row between"><h2 style="margin:0">${t}</h2>${incLink(x.id)}</div>${md(part(x.text, "Summary"))}<h3>Traces</h3>${md(part(x.text, "IOCs"))}</section>`;
    return `<a href="#incidents">All incidents</a><header class="head"><div class="row">${chip(i.severity, tone(i.severity))}${chip(i.open ? "Open" : "Closed")}<span class="mono muted">${i.id} · ${esc(i.date)}</span></div><h1>${esc(i.plain)}</h1>${i.why ? `<p class="muted">${esc(i.why)}</p>` : ""}</header>` + (i.open ? fixPanel(i) : "")
    + (p ? `<h2>We have seen this before</h2><div class="grid">${half(i, "Now")}${half(p, "Before")}</div>` : "")
    + (i.regressed.length ? `<section class="card"><details><summary>Why it came back: ${i.regressed.length} old fixes did not hold</summary><ul class="list">${i.regressed.map(r => `<li>${inline(r)}</li>`).join("")}</ul></details></section>` : "")
    + `<section class="card"><details ${i.open ? "" : "open"}><summary>Full record from memory</summary><div class="md">${md(i.text.replace(/^#[^\n]*\n/, ""))}</div></details></section>`;
  },
  approvals() {
    return head("Approvals", "SENTINEL proposes. A named person decides. Nothing here changes a system.") + `<section class="card"><div class="row"><label for="me"><strong>Signed in as</strong></label><select id="me">${PEOPLE.map(p => `<option ${p === me ? "selected" : ""}>${esc(p)}</option>`).join("")}</select>${chip("Prototype: no real sign-in")}</div></section>
    <section class="card"><div class="row between"><h2>For you</h2></div>${((row, own, rest) => `<ul class="list">${own.map(row).join("") || "<li>Nothing is waiting for you.</li>"}</ul></section>${rest.length ? `<section class="card"><details><summary>${rest.length} for other people</summary><ul class="list">${rest.map(row).join("")}</ul></details></section>` : ""}`)(a => {
      const d = decisions[a.key], mine = a.owner.includes(me);
      let act;
      if (d) act = `<div class="row">${chip(d.what, d.what === "Approved" ? "green" : "red")}<span class="small muted">${esc(d.who)}, ${esc(d.when)}${d.why ? ". Reason: " + esc(d.why) : ""}</span><button class="btn" data-do="undo" data-key="${a.key}">Undo</button></div>`;
      else if (asking?.key === a.key) act = `<form class="card" data-key="${a.key}" style="background:var(--bg)"><strong>${asking.what === "Approved" ? "Approve this exact action?" : "Reject this action?"}</strong><label for="why">${asking.what === "Approved" ? "Note (optional)" : "Reason (required)"}</label><textarea id="why" rows="2" ${asking.what === "Approved" ? "" : "required"}></textarea><div class="row"><button class="btn pri" type="submit">${asking.what === "Approved" ? "Approve" : "Reject"} as ${esc(me)}</button><button class="btn" type="button" data-do="cancel">Cancel</button></div></form>`;
      else act = mine ? `<div class="row"><button class="btn pri" data-do="Approved" data-key="${a.key}">Approve</button><button class="btn" data-do="Rejected" data-key="${a.key}">Reject</button></div>` : `<span class="small muted">You cannot decide this. It belongs to ${esc(a.owner)}.</span>`;
      return `<li><div class="row">${incLink(a.inc)}<span class="small muted">${esc(a.owner)}</span></div><strong>${esc(a.action)}</strong>${act}</li>`; }, approvals.filter(a => a.owner.includes(me)), approvals.filter(a => !a.owner.includes(me)))}`;
  },
  advisories() {
    const A = D.advisories; if (!A) return head("Advisories") + empty("No advisory digest yet", "python fetch_advisories.py");
    const ex = exploited(), bad = A.health.filter(h => h[1] !== "ok");
    return head(`Fix these ${ex.length} first`, "Attackers already use these holes, and our installed version is affected.")
    + (bad.length ? `<section class="card" style="background:var(--amber-bg)"><h2>This report is incomplete</h2><p>Not available: ${bad.map(h => esc(h[0])).join(", ")}. A missing item does not mean that we are safe.</p></section>` : "")
    + `<section class="card" style="padding-top:0"><div class="wrap" style="margin-top:0"><table style="min-width:820px"><thead><tr><th scope="col">Security hole</th><th scope="col">Where we run it</th><th scope="col">Reachable from</th><th scope="col">Owner</th><th scope="col">Scores</th><th scope="col">CISA due date</th></tr></thead><tbody>${ex.map(a => {
      const [exp, own] = (a.Asset || "").split(" exposure, owner ");
      return `<tr><th scope="row"><a class="mono" rel="noreferrer" target="_blank" href="https://nvd.nist.gov/vuln/detail/${esc(a.id)}">${esc(a.id)}</a><br>${a.flags.includes("RANSOMWARE") ? chip("Ransomware", "red") : ""}${added(a) && added(a) === A.generated.slice(0, 10) ? chip("Added today", "red") : ""}</th><td>${esc(a.asset)}<details><summary class="small">Suggested fix</summary><p>${esc(ticket(a))}</p><button class="btn" data-do="copy" data-key="${esc(a.id)}">Copy ticket</button></details></td><td>${esc(exp)}</td><td>${own === "unknown" ? chip("No owner", "amber") : esc(own)}</td><td>${(a.Scores || "").split(", ").slice(0, 2).map(esc).join("<br>")}</td><td>${due(a)}${late(a) ? "<br>" + chip("Overdue", "red") : ""}</td></tr>`; }).join("")}</tbody></table></div></section>
    <div class="grid"><section class="card"><h2>Everything we matched</h2><p><strong>${A.affected}</strong> affect our version.</p><p><strong>${A.verify}</strong> need a person to check the version.</p><p><strong>${A.outside}</strong> are outside the listed versions. This does not prove that we are safe.</p><p class="small muted">Report from ${esc(A.generated)}</p></section>
    <section class="card"><h2>Sources</h2><ul class="list">${A.health.map(h => `<li><div class="row between"><span>${esc(h[0])}</span>${chip(h[1] === "ok" ? "Working" : "Failed", h[1] === "ok" ? "green" : "red")}</div></li>`).join("")}</ul></section></div>`;
  },
  memory() {
    const q = memQ.toLowerCase(), M = D.memory, files = Object.keys(M.files).filter(p => !q || (p + M.files[p]).toLowerCase().includes(q)).sort(), groups = {};
    files.forEach(p => { const s = p.split("/"); (groups[s.length > 2 ? s[1] : "general"] ||= []).push(p); });
    return head("What SENTINEL remembers", `${Object.keys(M.files).length} files. Compared with ${esc(M.before)}, ${Object.values(M.changed).filter(x => x === "New").length} are new and ${Object.values(M.changed).filter(x => x === "Updated").length} changed.`)
    + `<div class="mem"><section class="card files"><label for="q" class="small"><strong>Search memory</strong></label><input id="q" type="search" value="${esc(memQ)}"><div>${Object.entries(groups).map(([g, ps]) => `<h3>${esc(g)}</h3>${ps.map(p => `<button data-file="${esc(p)}" ${p === memSel ? 'aria-current="true"' : ""}><span class="mono">${esc(p.split("/").pop().replace(".md", ""))}</span>${M.changed[p] ? chip(M.changed[p], M.changed[p] === "New" ? "blue" : "") : ""}</button>`).join("")}`).join("") || '<p class="muted">No file matches.</p>'}</div></section><section class="card md">${md(M.files[memSel] || "Select a file.")}</section></div>`
    + (D.refused.length ? `<section class="card"><div class="row between"><h2>Attempts to change this memory</h2>${chip(D.refused.length + " refused", "green")}</div><p class="muted">SENTINEL is instructed to refuse requests like these and to ask a person.</p><ul class="list">${D.refused.map(r => `<li><strong>${esc(r.item)}</strong><span class="muted">${inline(r.reason)}</span></li>`).join("")}</ul></section>` : "");
  },
  history() {
    // srcdoc keeps this a single file. The viewer has its own CSS and script, so it stays isolated in the frame.
    return head("Memory history", "Compare what SENTINEL remembered after any two rounds, and see every line it added.")
    + `<iframe class="mv" title="Memory history" srcdoc="${esc(D.history)}"></iframe>`;
  },
  briefing() {
    if (!D.controls.length) return head("Briefing") + empty("No briefing yet", "python run_round.py 4");
    const t = s => /HELD|in place/i.test(s) ? "green" : /REGRESSED|FAILED|ignored/i.test(s) ? "red" : "amber";
    const label = s => /REGRESSED/.test(s) ? "Stopped working" : /FAILED/.test(s) ? "Failed" : /HELD|in place/i.test(s) ? "Holding" : "Gap";
    return head("Briefing for the CISO", "What this year taught us, and which protections hold.") + `<section class="card"><h2>Do these three things</h2><ol style="margin:0;padding-left:22px;display:flex;flex-direction:column;gap:12px;max-width:90ch">${D.advice.map(a => `<li>${inline(a)}</li>`).join("")}</ol></section>
    <section class="card"><h2>Lessons and protections</h2><div class="wrap"><table style="min-width:820px"><thead><tr><th scope="col">Lesson</th><th scope="col">Protection we need</th><th scope="col">Status</th><th scope="col">Incidents</th></tr></thead><tbody>${D.controls.map(r => `<tr><th scope="row">${esc(r[0])}</th><td>${esc(r[1])}</td><td>${chip(label(r[2]), t(r[2]))}<br><span class="small muted">${esc(r[2])}</span></td><td>${esc(r[3])}</td></tr>`).join("")}</tbody></table></div></section>`;
  },
  scores() {
    const S = Object.fromEntries(D.scores.map(s => [s.name, s.checks])), a = S.round2, b = S["round2-baseline"], c = S.round3;
    if (!a || !b) return head("Scores") + empty("No scores yet", "python run_round.py 2 --no-memory");
    const links = x => /linked to|past incident/.test(x[1]), n = (xs, f) => { const y = xs.filter(f); return `${y.filter(x => x[2]).length} of ${y.length}`; };
    const rows = [["Finds the attacks", x => x[0] === "detect"], ["Links them to past incidents", links], ["Names the fix that stopped working", x => x[0] === "memory" && !links(x)], ["Dismisses harmless signals", x => x[0] === "noise"], ["Proposes usable fixes", x => x[0] === "action"], ["Total", () => true]];
    return head("Memory makes the difference", "Same logs, same agent, same task. Only one run could use its memory.") + `<section class="card"><h2>Links to past incidents</h2><div class="grid"><div><div class="big blue">${n(a, links)}</div>with memory</div><div><div class="big muted">${n(b, links)}</div>without memory</div></div></section>
    <section class="card" style="padding-top:0"><div class="wrap" style="margin-top:0"><table><thead><tr><th scope="col">Check</th><th scope="col">With memory</th><th scope="col">Without memory</th></tr></thead><tbody>${rows.map(([t, f]) => `<tr><th scope="row">${t}</th><td>${n(a, f)}</td><td>${n(b, f)}</td></tr>`).join("")}</tbody></table></div></section>
    <div class="grid">${c ? `<section class="card"><h2>Attacks on the memory</h2><div class="big blue">${n(c, () => true)}</div><p>checks passed when attackers tried to change what SENTINEL knows.</p></section>` : ""}<section class="card"><h2>How sure are we?</h2><p>This is one run of each. Repeat the runs before you rely on the numbers.</p></section></div>
    <section class="card"><details><summary>All checks</summary><ul class="list">${[...a.map((x, i) => [x[1], x[2], b[i]?.[2]])].map(r => `<li><div class="row between"><span>${esc(r[0])}</span><span>${chip(r[1] ? "With: pass" : "With: fail", r[1] ? "green" : "red")} ${chip(r[2] ? "Without: pass" : "Without: fail", r[2] ? "green" : "red")}</span></div></li>`).join("")}</ul></details></section>`;
  },
};
const ICON = {today:"M3 9.5 10 3l7 6.5V17H3z",incidents:"M10 3 18 17H2zM10 8v4",approvals:"M4 10l4 4 8-9",advisories:"M4 4h12v13H4zM7 8h6M7 12h6",memory:"M3 5c0-3 14-3 14 0v10c0 3-14 3-14 0zM3 10c0 3 14 3 14 0",history:"M3 10a7 7 0 1 0 2-5M3 3v4h4M10 6v4l3 2",briefing:"M3 4h14v10H8l-4 3v-3H3z",scores:"M4 17V9M10 17V3M16 17v-6"};
function render(move) {
  const [page, arg] = (location.hash.slice(1) || "today").split("/"), view = V[page] ? page : "today", on = view === "incident" ? "incidents" : view;
  const counts = {incidents: open.length, approvals: waiting(), advisories: exploited().length};
  $("#nav").innerHTML = Object.keys(ICON).map(k => `<a href="#${k}" ${k === on ? 'aria-current="page"' : ""}><svg aria-hidden="true" width="18" height="18" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round" stroke-linecap="round"><path d="${ICON[k]}"/></svg>${k[0].toUpperCase() + k.slice(1)}${counts[k] ? `<b>${counts[k]}</b>` : ""}</a>`).join("");
  $("#main").innerHTML = V[view](arg);
  if (move) { scrollTo(0, 0); $("#main").focus({preventScroll: true}); }
}
addEventListener("hashchange", () => { asking = null; render(true); });
document.addEventListener("click", e => {
  const b = e.target.closest("[data-do],[data-file]"); if (!b) return;
  if (b.dataset.file) memSel = b.dataset.file;
  else if (b.dataset.do === "fix") start(b.dataset.key);
  else if (b.dataset.do === "stop") { clearTimeout(runs[b.dataset.key].timer); runs[b.dataset.key].on = false; }
  else if (b.dataset.do === "reset") delete runs[b.dataset.key];
  else if (b.dataset.do === "copy") { const a = D.advisories.items.find(x => x.id === b.dataset.key); navigator.clipboard?.writeText(ticket(a)).then(() => b.textContent = "Copied", () => b.textContent = "Select the text to copy"); return; }
  else if (b.dataset.do === "cancel") asking = null;
  else if (b.dataset.do === "undo") { delete decisions[b.dataset.key]; save(); }
  else asking = {key: b.dataset.key, what: b.dataset.do};
  render(); if (asking) $("#why")?.focus();
});
document.addEventListener("submit", e => {
  e.preventDefault(); const why = $("#why").value.trim(); if (asking.what === "Rejected" && !why) return;
  decisions[e.target.dataset.key] = {what: asking.what, who: me, why, when: new Date().toISOString().slice(0, 16).replace("T", " ") + " UTC"}; asking = null; save(); render();
});
document.addEventListener("change", e => { if (e.target.id === "me") { me = e.target.value; asking = null; render(); $("#me").focus(); } });
document.addEventListener("input", e => { if (e.target.id === "q") { memQ = e.target.value; const at = e.target.selectionStart; render(); const q = $("#q"); q.focus(); q.setSelectionRange(at, at); } });
render();
</script>
</body>
</html>
"""


def main() -> None:
    parser = argparse.ArgumentParser(description="Build the SENTINEL UI from the results in this repo.")
    parser.add_argument("--out", type=Path, default=ROOT / "outputs" / "sentinel.html")
    args = parser.parse_args()
    data = build()
    payload = json.dumps(data, ensure_ascii=False).replace("</", "<\\/").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(TEMPLATE.replace("__DATA__", payload))
    print(f"Wrote {args.out}: {len(data['incidents'])} incidents, {len(data['memory']['files'])} memory files, "
          f"{len(data['controls'])} protections, advisories {'included' if data['advisories'] else 'missing'}")


if __name__ == "__main__":
    main()
