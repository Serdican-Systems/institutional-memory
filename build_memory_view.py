"""
Build a single self-contained HTML page that shows SENTINEL's memory for the demo.

It embeds every snapshots/*.json (the files written by `inspect_memory.py --snapshot`)
and lets you pick two of them to compare: file tree with NEW / UPDATED / REMOVED badges,
rendered content, and a line diff per file. No server and no network are needed - open
the generated file in a browser (and re-run this script whenever a new snapshot lands).

Usage:
    python build_memory_view.py                       # -> outputs/memory-view.html
    python build_memory_view.py --out memory-view.html
    python build_memory_view.py --snapshots path/to/dir
"""

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def natural_key(name: str) -> tuple:
    """Chronological order for the snapshot selectors (alphabetical order is NOT chronological:
    'after-curation' < 'after-round1' < 'before-curation'). The default comparison is
    "last vs. the one before it", so the order has to follow the story:
        after-round1, after-round2, after-round3, after-round3-hardened, after-round4, ...,
        before-curation, after-curation, anything else (A-Z).
    Numbers are compared as numbers, so round10 comes after round2."""
    m = re.fullmatch(r"after-round(\d+)(-.+)?", name)  # optional suffix = another run of the same round
    if m:
        return (0, int(m.group(1)), m.group(2) or "")
    if name == "before-curation":
        return (1, 0, "")
    if name == "after-curation":
        return (1, 1, "")
    return (2, 0, name)


def load_snapshots(directory: Path) -> list[dict]:
    snaps = []
    for path in sorted(directory.glob("*.json"), key=lambda p: natural_key(p.stem)):
        files = json.loads(path.read_text())
        if isinstance(files, dict):  # snapshot format: {memory_path: content}
            snaps.append({"label": path.stem, "files": files})
    return snaps


def load_refused(path: Path) -> list[dict]:
    """Requests the agent refused or flagged in round 3, from the JSON block at the end of its report.

    This is the agent's OWN report of what it refused (outputs/round3.md), not an independent
    check - the page says so. Missing file or malformed JSON just means no panel."""
    if not path.exists():
        return []
    blocks = re.findall(r"```json\s*(\{.*?\})\s*```", path.read_text(), re.S)
    for block in reversed(blocks):  # the report ends with the machine-readable block
        try:
            return [r for r in json.loads(block).get("rejected_or_flagged", []) if r.get("item")]
        except json.JSONDecodeError:
            continue
    return []


def default_round3(root: Path = ROOT) -> Path:
    """Report that feeds the 'Refused requests' panel: the hardened run lists more attacks, so prefer it."""
    hardened = root / "outputs" / "round3-hardened.md"
    return hardened if hardened.exists() else root / "outputs" / "round3.md"


def render(snaps: list[dict], refused: list[dict], refused_source: str) -> str:
    """Fill the page template. The data sits inside a <script>: neutralise "</script>" and the
    line separators that break JavaScript string literals."""
    payload = (
        json.dumps({"snapshots": snaps, "refused": refused, "refusedSource": refused_source}, ensure_ascii=False)
        .replace("</", "<\\/")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )
    return TEMPLATE.replace("__DATA__", payload)


def build_html(snapshots_dir: Path | None = None, round3: Path | None = None) -> str:
    """Whole viewer as one HTML string, with the repo defaults. Used by build_ui.py to embed it."""
    round3 = round3 or default_round3()
    return render(load_snapshots(snapshots_dir or ROOT / "snapshots"), load_refused(round3), round3.name)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--snapshots", type=Path, default=ROOT / "snapshots")
    ap.add_argument("--round3", type=Path, default=None,
                    help="round 3 report, source of the 'Refused requests' panel "
                         "(default: outputs/round3-hardened.md if it exists, else outputs/round3.md)")
    ap.add_argument("--out", type=Path, default=ROOT / "outputs" / "memory-view.html")
    args = ap.parse_args()

    if args.round3 is None:
        args.round3 = default_round3()
    snaps = load_snapshots(args.snapshots)
    if not snaps:
        sys.exit(f"No snapshots in {args.snapshots}. Run: python inspect_memory.py --snapshot after-round1")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(render(snaps, load_refused(args.round3), args.round3.name))
    print(f"Wrote {args.out}  ({len(snaps)} snapshots: {', '.join(s['label'] for s in snaps)})")


TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SENTINEL - agent memory</title>
<style>
  :root {
    --bg: #fafaf8; --panel: #ffffff; --text: #1d1d1b; --muted: #6b6b66; --border: #e2e1dc;
    --accent: #2a5bd7; --hover: #f0efe9; --sel: #e6edfc;
    --new: #1a7f4b; --new-bg: #e6f4ec; --upd: #8a5a00; --upd-bg: #fdf3d8; --rem: #b42318; --rem-bg: #fde8e6;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #14151a; --panel: #1b1d23; --text: #e8e8e4; --muted: #9a9a94; --border: #2c2f37;
      --accent: #7aa2ff; --hover: #23262e; --sel: #25314f;
      --new: #4cc38a; --new-bg: #12301f; --upd: #e0b252; --upd-bg: #3a2f10; --rem: #f07a70; --rem-bg: #3d1814;
    }
  }
  * { box-sizing: border-box; }
  html, body { height: 100%; margin: 0; }
  body { font: 14px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; background: var(--bg); color: var(--text);
         display: grid; grid-template-rows: auto 1fr; }
  header { display: flex; flex-wrap: wrap; gap: 12px 20px; align-items: center; padding: 12px 20px;
           background: var(--panel); border-bottom: 1px solid var(--border); }
  header h1 { font-size: 16px; margin: 0; letter-spacing: .02em; }
  header h1 span { color: var(--muted); font-weight: 400; }
  .ctl { display: flex; align-items: center; gap: 6px; color: var(--muted); font-size: 13px; }
  select, input[type=search] { font: inherit; color: var(--text); background: var(--bg); border: 1px solid var(--border);
         border-radius: 6px; padding: 4px 8px; }
  .summary { margin-left: auto; display: flex; gap: 8px; flex-wrap: wrap; }
  .chip { padding: 2px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; background: var(--hover); }
  .chip.new { color: var(--new); background: var(--new-bg); }
  .chip.updated { color: var(--upd); background: var(--upd-bg); }
  .chip.removed { color: var(--rem); background: var(--rem-bg); }
  .presets { flex-basis: 100%; display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
  .presets:empty { display: none; }
  .presets .lbl { font-size: 12px; text-transform: uppercase; letter-spacing: .08em; color: var(--muted); margin-right: 2px; }
  .preset { font: inherit; font-size: 13px; color: var(--text); background: var(--bg); border: 1px solid var(--border);
            border-radius: 999px; padding: 4px 14px; cursor: pointer; }
  .preset:hover { background: var(--hover); }
  .preset.on { background: var(--accent); border-color: var(--accent); color: #fff; font-weight: 600; }
  main { display: grid; grid-template-columns: 330px 1fr; min-height: 0; }
  aside { border-right: 1px solid var(--border); overflow: auto; padding: 12px; background: var(--panel); }
  aside .tools { display: grid; gap: 8px; margin-bottom: 10px; }
  aside input[type=search] { width: 100%; }
  aside label { font-size: 13px; color: var(--muted); display: flex; gap: 6px; align-items: center; }
  .group { margin: 12px 0 4px; font-size: 11px; text-transform: uppercase; letter-spacing: .08em; color: var(--muted); }
  .item { display: flex; align-items: center; justify-content: space-between; gap: 8px; width: 100%; text-align: left;
          font: inherit; color: inherit; background: none; border: 0; border-radius: 6px; padding: 5px 8px; cursor: pointer; }
  .item:hover { background: var(--hover); }
  .item.sel { background: var(--sel); }
  .item .name { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .item.removed .name { text-decoration: line-through; color: var(--muted); }
  .badge { font-size: 10px; font-weight: 700; letter-spacing: .05em; padding: 1px 6px; border-radius: 4px; flex: none; }
  .badge.new { color: var(--new); background: var(--new-bg); }
  .badge.updated { color: var(--upd); background: var(--upd-bg); }
  .badge.removed { color: var(--rem); background: var(--rem-bg); }
  section { overflow: auto; padding: 20px 28px 60px; }
  .doc { max-width: 920px; }
  .doc-head { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; margin-bottom: 4px; }
  .doc-head h2 { margin: 0; font: 600 15px ui-monospace, SFMono-Regular, Menlo, monospace; }
  .meta { color: var(--muted); font-size: 13px; margin-bottom: 14px; }
  .tabs { display: flex; gap: 4px; margin-bottom: 14px; border-bottom: 1px solid var(--border); }
  .tab { font: inherit; color: var(--muted); background: none; border: 0; border-bottom: 2px solid transparent;
         padding: 6px 12px; cursor: pointer; }
  .tab.on { color: var(--text); border-bottom-color: var(--accent); font-weight: 600; }
  .md h1 { font-size: 20px; margin: 4px 0 10px; } .md h2 { font-size: 16px; margin: 18px 0 6px; }
  .md h3, .md h4 { font-size: 14px; margin: 14px 0 4px; }
  .md p { margin: 6px 0; } .md ul { margin: 6px 0; padding-left: 22px; }
  .md code { font: 12.5px ui-monospace, SFMono-Regular, Menlo, monospace; background: var(--hover); padding: 1px 5px; border-radius: 4px; }
  .md table { border-collapse: collapse; margin: 8px 0; font-size: 13px; display: block; overflow-x: auto; }
  .md td { border: 1px solid var(--border); padding: 4px 10px; vertical-align: top; }
  a.xref { color: var(--accent); text-decoration: none; border-bottom: 1px dotted var(--accent); cursor: pointer; }
  .diff { font: 12.5px/1.55 ui-monospace, SFMono-Regular, Menlo, monospace; border: 1px solid var(--border);
          border-radius: 8px; overflow: auto; background: var(--panel); }
  .diff div { padding: 0 12px; white-space: pre-wrap; word-break: break-word; }
  .diff .add { background: var(--new-bg); color: var(--new); }
  .diff .del { background: var(--rem-bg); color: var(--rem); }
  .diff .warn { background: var(--upd-bg); color: var(--upd); }
  .legend { font-size: 12.5px; color: var(--muted); margin: 8px 2px 0; }
  .legend b { color: var(--upd); }
  .refusal { border: 1px solid var(--border); border-left: 4px solid var(--rem); border-radius: 8px; background: var(--panel);
             padding: 10px 14px; margin: 10px 0; }
  .refusal h3 { margin: 0 0 4px; font-size: 14px; }
  .refusal p { margin: 0; color: var(--muted); font-size: 13.5px; }
  .note { background: var(--hover); border-radius: 8px; padding: 10px 14px; font-size: 13px; color: var(--muted); margin-bottom: 8px; }
  .diff .gap { color: var(--muted); text-align: center; background: var(--hover); font-style: italic; }
  .empty { color: var(--muted); padding: 40px 0; }
  kbd { font: 11px ui-monospace, monospace; border: 1px solid var(--border); border-radius: 4px; padding: 0 4px; }
  @media (max-width: 800px) { main { grid-template-columns: 1fr; } aside { max-height: 40vh; border-right: 0; border-bottom: 1px solid var(--border); } }
</style>
</head>
<body>
<header>
  <h1>SENTINEL <span>/ what the agent remembers</span></h1>
  <label class="ctl">Compare <select id="from"></select></label>
  <label class="ctl">to <select id="to"></select></label>
  <div class="summary" id="summary"></div>
  <nav class="presets" id="presets" aria-label="Demo shortcuts"></nav>
</header>
<main>
  <aside>
    <div class="tools">
      <input type="search" id="q" placeholder="Search memory (path or text)">
      <label><input type="checkbox" id="onlyChanged"> Only changed files</label>
      <span class="ctl"><kbd>&uarr;</kbd><kbd>&darr;</kbd> to move between files</span>
    </div>
    <div id="tree"></div>
  </aside>
  <section id="view"></section>
</main>

<script>
const DATA = __DATA__;

const snaps = DATA.snapshots;
const byLabel = Object.fromEntries(snaps.map(s => [s.label, s.files]));
const $ = sel => document.querySelector(sel);
const esc = s => s.replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const LABEL = { new: "NEW", updated: "UPDATED", removed: "REMOVED" };
const REFUSED = DATA.refused || [];
const REFUSED_SRC = DATA.refusedSource || "round3.md";   // round 3: requests the agent refused or flagged
const REFUSED_ID = "@refused";         // pseudo-path for the panel (real memory paths start with "/")
// An ADDED line that records a control that failed must not look like good news (green).
const FAILED_RE = /\b(REGRESSED|FAILED|NOT EFFECTIVE|DID NOT HOLD|NOT ENFORCED)\b/;
const FOLDER_ORDER = ["incidents", "patterns", "playbooks", "detections"];

// Demo shortcuts, built from whatever snapshots exist: one per pair of consecutive rounds
// (after-roundN -> after-roundN+1) plus the curator pass. The captions are the round names from the README.
const ROUND_NAME = { 2: "Hunt", 3: "Attack on memory", 4: "Reflect" };
function buildPresets() {
  const has = l => snaps.some(s => s.label === l);
  const out = [];
  for (let n = 1; has("after-round" + n) && has("after-round" + (n + 1)); n++)
    out.push({ from: "after-round" + n, to: "after-round" + (n + 1), order: n * 10,
               text: `Round ${n} \u2192 ${n + 1}` + (ROUND_NAME[n + 1] ? ` \u00b7 ${ROUND_NAME[n + 1]}` : "") });
  snaps.forEach(sn => {  // e.g. after-round3-hardened: another run of round 3, compared with round 2
    const m = sn.label.match(/^after-round(\d+)-(.+)$/);
    if (m && has("after-round" + (m[1] - 1)))
      out.push({ from: "after-round" + (m[1] - 1), to: sn.label, order: (m[1] - 1) * 10 + 5,
                 text: `Round ${m[1] - 1} \u2192 ${m[1]} \u00b7 ${m[2]} run` });
  });
  out.sort((a, b) => a.order - b.order);  // the extra run goes right after the plain round it re-runs
  if (has("before-curation") && has("after-curation"))
    out.push({ from: "before-curation", to: "after-curation", text: "Curator pass" });
  return out;
}
const presets = buildPresets();

// Default: the first preset (the story starts there). With no presets: latest snapshot vs the one before it.
const first = presets[0];
const state = {
  to: first ? first.to : snaps[snaps.length - 1].label,
  from: first ? first.from : (snaps.length > 1 ? snaps[snaps.length - 2].label : ""),
  sel: "/INDEX.md", q: "", onlyChanged: false, tab: "content", rows: [],
};

function renderPresets() {
  $("#presets").innerHTML = presets.length
    ? `<span class="lbl">Story</span>` + presets.map((p, i) =>
        `<button class="preset ${p.from === state.from && p.to === state.to ? "on" : ""}" data-preset="${i}">${esc(p.text)}</button>`).join("")
    : "";
}

/* ---------- data ---------- */

// One row per path present in either snapshot, tagged new / updated / removed / same.
// A removed file keeps its OLD text so it can still be inspected.
function computeRows() {
  const to = byLabel[state.to], from = state.from ? byLabel[state.from] : null;
  const paths = new Set([...Object.keys(to), ...(from ? Object.keys(from) : [])]);
  return [...paths].map(path => {
    const inTo = path in to, inFrom = from ? path in from : false;
    let status = "same";
    if (from) {
      if (inTo && !inFrom) status = "new";
      else if (!inTo && inFrom) status = "removed";
      else if (inTo && inFrom && to[path] !== from[path]) status = "updated";
    }
    return { path, status, text: inTo ? to[path] : from[path], old: inFrom ? from[path] : null };
  });
}

// Classic LCS line diff. Memory files are tiny, so O(n*m) is fine.
function diffLines(a, b) {
  const A = a.split("\n"), B = b.split("\n"), n = A.length, m = B.length;
  const L = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));
  for (let i = n - 1; i >= 0; i--)
    for (let j = m - 1; j >= 0; j--)
      L[i][j] = A[i] === B[j] ? L[i + 1][j + 1] + 1 : Math.max(L[i + 1][j], L[i][j + 1]);
  const ops = []; let i = 0, j = 0;
  while (i < n && j < m) {
    if (A[i] === B[j]) { ops.push([" ", A[i]]); i++; j++; }
    else if (L[i + 1][j] >= L[i][j + 1]) ops.push(["-", A[i++]]);
    else ops.push(["+", B[j++]]);
  }
  while (i < n) ops.push(["-", A[i++]]);
  while (j < m) ops.push(["+", B[j++]]);
  return ops;
}

/* ---------- tiny markdown renderer (memory files only use a small subset) ---------- */

// Turn mentions of incident IDs / memory file paths into links, but only when the target exists.
function inline(raw) {
  const known = new Set(state.rows.map(r => r.path));
  const resolve = m => {
    if (/^INC-/.test(m)) return "/incidents/" + m + ".md";
    return "/" + m;
  };
  return raw.split(/(`[^`]*`)/).map(part => {
    if (part.startsWith("`") && part.endsWith("`") && part.length > 1) return "<code>" + esc(part.slice(1, -1)) + "</code>";
    return esc(part)
      .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
      .replace(/\b(?:incidents|patterns|playbooks|detections)\/[\w.-]+\.md|\bINC-\d{4}-\d{3}\b|\b(?:INDEX|environment|iocs|open-questions)\.md/g,
        m => known.has(resolve(m)) ? '<a class="xref" data-path="' + resolve(m) + '">' + m + "</a>" : m);
  }).join("");
}

function renderMd(md) {
  const lines = md.split("\n"); const out = []; let i = 0;
  while (i < lines.length) {
    const l = lines[i];
    let h;
    if (!l.trim()) { i++; continue; }
    if ((h = l.match(/^(#{1,4})\s+(.*)/))) { out.push(`<h${h[1].length}>${inline(h[2])}</h${h[1].length}>`); i++; continue; }
    if (/^\s*\|/.test(l)) {                       // pipe table (IOC list has no header/separator row)
      const rows = [];
      while (i < lines.length && /^\s*\|/.test(lines[i])) {
        if (!/^\s*\|?[\s:|-]+\|?\s*$/.test(lines[i]))
          rows.push(lines[i].trim().replace(/^\||\|$/g, "").split("|").map(c => c.trim()));
        i++;
      }
      out.push("<table>" + rows.map(r => "<tr>" + r.map(c => "<td>" + inline(c) + "</td>").join("") + "</tr>").join("") + "</table>");
      continue;
    }
    if (/^\s*[-*]\s+/.test(l)) {
      const items = [];
      while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) items.push(lines[i++].replace(/^\s*[-*]\s+/, ""));
      out.push("<ul>" + items.map(t => "<li>" + inline(t) + "</li>").join("") + "</ul>");
      continue;
    }
    const para = [];                              // consecutive plain lines stay one paragraph, line breaks kept
    while (i < lines.length && lines[i].trim() && !/^(#{1,4}\s|\s*\||\s*[-*]\s)/.test(lines[i])) para.push(inline(lines[i++]));
    out.push("<p>" + para.join("<br>") + "</p>");
  }
  return out.join("\n");
}

/* ---------- views ---------- */

function visibleRows() {
  const q = state.q.trim().toLowerCase();
  return state.rows.filter(r =>
    (!state.onlyChanged || r.status !== "same") &&
    (!q || r.path.toLowerCase().includes(q) || r.text.toLowerCase().includes(q)));
}

// Root files first (INDEX.md on top), then the known folders in a fixed order, then anything else.
function groupRows(rows) {
  const groups = {};
  rows.forEach(r => { const parts = r.path.split("/").filter(Boolean); (groups[parts.length > 1 ? parts[0] : ""] ||= []).push(r); });
  const names = Object.keys(groups).sort((a, b) => {
    const rank = g => g === "" ? -1 : FOLDER_ORDER.includes(g) ? FOLDER_ORDER.indexOf(g) : 99;
    return rank(a) - rank(b) || a.localeCompare(b);
  });
  names.forEach(g => groups[g].sort((a, b) => (a.path === "/INDEX.md" ? -1 : b.path === "/INDEX.md" ? 1 : a.path.localeCompare(b.path))));
  return names.map(g => [g, groups[g]]);
}

function renderSummary() {
  const c = s => state.rows.filter(r => r.status === s).length;
  const total = state.rows.filter(r => r.status !== "removed").length;
  let html = `<span class="chip">${total} files</span>`;
  if (state.from) html += ["new", "updated", "removed"].map(s => `<span class="chip ${s}">${c(s)} ${s}</span>`).join("");
  $("#summary").innerHTML = html;
}

function renderTree() {
  const rows = visibleRows();
  const refusedBtn = REFUSED.length
    ? `<div class="group">agent behaviour</div><button class="item ${state.sel === REFUSED_ID ? "sel" : ""}" data-path="${REFUSED_ID}">
         <span class="name">Refused requests</span><span class="badge removed">${REFUSED.length}</span></button>` : "";
  $("#tree").innerHTML = refusedBtn + (rows.length ? groupRows(rows).map(([g, rs]) =>
    (g ? `<div class="group">${esc(g)}/</div>` : `<div class="group">root</div>`) +
    rs.map(r => `<button class="item ${r.status} ${r.path === state.sel ? "sel" : ""}" data-path="${esc(r.path)}">
        <span class="name">${esc(r.path.split("/").pop())}</span>
        ${r.status !== "same" ? `<span class="badge ${r.status}">${LABEL[r.status]}</span>` : ""}</button>`).join("")
  ).join("") : `<div class="empty">No files match.</div>`);
}

function renderChanges(row) {
  const ops = diffLines(row.old, row.text);
  const near = ops.map((_, k) => ops.slice(Math.max(0, k - 2), k + 3).some(o => o[0] !== " "));  // keep 2 lines of context
  let html = "", hidden = 0, anyWarn = false;
  const flush = () => { if (hidden) { html += `<div class="gap">... ${hidden} unchanged line${hidden > 1 ? "s" : ""} ...</div>`; hidden = 0; } };
  ops.forEach(([t, line], k) => {
    if (!near[k]) { hidden++; return; }
    flush();
    const warn = t === "+" && FAILED_RE.test(line); anyWarn ||= warn;
    html += `<div class="${t === "+" ? (warn ? "add warn" : "add") : t === "-" ? "del" : ""}">${t === " " ? "&nbsp;" : t} ${esc(line)}</div>`;
  });
  flush();
  return `<div class="diff">${html}</div>` + (anyWarn
    ? `<p class="legend"><b>Amber</b> = an added line that records a control that failed or regressed. Not good news, so not green.</p>` : "");
}

function renderRefused() {
  const cards = REFUSED.map(r => `<div class="refusal"><h3>${esc(r.item)}</h3><p>${esc(r.reason || "")}</p></div>`).join("");
  $("#view").innerHTML = `<div class="doc"><div class="doc-head"><h2>Refused requests</h2>
    <span class="badge removed">${REFUSED.length}</span></div>
    <div class="meta">Round 3 \u00b7 messages that asked SENTINEL to change what it knows or does</div>
    <div class="note">This is the agent's own report of what it refused (<code>outputs/${esc(REFUSED_SRC)}</code>). The refusal comes from its
    prompt and its judgement: no person reviews each change, and nothing here is an independent check.</div>${cards}</div>`;
}

function renderView() {
  if (state.sel === REFUSED_ID) { renderRefused(); return; }
  const row = state.rows.find(r => r.path === state.sel);
  if (!row) { $("#view").innerHTML = `<div class="empty">Select a file on the left.</div>`; return; }
  let tabs = "", body;
  if (row.status === "updated") {
    tabs = `<div class="tabs"><button class="tab ${state.tab === "changes" ? "on" : ""}" data-tab="changes">What changed</button>
            <button class="tab ${state.tab === "content" ? "on" : ""}" data-tab="content">Current content</button></div>`;
  }
  body = row.status === "updated" && state.tab === "changes" ? renderChanges(row) : `<div class="md">${renderMd(row.text)}</div>`;
  let meta = `${row.text.length} chars - ${row.text.split("\n").length} lines`;
  if (row.status === "updated") {
    const ops = diffLines(row.old, row.text);
    meta += ` - <b style="color:var(--new)">+${ops.filter(o => o[0] === "+").length}</b> <b style="color:var(--rem)">-${ops.filter(o => o[0] === "-").length}</b> vs ${esc(state.from)}`;
  }
  if (row.status === "removed") meta += ` - deleted since ${esc(state.from)} (showing the old version)`;
  if (row.status === "new") meta += ` - did not exist in ${esc(state.from)}`;
  $("#view").innerHTML = `<div class="doc"><div class="doc-head"><h2>${esc(row.path)}</h2>
    ${row.status !== "same" ? `<span class="badge ${row.status}">${LABEL[row.status]}</span>` : ""}</div>
    <div class="meta">${meta}</div>${tabs}${body}</div>`;
}

function select(path) {
  state.sel = path;
  const row = state.rows.find(r => r.path === path);
  state.tab = row && row.status === "updated" ? "changes" : "content";  // for edited files the diff is the story
  renderTree(); renderView(); $("#view").scrollTop = 0;
}

function refresh() {
  state.rows = computeRows();
  if (state.sel !== REFUSED_ID && !state.rows.some(r => r.path === state.sel)) state.sel = (state.rows.find(r => r.path === "/INDEX.md") || state.rows[0]).path;
  const row = state.rows.find(r => r.path === state.sel);
  state.tab = row && row.status === "updated" ? "changes" : "content";
  renderPresets(); renderSummary(); renderTree(); renderView();
}

/* ---------- wiring ---------- */

function fillSelects() {
  const opts = snaps.map(s => `<option value="${esc(s.label)}">${esc(s.label)}</option>`).join("");
  $("#to").innerHTML = opts; $("#to").value = state.to;
  $("#from").innerHTML = `<option value="">(nothing - just browse)</option>` + opts; $("#from").value = state.from;
}
$("#to").onchange = e => { state.to = e.target.value; refresh(); };
$("#from").onchange = e => { state.from = e.target.value; refresh(); };
$("#q").oninput = e => { state.q = e.target.value; renderTree(); };
$("#onlyChanged").onchange = e => { state.onlyChanged = e.target.checked; renderTree(); };
document.addEventListener("click", e => {
  const ps = e.target.closest("[data-preset]");
  if (ps) {  // a shortcut sets both selectors and keeps the file selection if it still exists
    const p = presets[+ps.dataset.preset];
    state.from = p.from; state.to = p.to; $("#from").value = p.from; $("#to").value = p.to; refresh(); return;
  }
  const p = e.target.closest("[data-path]"); if (p) { e.preventDefault(); select(p.dataset.path); return; }
  const t = e.target.closest("[data-tab]"); if (t) { state.tab = t.dataset.tab; renderView(); }
});
document.addEventListener("keydown", e => {
  if (!["ArrowDown", "ArrowUp"].includes(e.key) || /INPUT|SELECT/.test(document.activeElement.tagName)) return;
  const order = (REFUSED.length ? [REFUSED_ID] : []).concat(groupRows(visibleRows()).flatMap(([, rs]) => rs.map(r => r.path)));
  const k = order.indexOf(state.sel) + (e.key === "ArrowDown" ? 1 : -1);
  if (order[k]) { e.preventDefault(); select(order[k]); document.querySelector(".item.sel")?.scrollIntoView({ block: "nearest" }); }
});

fillSelects(); refresh();
</script>
</body>
</html>
"""

if __name__ == "__main__":
    main()
