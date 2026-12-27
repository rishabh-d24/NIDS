// Network Threat Monitor (python -m nids dashboard): asks the local server for /api/data
// every few seconds and draws the charts with plain SVG. All text from the files is set
// with textContent, never as HTML, so an alert message can never become part of the page.
"use strict";

const SVG_NS = "http://www.w3.org/2000/svg";
// Each built-in rule keeps its colour slot, whichever rules are present (colour follows the rule).
const RULE_SLOTS = { port_scan: "s1", syn_flood: "s2", icmp_flood: "s3", arp_spoof: "s4", ml_flow: "s5" };
// Names shown on the page; the alert file keeps the rule ids (other rules show their id).
const RULE_NAMES = { port_scan: "Port scan", syn_flood: "SYN flood", icmp_flood: "ICMP flood",
                     arp_spoof: "ARP spoofing", ml_flow: "ML model" };
const SEVERITY = {
  high: { icon: "▲", label: "High" },
  medium: { icon: "◆", label: "Medium" },
  low: { icon: "●", label: "Low" },
};

let current = null;   // the last data drawn
let lastVersion = null;
let paused = false;
let timer = null;

// --- small helpers ----------------------------------------------------------------------

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = text;
  return e;
}

function svg(tag, attrs) {
  const e = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, String(v));
  return e;
}

function svgText(attrs, text) {
  const t = svg("text", attrs);
  t.textContent = text;
  return t;
}

const slotOf = (rule) => RULE_SLOTS[rule] || "s-other";
const ruleName = (rule) => RULE_NAMES[rule] || rule;
const fmt = (n) => Number(n).toLocaleString("en-US");
const fmtTick = (v) => (v >= 10000 ? fmt(v / 1000) + "K" : fmt(v));
const pct = (n, total) => (total ? (100 * n / total).toFixed(n === total ? 0 : 1) + "%" : "0%");

function truncate(text, maxChars) {
  return text.length <= maxChars ? text : text.slice(0, Math.max(1, maxChars - 1)) + "…";
}

function swatch(slot) {
  return el("span", "sw " + slot);
}

// --- tooltip ------------------------------------------------------------------------------

const tip = document.getElementById("tooltip");

function showTip(x, y, build) {
  tip.replaceChildren();
  build(tip);
  tip.hidden = false;
  const r = tip.getBoundingClientRect();
  let left = x + 14;
  let top = y + 14;
  if (left + r.width > window.innerWidth - 8) left = x - r.width - 14;
  if (top + r.height > window.innerHeight - 8) top = y - r.height - 14;
  tip.style.left = Math.max(8, left) + "px";
  tip.style.top = Math.max(8, top) + "px";
}

function hideTip() {
  tip.hidden = true;
}

function hoverable(target, label, build) {
  target.setAttribute("tabindex", "0");
  target.setAttribute("aria-label", label);
  target.addEventListener("pointermove", (e) => showTip(e.clientX, e.clientY, build));
  target.addEventListener("pointerleave", hideTip);
  target.addEventListener("focus", () => {
    const r = target.getBoundingClientRect();
    showTip(r.left + r.width / 2, r.top, build);
  });
  target.addEventListener("blur", hideTip);
}

function tipTitle(t, text) { t.append(el("div", "t-title", text)); }
function tipNote(t, text) { t.append(el("div", "t-note", text)); }
function tipRow(t, slot, name, value) {
  const row = el("div", "t-row");
  if (slot) row.append(swatch(slot));
  row.append(el("span", null, name), el("span", "t-val", fmt(value)));
  t.append(row);
}

// --- chart pieces --------------------------------------------------------------------------

function niceTicks(max, target = 4) {
  if (max <= 0) return { top: 1, ticks: [0, 1] };
  const raw = max / target;
  const mag = Math.pow(10, Math.floor(Math.log10(raw)));
  let step = [1, 2, 5, 10].map((m) => m * mag).find((s) => s >= raw);
  step = Math.max(1, Math.round(step)); // counts are whole numbers
  const top = Math.ceil(max / step) * step;
  const ticks = [];
  for (let v = 0; v <= top; v += step) ticks.push(v);
  return { top, ticks };
}

// Column with a 4px rounded top, square at the baseline.
function roundedTop(x, y, w, h) {
  const r = Math.min(4, w / 2, h);
  return `M${x},${y + h} L${x},${y + r} Q${x},${y} ${x + r},${y} L${x + w - r},${y} ` +
         `Q${x + w},${y} ${x + w},${y + r} L${x + w},${y + h} Z`;
}

function rectPath(x, y, w, h) {
  return `M${x},${y} h${w} v${h} h${-w} Z`;
}

// Bar with a 4px rounded right end, square at the baseline on the left.
function roundedRight(x, y, w, h) {
  const r = Math.min(4, h / 2, w);
  return `M${x},${y} L${x + w - r},${y} Q${x + w},${y} ${x + w},${y + r} L${x + w},${y + h - r} ` +
         `Q${x + w},${y + h} ${x + w - r},${y + h} L${x},${y + h} Z`;
}

function emptyNote(container, text) {
  container.replaceChildren(el("p", "empty", text));
}

function makeTable(container, headers, rows, numeric) {
  const table = el("table");
  const head = el("tr");
  headers.forEach((h, i) => head.append(el("th", numeric[i] ? "num" : null, h)));
  table.append(el("thead"));
  table.firstChild.append(head);
  const body = el("tbody");
  for (const row of rows) {
    const tr = el("tr");
    row.forEach((cell, i) => tr.append(el("td", numeric[i] ? "num" : null, numeric[i] ? fmt(cell) : cell)));
    body.append(tr);
  }
  table.append(body);
  container.replaceChildren(table);
}

// Stacked columns: alerts per time interval, one colour per rule.
function drawTimeline(container, tl, rules) {
  const buckets = tl.buckets;
  if (!buckets.length) return emptyNote(container, "No alerts yet.");
  const W = Math.max(320, container.clientWidth);
  const H = 240;
  const m = { top: 12, right: 12, bottom: 26, left: 44 };
  const pw = W - m.left - m.right;
  const ph = H - m.top - m.bottom;
  const maxTotal = Math.max(...buckets.map((b) => b.total));
  const { top, ticks } = niceTicks(maxTotal);
  const y = (v) => m.top + ph - (v / top) * ph;

  const s = svg("svg", {
    width: W, height: H, viewBox: `0 0 ${W} ${H}`, role: "img",
    "aria-label": `Alerts over time: ${buckets.length} intervals of ${tl.bucket_text}, ` +
                  `at most ${maxTotal} alerts in one interval. The table view lists every interval.`,
  });
  for (const t of ticks) {
    const yy = Math.round(y(t)) + 0.5;
    s.append(svg("line", { x1: m.left, x2: W - m.right, y1: yy, y2: yy, class: t === 0 ? "axis" : "grid" }));
    s.append(svgText({ x: m.left - 6, y: yy + 4, "text-anchor": "end", class: "tick" }, fmtTick(t)));
  }

  const band = pw / buckets.length;
  const bw = Math.max(2, Math.min(24, band * 0.7));
  const labelEvery = Math.max(1, Math.ceil(buckets.length / Math.max(1, Math.floor(pw / 72))));
  buckets.forEach((b, i) => {
    const cx = m.left + band * i + band / 2;
    const x = cx - bw / 2;
    const present = rules.filter((r) => b.counts[r] > 0);
    let base = y(0);
    present.forEach((r, j) => {
      const h = (b.counts[r] / top) * ph;
      const bottom = j === 0 ? base : base - 2; // 2px surface gap between segments
      const segTop = base - h;
      const hh = Math.max(1, bottom - segTop);
      const d = j === present.length - 1 ? roundedTop(x, bottom - hh, bw, hh) : rectPath(x, bottom - hh, bw, hh);
      s.append(svg("path", { d, class: slotOf(r) }));
      base = segTop;
    });
    if (i % labelEvery === 0) {
      s.append(svgText({ x: cx, y: H - 8, "text-anchor": "middle", class: "xtick" }, b.label));
    }
    const hit = svg("rect", { x: m.left + band * i, y: m.top, width: band, height: ph, class: "hit" });
    hoverable(hit, `${b.title}: ${b.total} alerts`, (t) => {
      tipTitle(t, b.title);
      if (!present.length) return tipNote(t, "No alerts");
      present.forEach((r) => tipRow(t, slotOf(r), ruleName(r), b.counts[r]));
      if (present.length > 1) tipRow(t, null, "Total", b.total);
    });
    s.append(hit);
  });
  container.replaceChildren(s);
}

// Horizontal bars: one row per item, value at the tip.
function drawBars(container, items, opts) {
  if (!items.length) return emptyNote(container, opts.empty || "Nothing yet.");
  const label = opts.label || ((name) => name);
  const W = Math.max(280, container.clientWidth);
  const rowH = 28;
  const barH = 16;
  // Label column as wide as the longest name (about 7 px a character), at most 40% of the chart.
  const longest = Math.max(...items.map((d) => label(d.name).length));
  const labelW = Math.min(Math.round(W * 0.4), Math.max(48, Math.ceil(longest * 7) + 14));
  const valueW = 64;
  const H = items.length * rowH + 6;
  const pw = W - labelW - valueW;
  const max = Math.max(...items.map((d) => d.count));
  const total = opts.total ?? items.reduce((a, d) => a + d.count, 0);
  const maxChars = Math.floor((labelW - 12) / 6.6);

  const s = svg("svg", { width: W, height: H, viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": opts.aria });
  s.append(svg("line", { x1: labelW + 0.5, x2: labelW + 0.5, y1: 2, y2: H - 2, class: "axis" }));
  items.forEach((d, i) => {
    const rowTop = 3 + i * rowH;
    const yTop = rowTop + (rowH - barH) / 2;
    s.append(svgText({ x: labelW - 8, y: yTop + barH / 2 + 4, "text-anchor": "end", class: "label" },
                     truncate(label(d.name), maxChars)));
    const w = Math.max(2, (d.count / max) * pw);
    s.append(svg("path", { d: roundedRight(labelW + 1, yTop, w, barH), class: opts.slot(d.name) }));
    s.append(svgText({ x: labelW + 1 + w + 6, y: yTop + barH / 2 + 4, class: "value" }, fmt(d.count)));
    const hit = svg("rect", { x: 0, y: rowTop, width: W, height: rowH, class: "hit" });
    hoverable(hit, `${label(d.name)}: ${d.count}`, (t) => {
      tipTitle(t, label(d.name));
      tipRow(t, opts.slot(d.name), opts.unit, d.count);
      tipNote(t, `${pct(d.count, total)} of ${fmt(total)}`);
    });
    s.append(hit);
  });
  container.replaceChildren(s);
}

// --- the page sections ---------------------------------------------------------------------

function tile(label, value, opts = {}) {
  const t = el("div", "tile" + (opts.hero ? " big" : "") + (opts.severity ? " tile-" + opts.severity : ""));
  const lab = el("div", "label");
  if (opts.severity) {
    const sev = SEVERITY[opts.severity];
    const span = el("span", "sev sev-" + opts.severity);
    span.append(el("span", "icon", sev.icon), document.createTextNode(label));
    lab.append(span);
  } else {
    lab.textContent = label;
  }
  t.append(lab, el("div", "value", fmt(value)));
  if (opts.note) t.append(el("div", "note", opts.note));
  return t;
}

function drawTiles(a, flows) {
  const tiles = document.getElementById("tiles");
  const mlCount = (a.by_rule.find((r) => r.name === "ml_flow") || { count: 0 }).count;
  const items = [
    tile("Total alerts", a.total, { hero: true, note: a.time_range || "none yet" }),
    tile("High", a.by_severity.high, { severity: "high" }),
    tile("Medium", a.by_severity.medium, { severity: "medium" }),
    tile("Low", a.by_severity.low, { severity: "low" }),
    tile("ML model alerts", mlCount, { note: "flows it scored as attacks" }),
  ];
  if (flows) {
    const note = !flows.exists ? "no file yet" : flows.format ? `connections, ${flows.format} format` : "none written yet";
    items.push(tile("Flows", flows.total, { note }));
  }
  tiles.replaceChildren(...items);
}

// One line under the title: the highest severity present, with its icon (never colour alone).
function drawLevel(a) {
  const level = document.getElementById("level");
  let cls = "level-none", icon = "○", head = "Waiting for alerts", rest = " · the page updates by itself";
  const s = a.by_severity;
  if (a.error) {
    [cls, icon, head, rest] = ["level-medium", "◆", "Cannot read the alerts file", " · see the note below"];
  } else if (a.exists) {
    const parts = ["high", "medium", "low"].filter((k) => s[k]).map((k) => `${fmt(s[k])} ${k}`);
    if (s.high) [cls, icon, head] = ["level-high", "▲", "High-severity alerts"];
    else if (s.medium) [cls, icon, head] = ["level-medium", "◆", "Medium-severity alerts"];
    else if (s.low) [cls, icon, head] = ["level-low", "●", "Low-severity alerts"];
    else [cls, icon, head] = ["level-clear", "✓", "All clear"];
    rest = a.total ? ` · ${fmt(a.total)} in total (${parts.join(", ")})` : " · no alerts in this file";
  }
  level.className = "level " + cls;
  level.replaceChildren(el("span", "icon", icon), el("strong", null, head), document.createTextNode(rest));
}

function drawNotice(data) {
  const box = document.getElementById("notice");
  const lines = [];
  const a = data.alerts;
  if (!a.exists) {
    lines.push(`No alerts file yet at ${a.file}. Make one with "python -m nids read FILE" or ` +
               `"python -m nids live"; this page updates by itself when it appears.`);
  }
  if (a.error) lines.push(`Could not read the alerts file: ${a.error}`);
  if (a.bad_lines) lines.push(`${a.bad_lines} line(s) in the alerts file could not be read and were skipped.`);
  const f = data.flows;
  if (f && !f.exists) lines.push(`No flows file yet at ${f.file}.`);
  if (f && f.error) lines.push(`Could not read the flows file: ${f.error}`);
  box.replaceChildren(...lines.map((text) => {
    const p = el("p");
    p.append(el("span", "icon", "◆"), document.createTextNode(text));
    return p;
  }));
  box.hidden = lines.length === 0;
}

function drawLegend(rules) {
  const legend = document.getElementById("timeline-legend");
  legend.replaceChildren(...rules.map((r) => {
    const item = el("span", "legend-item");
    item.append(swatch(slotOf(r)), el("span", null, ruleName(r)));
    return item;
  }));
}

function drawAlertsTable(a) {
  const select = document.getElementById("rule-filter");
  const chosen = select.value || "";
  select.replaceChildren(new Option("All", ""), ...a.rules.map((r) => new Option(ruleName(r), r)));
  select.value = a.rules.includes(chosen) ? chosen : "";
  const rows = a.latest.filter((r) => !select.value || r.rule === select.value);

  const sub = document.getElementById("alerts-sub");
  const container = document.getElementById("alerts-table");
  if (!a.latest.length) {
    sub.textContent = "";
    return emptyNote(container, "No alerts yet.");
  }
  const shown = a.latest.length < a.total ? `the latest ${fmt(a.latest.length)} of ${fmt(a.total)}` : `all ${fmt(a.total)}`;
  sub.textContent = `Newest first; ${shown} alerts` + (select.value ? `, ${fmt(rows.length)} from ${ruleName(select.value)}` : "");

  const table = el("table");
  const head = el("tr");
  for (const h of ["Time", "Severity", "Detector", "Source", "Destination", "Message"]) head.append(el("th", null, h));
  const thead = el("thead");
  thead.append(head);
  const body = el("tbody");
  for (const r of rows) {
    const tr = el("tr");
    tr.append(el("td", "time", r.time));
    const sevCell = el("td");
    const sev = SEVERITY[r.severity];
    if (sev) {
      const span = el("span", "sev sev-" + r.severity);
      span.append(el("span", "icon", sev.icon), document.createTextNode(sev.label));
      sevCell.append(span);
    } else {
      sevCell.textContent = r.severity || "?";
    }
    const ruleCell = el("td");
    const rc = el("span", "rule-cell");
    rc.append(swatch(slotOf(r.rule)), el("span", null, ruleName(r.rule)));
    ruleCell.append(rc);
    tr.append(sevCell, ruleCell, el("td", "addr", r.src_ip), el("td", "addr", r.dst_ip), el("td", "msg", r.message));
    body.append(tr);
  }
  table.append(thead, body);
  container.replaceChildren(table);
}

function render(data) {
  hideTip();
  const a = data.alerts;
  const f = data.flows;
  document.getElementById("files").textContent =
    `Alerts file: ${a.file}` + (f ? ` · Flows file: ${f.file}` : "");
  drawNotice(data);
  drawLevel(a);
  drawTiles(a, f);

  const tl = a.timeline;
  document.getElementById("timeline-sub").textContent =
    tl.buckets.length ? `Alerts per ${tl.bucket_text}, by detector` : "";
  drawLegend(a.rules);
  drawTimeline(document.getElementById("timeline-chart"), tl, a.rules);
  makeTable(document.getElementById("timeline-table"),
            ["Interval starting", ...a.rules.map(ruleName), "Total"],
            tl.buckets.map((b) => [b.title, ...a.rules.map((r) => b.counts[r]), b.total]),
            [false, ...a.rules.map(() => true), true]);

  drawBars(document.getElementById("rules-chart"), a.by_rule,
           { slot: slotOf, label: ruleName, unit: "Alerts", total: a.total, empty: "No alerts yet.",
             aria: "Alerts by detector" });
  makeTable(document.getElementById("rules-table"), ["Detector", "Alerts"],
            a.by_rule.map((d) => [ruleName(d.name), d.count]), [false, true]);

  drawBars(document.getElementById("sources-chart"), a.top_sources,
           { slot: () => "s1", unit: "Alerts", total: a.total, empty: "No alerts yet.",
             aria: "Addresses that triggered the most alerts" });
  makeTable(document.getElementById("sources-table"), ["Source", "Alerts"],
            a.top_sources.map((d) => [d.name, d.count]), [false, true]);

  drawAlertsTable(a);

  const flowsSection = document.getElementById("flows-section");
  flowsSection.hidden = !f;
  if (f) {
    document.getElementById("flows-sub").textContent = f.exists && !f.error
      ? `${fmt(f.total)} flows (connections) recorded, ${f.format} format`
      : "";
    drawBars(document.getElementById("protocols-chart"), f.by_protocol,
             { slot: () => "s1", unit: "Flows", total: f.total, empty: "No flows yet.", aria: "Flows by protocol" });
    makeTable(document.getElementById("protocols-table"), ["Protocol", "Flows"],
              f.by_protocol.map((d) => [d.name, d.count]), [false, true]);
    drawBars(document.getElementById("ports-chart"), f.top_ports,
             { slot: () => "s1", unit: "Flows", total: f.total, empty: "No TCP or UDP flows yet.",
               aria: "Top destination ports" });
    makeTable(document.getElementById("ports-table"), ["Port", "Flows"],
              f.top_ports.map((d) => [d.name, d.count]), [false, true]);
  }
}

// --- refreshing ---------------------------------------------------------------------------

// state: "live", "paused" or "offline" (the dot's colour; the words say the same).
function setStatus(text, state) {
  document.getElementById("status").textContent = text;
  document.getElementById("live").className = "live is-" + state;
}

async function refresh() {
  try {
    const response = await fetch("/api/data", { cache: "no-store" });
    if (!response.ok) throw new Error("HTTP " + response.status);
    const data = await response.json();
    const every = data.refresh_seconds;
    const time = new Date().toLocaleTimeString();
    if (paused) setStatus(`Paused · updated ${time}`, "paused");
    else setStatus(`Live · updated ${time} · every ${every} s`, "live");
    if (data.version !== lastVersion) {
      lastVersion = data.version;
      current = data;
      render(data);
    }
  } catch (e) {
    setStatus("Offline: cannot reach the dashboard server. Is it still running?", "offline");
  }
}

function schedule() {
  clearTimeout(timer);
  if (paused) return;
  const seconds = (current && current.refresh_seconds) || 5;
  timer = setTimeout(async () => {
    await refresh();
    schedule();
  }, seconds * 1000);
}

document.getElementById("pause").addEventListener("click", (e) => {
  paused = !paused;
  e.currentTarget.textContent = paused ? "Resume" : "Pause";
  if (paused) {
    clearTimeout(timer);
    setStatus("Paused", "paused");
  } else {
    refresh().then(schedule);
  }
});

document.getElementById("rule-filter").addEventListener("change", () => {
  if (current) drawAlertsTable(current.alerts);
});

let resizeTimer = null;
window.addEventListener("resize", () => {
  clearTimeout(resizeTimer);
  resizeTimer = setTimeout(() => current && render(current), 150);
});

refresh().then(schedule);
