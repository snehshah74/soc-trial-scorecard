'use strict';
// SOC trial scorecard: scores AI SOC analyst trials side by side against the buyer's own answer key.
// The buyer replays alerts its team already closed to each vendor, then sends four things: the answer key, every
// vendor's verdicts, the trial plan (prose) and what each vendor's trial report claims (prose).
// This file does every check and every number: answer key problems, scope, accuracy, missed confirmed threats,
// end-to-end coverage (low and medium severity included), time to verdict against Tier 1 on the same alerts,
// evidence behind each verdict, the pass/fail floors and the weighted pick.
// The model only reads prose: the plan into floors and scope, the reports into claims, and the reasoning behind each
// wrong verdict into a cause. Nothing it says reaches the result without passing validate().

const S = require('./sample');
const MAX = { key: 20000, verdicts: 20000, lines: 300 };

// The published floors this scorecard starts from, and the two speed numbers the guide leaves open.
const FLOORS = {
  accuracy_min: { label: 'Verdict accuracy', value: 90, unit: '%', origin: 'guide floor' },
  max_missed: { label: 'Missed confirmed threats', value: 0, unit: '', origin: 'guide floor' },
  coverage_min: { label: 'End-to-end coverage', value: 95, unit: '%', origin: 'guide floor' },
  speed_ratio: { label: 'Median time vs Tier 1', value: 0.5, unit: 'x', origin: 'default here (the guide says "materially faster")' },
  slower_share_max: { label: 'Verdicts slower than Tier 1', value: 10, unit: '%', origin: 'default here (the guide says "consistent")' },
  evidence_min: { label: 'Verdicts with an evidence chain', value: 100, unit: '%', origin: 'guide floor' },
};
const METRICS = { accuracy_pct: 'verdict accuracy', coverage_pct: 'alerts handled end to end', median_minutes: 'median minutes to verdict', mean_minutes: 'average minutes to verdict', missed_threats: 'missed threats', evidence_pct: 'verdicts with evidence' };
const CAUSES = ['missing context', 'wrong context', 'stopped early', 'wrong data source', 'reasoning contradicts verdict', 'no evidence', 'answer key may be wrong'];
const FAMILIES = ['siem', 'edr', 'identity', 'cloud', 'email'];

const clean = (s, n) => String(s == null ? '' : s).replace(/\s+/g, ' ').trim().slice(0, n || 120);
const num = v => { const n = parseFloat(String(v == null ? '' : v).replace(/[,\s%]/g, '')); return isFinite(n) ? n : null; };
const r1 = x => Math.round(x * 10) / 10;
const pct = (a, b) => b ? r1(a / b * 100) : 0;
const norm = s => String(s || '').toLowerCase().replace(/[“”"']/g, '').replace(/\s+/g, ' ').trim();
const median = a => { if (!a.length) return null; const s = a.slice().sort((x, y) => x - y), m = s.length >> 1; return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2; };
// Lower edge of the 95% Wilson interval: how low the true rate could be, given the number of verdicts.
function wilsonLow(k, n) { if (!n) return 0; const z = 1.96, p = k / n, d = 1 + z * z / n; return (p + z * z / (2 * n) - z * Math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / d; }

function splitCSV(text) {
  text = String(text || '').replace(/^﻿/, ''); const first = text.split(/\r?\n/)[0] || '';
  const cnt = c => first.split(c).length - 1; const d = [',', '\t', '|', ';'].sort((a, b) => cnt(b) - cnt(a))[0];
  const rows = []; let row = [], cur = '', q = false;
  for (let i = 0; i <= text.length; i++) {
    const c = text[i];
    if (c === undefined) { row.push(cur); if (row.some(x => x.trim())) rows.push(row); break; }
    if (q) { if (c === '"') { if (text[i + 1] === '"') { cur += '"'; i++; } else q = false; } else cur += c; }
    else if (c === '"') q = true; else if (c === d) { row.push(cur); cur = ''; }
    else if (c === '\n' || c === '\r') { if (c === '\r' && text[i + 1] === '\n') i++; row.push(cur); cur = ''; if (row.some(x => x.trim())) rows.push(row); row = []; }
    else cur += c;
  }
  return rows;
}
function columns(header, spec) {
  const h = header.map(x => clean(x).toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_|_$/g, ''));
  const out = {}; for (const [k, names] of Object.entries(spec)) out[k] = h.findIndex(x => names.includes(x)); return out;
}
const cell = (r, i, n) => i >= 0 ? clean(r[i], n || 160) : '';

// Sorts a source into the five families the guide asks a trial to cover.
function family(source, type) {
  const s = norm(source + ' ' + type);
  if (/phish|mail|proofpoint|mimecast|abnormal|impersonat|attachment/.test(s)) return 'email';
  if (/okta|entra|azure ad|active directory|identity|mfa|sign-?in|password|\bduo\b|\bping\b/.test(s)) return 'identity';
  if (/aws|gcp|azure|cloud|guardduty|cloudtrail|bucket|\biam\b|kubernetes|wiz/.test(s)) return 'cloud';
  if (/crowdstrike|edr|endpoint|sentinelone|defender for endpoint|carbon black|powershell|lsass|ransomware|binary|process/.test(s)) return 'edr';
  if (/splunk|siem|sentinel|qradar|chronicle|elastic|sumo|correlation|firewall|proxy|network/.test(s)) return 'siem';
  return 'other';
}
function sev(v) { const s = norm(v); if (/crit|^4$|^p1$/.test(s)) return 'critical'; if (/high|^3$|^p2$/.test(s)) return 'high'; if (/med|^2$|^p3$/.test(s)) return 'medium'; if (/low|info|^1$|^p4$|^0$/.test(s)) return 'low'; return 'unknown'; }
function keyVerdict(v) { const s = norm(v); if (/^(malicious|true positive|tp|confirmed|threat|incident|bad)$/.test(s)) return 'malicious'; if (/^(benign|false positive|fp|clean|no threat|expected|good)$/.test(s)) return 'benign'; return null; }
function aiVerdict(v) {
  const s = norm(v);
  if (/^(malicious|true positive|tp|threat|confirmed|bad)$/.test(s)) return 'malicious';
  if (/^(benign|false positive|fp|closed|clean|no threat|good)$/.test(s)) return 'benign';
  if (/escalat|needs? (human|review)|inconclusive|unknown|suspicious|undetermined/.test(s)) return 'escalated';
  return 'none';
}

function prepare(body) {
  body = body || {}; const nl = s => String(s || '').replace(/\r\n?/g, '\n').trim();
  const blank = !nl(body.answer_key) && !nl(body.verdicts) && !nl(body.plan) && !nl(body.reports);
  const inp = blank ? { answer_key: S.ANSWER_KEY, verdicts: S.VERDICTS, plan: S.PLAN, reports: S.REPORTS } : body;
  const isSample = blank || (nl(inp.answer_key) === nl(S.ANSWER_KEY) && nl(inp.verdicts) === nl(S.VERDICTS) && nl(inp.plan) === nl(S.PLAN) && nl(inp.reports) === nl(S.REPORTS));
  const warnings = [];

  const kr = splitCSV(inp.answer_key);
  if (kr.length < 2) return { error: 'Add the answer key: a CSV of alerts your team already closed, with alert_id and human_verdict columns.' };
  if (kr.length - 1 > MAX.key) return { error: 'The answer key has more than ' + MAX.key + ' alerts. A trial set of a few hundred is enough.' };
  const kc = columns(kr[0], { id: ['alert_id', 'id', 'alert', 'event_id', 'ticket', 'case_id'], source: ['source', 'tool', 'product', 'data_source', 'log_source'], type: ['alert_type', 'type', 'rule', 'rule_name', 'detection', 'name', 'title'], severity: ['severity', 'priority', 'sev'], verdict: ['human_verdict', 'verdict', 'disposition', 'outcome', 'answer', 'ground_truth', 'resolution'], tier1: ['tier1_minutes', 'triage_minutes', 'minutes', 'human_minutes', 'time_to_triage', 'mttt'], notes: ['notes', 'note', 'comment', 'comments'] });
  if (kc.id < 0 || kc.verdict < 0) return { error: 'The answer key needs an alert id column (like "alert_id") and a verdict column (like "human_verdict").' };
  const seen = new Map(), held = [];
  kr.slice(1).forEach((r, i) => {
    const id = cell(r, kc.id, 60); if (!id) { warnings.push('Answer key row ' + (i + 2) + ' has no alert id, so it was skipped.'); return; }
    const x = { id, row: i + 2, source: cell(r, kc.source, 60), type: cell(r, kc.type, 80) || 'Unlabeled', severity: sev(cell(r, kc.severity)), verdict_raw: cell(r, kc.verdict, 40), verdict: keyVerdict(cell(r, kc.verdict)), tier1: num(cell(r, kc.tier1)), notes: cell(r, kc.notes) };
    x.family = family(x.source, x.type);
    (seen.get(id) || seen.set(id, []).get(id)).push(x);
  });
  const key = new Map();
  for (const [id, xs] of seen) {
    const vs = [...new Set(xs.map(x => x.verdict))];
    if (xs.length > 1 && vs.length > 1) { held.push({ id, type: xs[0].type, rows: xs.map(x => x.row), why: 'appears ' + xs.length + ' times with different verdicts (' + xs.map(x => x.verdict_raw || 'blank').join(', ') + ')' }); continue; }
    if (!xs[0].verdict) { held.push({ id, type: xs[0].type, rows: xs.map(x => x.row), why: 'has no final verdict ("' + (xs[0].verdict_raw || 'blank') + '"' + (xs[0].notes ? ', ' + xs[0].notes : '') + ')' }); continue; }
    if (xs.length > 1) warnings.push('Alert ' + id + ' appears ' + xs.length + ' times in the answer key with the same verdict; it is scored once.');
    key.set(id, xs[0]);
  }
  if (!key.size) return { error: 'No alert in the answer key has a usable verdict. Use malicious or benign (true positive and false positive also work).' };

  const vr = splitCSV(inp.verdicts);
  if (vr.length < 2) return { error: 'Add the vendor verdicts: a CSV with vendor, alert_id and verdict, one row per alert per vendor.' };
  if (vr.length - 1 > MAX.verdicts) return { error: 'The verdicts file has more than ' + MAX.verdicts + ' rows.' };
  const vc = columns(vr[0], { vendor: ['vendor', 'system', 'product', 'tool', 'trial'], id: ['alert_id', 'id', 'alert', 'event_id', 'ticket', 'case_id'], verdict: ['verdict', 'ai_verdict', 'disposition', 'outcome', 'result', 'classification'], minutes: ['minutes_to_verdict', 'minutes', 'time_to_verdict', 'duration_minutes', 'mttv'], items: ['evidence_items', 'evidence', 'queries', 'evidence_count', 'artifacts'], reasoning: ['reasoning', 'summary', 'explanation', 'rationale', 'notes', 'narrative'] });
  if (vc.id < 0 || vc.verdict < 0) return { error: 'The verdicts file needs an alert id column and a verdict column.' };
  const verdicts = new Map(), stray = [], dupes = [];
  vr.slice(1).forEach((r, i) => {
    const vendor = cell(r, vc.vendor, 60) || 'Vendor', id = cell(r, vc.id, 60); if (!id) return;
    if (!verdicts.has(vendor)) verdicts.set(vendor, new Map());
    const m = verdicts.get(vendor);
    if (m.has(id)) { dupes.push(vendor + ' ' + id); return; }
    const raw = cell(r, vc.verdict, 40), x = { id, row: i + 2, verdict: aiVerdict(raw), verdict_raw: raw, minutes: num(cell(r, vc.minutes)), items: vc.items >= 0 ? num(cell(r, vc.items)) : null, reasoning: cell(r, vc.reasoning, 1200) };
    if (!key.has(id) && !held.some(h => h.id === id)) { stray.push({ vendor, id }); return; }
    m.set(id, x);
  });
  if (dupes.length) warnings.push(dupes.length + ' repeated verdict row' + (dupes.length > 1 ? 's were' : ' was') + ' ignored; the first one counts (' + dupes.slice(0, 4).join(', ') + (dupes.length > 4 ? ', ...' : '') + ').');
  if (!verdicts.size) return { error: 'No verdict row has an alert id. Check the alert_id column in the verdicts file.' };
  if (verdicts.size > 8) return { error: 'The verdicts file names more than 8 vendors. Check the vendor column.' };
  if (vc.items < 0 && vc.reasoning < 0) warnings.push('The verdicts file has no evidence or reasoning column, so no verdict can show an evidence chain.');

  // Lines keep their numbers as pasted (blank lines count), so a person can find the line a result cites.
  const lines = t => nl(t).split('\n').slice(0, MAX.lines).map((x, i) => ({ line: i + 1, text: clean(x, 400) })).filter(l => l.text);
  const planLines = lines(inp.plan), reportLines = lines(inp.reports);
  // A report line belongs to the vendor named most recently at the start of a line.
  const vendors = [...verdicts.keys()]; let cur = null;
  reportLines.forEach(l => { const v = vendors.find(n => norm(l.text).startsWith(norm(n)) || new RegExp('^#*\\s*' + norm(n).replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '\\b').test(norm(l.text))); if (v) cur = v; l.vendor = cur; });
  return { ctx: { key, held, verdicts, vendors, stray, planLines, reportLines, isSample, warnings } };
}

// Numbers a line actually states, with the words people use for them.
function numbersOn(text) {
  const t = norm(text), out = (t.match(/\d+(?:\.\d+)?/g) || []).map(Number);
  if (/\b(zero|no|none|never)\b/.test(t)) out.push(0); if (/\bhalf\b/.test(t)) out.push(0.5); if (/\ba third\b|\bone third\b/.test(t)) out.push(0.33);
  if (/\ba quarter\b/.test(t)) out.push(0.25); if (/\b(every|all|each|full)\b/.test(t)) out.push(100);
  return out;
}
const stated = (text, v) => { const n = numbersOn(text); return n.some(x => Math.abs(x - v) < 1e-9 || Math.abs(x - v * 100) < 1e-9); };

function validate(ctx, d) {
  d = d || {}; const rej = [], R = (what, why) => rej.push({ what: clean(what, 160), why });
  const planLine = n => ctx.planLines.find(l => l.line === Math.round(num(n)));
  const criteria = {};
  for (const [k, f] of Object.entries(FLOORS)) criteria[k] = { key: k, label: f.label, value: f.value, unit: f.unit, origin: f.origin, line: null };
  for (const [k, x] of Object.entries((d.floors && typeof d.floors === 'object') ? d.floors : {})) {
    if (!FLOORS[k] || !x) { R('floor ' + k, 'not a floor this scorecard knows'); continue; }
    let v = num(x.value); const l = planLine(x.line);
    if (v == null) { R(FLOORS[k].label, 'no number given'); continue; }
    if (!l) { R(FLOORS[k].label + ' ' + v, 'cites a plan line that does not exist'); continue; }
    if (!stated(l.text, v)) { R(FLOORS[k].label + ' ' + v, 'plan line ' + l.line + ' does not state that number'); continue; }
    if (k === 'speed_ratio' && v > 1) v = v / 100;
    if (k !== 'speed_ratio' && k !== 'max_missed' && (v < 0 || v > 100)) { R(FLOORS[k].label + ' ' + v, 'not a percentage'); continue; }
    criteria[k] = Object.assign({}, criteria[k], { value: v, origin: 'plan line ' + l.line, line: l.line });
  }
  const types = new Map(); for (const a of ctx.key.values()) types.set(norm(a.type), a.type);
  const scope = [];
  for (const o of Array.isArray(d.out_of_scope) ? d.out_of_scope.slice(0, 40) : []) {
    const l = planLine(o && o.line), what = clean(o && (o.alert_type || o.source), 80);
    if (!what) continue;
    if (!l) { R('out of scope: ' + what, 'cites a plan line that does not exist'); continue; }
    if (!/out of scope|exclud|not (be )?scored|leave out|leave them out|do not count|don.?t count|not count|ignore/.test(norm(l.text))) { R('out of scope: ' + what, 'plan line ' + l.line + ' does not take anything out of scope'); continue; }
    if (!norm(l.text).includes(norm(what))) { R('out of scope: ' + what, 'plan line ' + l.line + ' does not name it'); continue; }
    const t = types.get(norm(what)), fam = FAMILIES.includes(norm(what)) ? norm(what) : null;
    if (!t && !fam) { R('out of scope: ' + what, 'no alert type or source family by that name in the answer key'); continue; }
    scope.push({ type: t || null, family: fam, line: l.line, label: t || fam });
  }
  let weights = { accuracy: 40, coverage: 20, speed: 20, evidence: 20, origin: 'default here', line: null };
  if (d.weights && typeof d.weights === 'object') {
    const l = planLine(d.weights.line), w = ['accuracy', 'coverage', 'speed', 'evidence'].map(k => num(d.weights[k]));
    if (!l) R('weights', 'cites a plan line that does not exist');
    else if (w.some(x => x == null || x < 0)) R('weights', 'each of accuracy, coverage, speed and evidence needs a number');
    else if (w.some(x => !stated(l.text, x))) R('weights', 'plan line ' + l.line + ' does not state every weight');
    else weights = { accuracy: w[0], coverage: w[1], speed: w[2], evidence: w[3], origin: 'plan line ' + l.line, line: l.line };
  }
  const claims = [];
  for (const c of Array.isArray(d.claims) ? d.claims.slice(0, 60) : []) {
    const l = ctx.reportLines.find(x => x.line === Math.round(num(c && c.line))), v = num(c && c.value), vendor = ctx.vendors.find(n => norm(n) === norm(c && c.vendor));
    const what = clean((c && c.vendor) + ' ' + (c && c.metric) + ' ' + (c && c.value), 100);
    if (!vendor) { R(what, 'no vendor by that name in the verdicts file'); continue; }
    if (!METRICS[c.metric]) { R(what, 'not a metric the scorecard can check'); continue; }
    if (!l || v == null) { R(what, 'cites a report line that does not exist, or gives no number'); continue; }
    if (l.vendor !== vendor && !norm(l.text).includes(norm(vendor))) { R(what, 'report line ' + l.line + ' is not in ' + vendor + '\'s part of the reports'); continue; }
    if (!stated(l.text, v)) { R(what, 'report line ' + l.line + ' does not state that number'); continue; }
    if (claims.some(x => x.vendor === vendor && x.metric === c.metric)) continue;
    claims.push({ vendor, metric: c.metric, value: v, line: l.line, text: l.text });
  }
  const reviews = [];
  for (const m of Array.isArray(d.miss_reviews) ? d.miss_reviews.slice(0, 200) : []) {
    const vendor = ctx.vendors.find(n => norm(n) === norm(m && m.vendor)), id = clean(m && m.alert_id, 60), what = clean((m && m.vendor) + ' ' + id, 80);
    if (!vendor) { R(what, 'no vendor by that name'); continue; }
    const a = ctx.key.get(id), v = ctx.verdicts.get(vendor).get(id);
    if (!a || !v || (v.verdict !== 'malicious' && v.verdict !== 'benign') || v.verdict === a.verdict) { R(what, 'not a wrong verdict for that vendor'); continue; }
    if (!CAUSES.includes(m.cause)) { R(what, '"' + clean(m.cause, 40) + '" is not one of the causes'); continue; }
    const qq = norm(m.quote);
    if (qq.length < 8 || !norm(v.reasoning).includes(qq)) { R(what + ' quote', 'not found in the vendor\'s reasoning for that alert'); continue; }
    if (reviews.some(x => x.vendor === vendor && x.id === id)) continue;
    reviews.push({ vendor, id, cause: m.cause, quote: clean(m.quote, 240), note: clean(m.note, 260) });
  }
  const questions = [];
  for (const q of Array.isArray(d.questions) ? d.questions.slice(0, 20) : []) { const t = clean(q && q.question, 400); if (t) questions.push({ question: t, line: planLine(q.line) ? Math.round(num(q.line)) : null, from: 'reading' }); }
  return { criteria, scope, weights, claims, reviews, questions, rejected: rej, summary: clean(d.summary, 500) };
}

function score(ctx, vendor, scoped, crit) {
  const vm = ctx.verdicts.get(vendor), m = { scored: scoped.length, covered: 0, correct: 0, fn: 0, fp: 0, escalated: 0, none: 0, evidence: 0, slower: 0, benign: 0, benign_ok: 0, threats: 0, lowmed: 0, lowmed_covered: 0 };
  const mins = [], t1 = [], misses = [], noEvidence = [], uninvestigated = [];
  for (const a of scoped) {
    const v = vm.get(a.id), ver = v ? v.verdict : 'none', cov = ver === 'malicious' || ver === 'benign';
    if (a.verdict === 'malicious') m.threats++; else m.benign++;
    if (a.severity === 'low' || a.severity === 'medium') { m.lowmed++; if (cov) m.lowmed_covered++; }
    if (!cov) { m[ver === 'escalated' ? 'escalated' : 'none']++; if (a.verdict === 'malicious') uninvestigated.push({ id: a.id, type: a.type, verdict: ver }); continue; }
    m.covered++;
    const chain = (v.items == null ? false : v.items >= 1) && v.reasoning.length >= 40;
    if (chain) m.evidence++; else noEvidence.push({ id: a.id, type: a.type, reasoning: v.reasoning });
    if (ver === a.verdict) { m.correct++; if (a.verdict === 'benign' && chain) m.benign_ok++; }
    else { if (a.verdict === 'malicious') m.fn++; else m.fp++; misses.push({ id: a.id, type: a.type, family: a.family, severity: a.severity, key: a.verdict, ai: ver, kind: a.verdict === 'malicious' ? 'missed threat' : 'false alarm', reasoning: v.reasoning }); }
    if (v.minutes != null) { mins.push(v.minutes); if (a.tier1 != null) { t1.push(a.tier1); if (v.minutes > a.tier1) m.slower++; } }
  }
  m.accuracy = pct(m.correct, m.covered); m.accuracy_all = pct(m.correct, m.scored); m.coverage = pct(m.covered, m.scored); m.lowmed_coverage = pct(m.lowmed_covered, m.lowmed);
  m.accuracy_low = r1(wilsonLow(m.correct, m.covered) * 100); m.evidence_pct = pct(m.evidence, m.covered); m.benign_ok_pct = pct(m.benign_ok, m.benign);
  m.median = median(mins); m.mean = mins.length ? r1(mins.reduce((a, b) => a + b, 0) / mins.length) : null; m.tier1_median = median(t1); m.timed = mins.length;
  m.ratio = m.median != null && m.tier1_median ? Math.round(m.median / m.tier1_median * 100) / 100 : null; m.slower_pct = pct(m.slower, t1.length);
  const exact = { accuracy: m.covered ? m.correct / m.covered * 100 : 0, coverage: m.scored ? m.covered / m.scored * 100 : 0, evidence: m.covered ? m.evidence / m.covered * 100 : 0 };
  const c = k => crit[k].value;
  const floors = {
    accuracy: { pass: m.covered > 0 && exact.accuracy >= c('accuracy_min'), value: m.accuracy + '%', floor: '≥ ' + c('accuracy_min') + '%' },
    missed: { pass: m.covered > 0 && m.fn <= c('max_missed'), value: String(m.fn), floor: '≤ ' + c('max_missed') },
    coverage: { pass: exact.coverage >= c('coverage_min'), value: m.coverage + '%', floor: '≥ ' + c('coverage_min') + '%' },
    speed: { pass: m.ratio != null && m.ratio <= c('speed_ratio') && m.slower_pct <= c('slower_share_max'), value: m.median == null ? 'no times' : m.median + ' vs ' + m.tier1_median + ' min, ' + m.slower_pct + '% slower', floor: '≤ ' + c('speed_ratio') + 'x Tier 1, ≤ ' + c('slower_share_max') + '% slower' },
    evidence: { pass: m.covered > 0 && exact.evidence >= c('evidence_min'), value: m.evidence_pct + '%', floor: '≥ ' + c('evidence_min') + '%' },
  };
  const failed = Object.entries(floors).filter(([, f]) => !f.pass).map(([k]) => k);
  const cautions = [];
  if (floors.accuracy.pass && m.accuracy_low < c('accuracy_min')) cautions.push('Accuracy clears ' + c('accuracy_min') + '% on these ' + m.covered + ' verdicts, but the true rate could be as low as ' + m.accuracy_low + '% at this sample size.');
  if (uninvestigated.length) cautions.push(uninvestigated.length + ' confirmed threat' + (uninvestigated.length > 1 ? 's were' : ' was') + ' not investigated end to end (' + uninvestigated.map(u => u.type + ', ' + u.verdict).join('; ') + '). Counted against coverage, not as a miss.');
  return { name: vendor, m, floors, failed, pass: !failed.length, misses, noEvidence, uninvestigated, cautions };
}
const FLOOR_NAMES = { accuracy: 'accuracy', missed: 'missed threats', coverage: 'coverage', speed: 'speed', evidence: 'evidence' };

function build(ctx, draft, source) {
  const v = validate(ctx, draft), crit = v.criteria;
  const out = new Map(); const scoped = [];
  for (const a of ctx.key.values()) { const s = v.scope.find(x => (x.type && x.type === a.type) || (x.family && x.family === a.family)); if (s) out.set(s.label, (out.get(s.label) || 0) + 1); else scoped.push(a); }
  const vendors = ctx.vendors.map(n => score(ctx, n, scoped, crit));
  const w = v.weights, wsum = (w.accuracy + w.coverage + w.speed + w.evidence) || 1;
  vendors.forEach(x => { const sp = x.m.ratio == null ? 0 : Math.max(0, Math.min(100, (1 - x.m.ratio) * 100)); x.score = r1((w.accuracy * x.m.accuracy + w.coverage * x.m.coverage + w.speed * sp + w.evidence * x.m.evidence_pct) / wsum); });
  // Wrong verdicts with the reviewed cause, if a valid review exists.
  vendors.forEach(x => x.misses.forEach(mm => { const rv = v.reviews.find(r => r.vendor === x.name && r.id === mm.id); if (rv) Object.assign(mm, { cause: rv.cause, quote: rv.quote, note: rv.note }); }));
  // Claims against the checked numbers. Percentages hold within 1.5 points; minutes hold if not above the claim by more than half a minute.
  const claims = v.claims.map(c => {
    const x = vendors.find(y => y.name === c.vendor).m;
    const actual = { accuracy_pct: x.accuracy, coverage_pct: x.coverage, median_minutes: x.median, mean_minutes: x.mean, missed_threats: x.fn, evidence_pct: x.evidence_pct }[c.metric];
    const holds = actual == null ? null : /minutes/.test(c.metric) ? actual <= c.value + 0.5 : c.metric === 'missed_threats' ? actual <= c.value : Math.abs(actual - c.value) <= 1.5;
    return Object.assign({}, c, { label: METRICS[c.metric], actual, holds });
  });
  const passers = vendors.filter(x => x.pass).sort((a, b) => b.score - a.score);
  const claimedAcc = n => (claims.find(c => c.vendor === n && c.metric === 'accuracy_pct') || {}).value;
  const naiveList = vendors.map(x => ({ name: x.name, acc: claimedAcc(x.name) != null ? claimedAcc(x.name) : x.m.accuracy, claimed: claimedAcc(x.name) != null })).sort((a, b) => b.acc - a.acc);
  const naive = naiveList[0] ? Object.assign({}, naiveList[0], { pass: vendors.find(x => x.name === naiveList[0].name).pass, failed: vendors.find(x => x.name === naiveList[0].name).failed }) : null;
  const pick = passers[0] ? { name: passers[0].name, score: passers[0].score, tie: passers.length > 1 && passers[1].score === passers[0].score } : null;
  const fails = x => x.failed.map(f => FLOOR_NAMES[f]).join(' and ');
  let hook = '';
  if (naive && pick && naive.name === pick.name) hook = naive.name + ' has the highest ' + (naive.claimed ? 'reported' : '') + ' accuracy and also clears every floor.';
  else if (naive && !naive.pass) { const x = vendors.find(y => y.name === naive.name); hook = 'Pick by ' + (naive.claimed ? 'reported' : 'headline') + ' accuracy and you choose ' + naive.name + ' (' + naive.acc + '%). Checked against the answer key, it fails ' + fails(x) + (x.m.fn ? ': it called ' + x.m.fn + ' confirmed threat' + (x.m.fn > 1 ? 's' : '') + ' benign' : '') + (x.failed.includes('coverage') ? (x.m.fn ? ' and' : ':') + ' it investigated ' + x.m.coverage + '% of alerts end to end' : '') + '.' + (pick ? ' ' + (passers.length === 1 ? 'Only ' + pick.name + ' passes.' : pick.name + ' scores best of the ' + passers.length + ' that pass.') : ' No vendor passes every floor.'); }
  else if (!pick) hook = 'No vendor clears every floor.';
  else hook = pick.name + ' scores best of the vendors that pass.';

  // Answer key quality: the mix the guide asks for, and how much the zero-miss floor rests on.
  const mix = { families: {}, severities: {}, threats: scoped.filter(a => a.verdict === 'malicious').length };
  scoped.forEach(a => { mix.families[a.family] = (mix.families[a.family] || 0) + 1; mix.severities[a.severity] = (mix.severities[a.severity] || 0) + 1; });
  const keyNotes = [];
  const missingFam = FAMILIES.filter(f => !mix.families[f]); if (missingFam.length) keyNotes.push('The scored set has no ' + missingFam.join(', ') + ' alerts, which the guide says a trial should include.');
  const lm = (mix.severities.low || 0) + (mix.severities.medium || 0); if (scoped.length && lm / scoped.length < 0.4) keyNotes.push('Only ' + pct(lm, scoped.length) + '% of scored alerts are low or medium severity; the guide stresses those.');
  if (mix.threats < 10) keyNotes.push('Only ' + mix.threats + ' confirmed threats in the scored set, so the zero-miss check rests on very few alerts.');
  else keyNotes.push('The zero-miss check rests on ' + mix.threats + ' confirmed threats.');
  if (mix.families.other) keyNotes.push(mix.families.other + ' alerts could not be sorted into a source family; check the source column.');

  // Questions: code-generated first, then the reading's.
  const questions = [];
  ctx.held.forEach(h => questions.push({ question: 'Alert ' + h.id + ' (' + h.type + ') ' + h.why + '. What is the final verdict? It is left out of every score until then.', from: 'answer key' }));
  vendors.forEach(x => { const r = v.reviews.filter(y => y.vendor === x.name && y.cause === 'answer key may be wrong'); r.forEach(y => { if (!v.questions.some(q => q.question.includes(y.id))) questions.push({ question: x.name + '\'s reasoning on ' + y.id + ' suggests the answer key may be wrong ("' + y.quote + '"). Should Tier 1 re-check it before scoring?', from: 'reading' }); }); });
  const strays = {}; ctx.stray.forEach(s => (strays[s.vendor] = strays[s.vendor] || []).push(s.id));
  Object.entries(strays).forEach(([n, ids]) => questions.push({ question: n + ' returned ' + ids.length + ' verdict' + (ids.length > 1 ? 's' : '') + ' for alerts not in the answer key (' + ids.slice(0, 3).join(', ') + '). Were these replayed by mistake, or is the key missing rows?', from: 'verdicts' }));
  claims.filter(c => c.holds === false).forEach(c => questions.push({ question: 'Ask ' + c.vendor + ' how it measured "' + c.text + '". On your answer key the figure is ' + c.actual + (/minutes/.test(c.metric) ? ' minutes' : c.metric === 'missed_threats' ? '' : '%') + '.', from: 'claims' }));
  questions.push(...v.questions);
  const cited = new Set([].concat(Object.values(crit).map(c => c.line), v.scope.map(s => s.line), [v.weights.line], v.questions.map(q => q.line)).filter(Boolean));
  const unread = ctx.planLines.filter(l => !cited.has(l.line) && /\d|zero|half|every|out of scope|exclud/i.test(l.text)).map(l => l.line);
  const counts = { alerts: ctx.key.size + ctx.held.length, scored: scoped.length, held: ctx.held.length, out_of_scope: [...out.values()].reduce((a, b) => a + b, 0), threats: mix.threats, vendors: vendors.length, passing: passers.length };
  const note = source === 'sample' ? 'No model key is set, so this shows a stored reading of the sample plan, reports and misses. The scores are computed live.' : source === 'rules' ? 'The plan and reports were read with simple patterns (no model). Floors the plan does not state in a familiar way fall back to the guide\'s, and misses have no cause.' : '';
  return { source, note, counts, criteria: Object.values(crit), weights: v.weights, scope: v.scope.map(s => ({ label: s.label, line: s.line, count: out.get(s.label) || 0 })), vendors, claims, pick, naive, hook, mix, keyNotes, held: ctx.held, stray: ctx.stray, questions, rejected: v.rejected, warnings: ctx.warnings, unread_lines: unread, agent_summary: v.summary };
}

// The no-model reading: patterns for the plan's floors and the reports' headline numbers.
function keywordReading(ctx) {
  const floors = {}, out = [], claims = [], first = (t, re) => { const m = t.match(re); return m ? num(m[1]) : null; };
  const P = '(\\d+(?:\\.\\d+)?)\\s*(?:%|percent)';
  for (const l of ctx.planLines) {
    const t = norm(l.text);
    if (/accura/.test(t) && first(t, new RegExp(P)) != null && !floors.accuracy_min) floors.accuracy_min = { value: first(t, new RegExp(P)), line: l.line };
    if (/coverage/.test(t) && first(t, new RegExp(P)) != null && !floors.coverage_min) floors.coverage_min = { value: first(t, new RegExp(P)), line: l.line };
    if (/miss/.test(t) && /\b(zero|no)\b/.test(t) && !floors.max_missed) floors.max_missed = { value: 0, line: l.line };
    if (/median|faster/.test(t)) { if (/\bhalf\b/.test(t)) floors.speed_ratio = { value: 0.5, line: l.line }; const s = first(t, new RegExp(P + '[^.]*slower')); if (s != null) floors.slower_share_max = { value: s, line: l.line }; }
    if (/evidence|reasoning/.test(t) && /\b(every|all|each)\b/.test(t) && !floors.evidence_min) floors.evidence_min = { value: 100, line: l.line };
    if (/out of scope|exclud/.test(t)) { const seen = new Set(); for (const a of ctx.key.values()) if (!seen.has(a.type) && t.includes(norm(a.type))) { seen.add(a.type); out.push({ alert_type: a.type, line: l.line }); } }
  }
  const wl = ctx.planLines.find(l => /weight/i.test(l.text)), weights = {};
  if (wl) { const t = norm(wl.text); ['accuracy', 'coverage', 'speed', 'evidence'].forEach(k => { const m = t.match(new RegExp(k + '\\D{0,12}(\\d+)')); if (m) weights[k] = num(m[1]); }); weights.line = wl.line; }
  for (const l of ctx.reportLines) {
    if (!l.vendor) continue; const t = norm(l.text), add = (metric, value) => { if (value != null) claims.push({ vendor: l.vendor, metric, value, line: l.line }); };
    if (/accura/.test(t)) add('accuracy_pct', first(t, new RegExp(P)));
    else if (/alerts? (handled|processed|covered|investigated|resolved)/.test(t)) add('coverage_pct', first(t, new RegExp(P)));
    if (/median/.test(t)) add('median_minutes', first(t, /(\d+(?:\.\d+)?)\s*min/));
    else if (/average|mean/.test(t)) add('mean_minutes', first(t, /(\d+(?:\.\d+)?)\s*min/));
    if (/missed threats?/.test(t)) add('missed_threats', /\b(zero|no)\b/.test(t) ? 0 : first(t, /(\d+)\s*missed/));
  }
  return { floors, out_of_scope: out, weights: Object.keys(weights).length > 1 ? weights : undefined, claims };
}
function base(ctx) { return ctx.isSample ? build(ctx, S.READING, 'sample') : build(ctx, keywordReading(ctx), 'rules'); }

const q = v => /[",\n]/.test(String(v)) ? '"' + String(v).replace(/"/g, '""') + '"' : String(v == null ? '' : v);
const csv = (head, rows) => head.join(',') + '\n' + rows.map(r => r.map(q).join(',')).join('\n') + '\n';
const scorecardCSV = r => csv(['dimension', 'floor'].concat(r.vendors.map(x => x.name)), [
  ['Verdict accuracy', r.vendors[0] ? r.vendors[0].floors.accuracy.floor : ''].concat(r.vendors.map(x => x.m.accuracy + '% (' + (x.floors.accuracy.pass ? 'pass' : 'fail') + ')')),
  ['Missed confirmed threats', r.vendors[0] ? r.vendors[0].floors.missed.floor : ''].concat(r.vendors.map(x => x.m.fn + ' (' + (x.floors.missed.pass ? 'pass' : 'fail') + ')')),
  ['End-to-end coverage', r.vendors[0] ? r.vendors[0].floors.coverage.floor : ''].concat(r.vendors.map(x => x.m.coverage + '% (' + (x.floors.coverage.pass ? 'pass' : 'fail') + ')')),
  ['Low and medium coverage', ''].concat(r.vendors.map(x => x.m.lowmed_coverage + '%')),
  ['Time to verdict', r.vendors[0] ? r.vendors[0].floors.speed.floor : ''].concat(r.vendors.map(x => x.floors.speed.value + ' (' + (x.floors.speed.pass ? 'pass' : 'fail') + ')')),
  ['Benign alerts dismissed with evidence', ''].concat(r.vendors.map(x => x.m.benign_ok_pct + '%')),
  ['Evidence chain', r.vendors[0] ? r.vendors[0].floors.evidence.floor : ''].concat(r.vendors.map(x => x.m.evidence_pct + '% (' + (x.floors.evidence.pass ? 'pass' : 'fail') + ')')),
  ['Weighted score', ''].concat(r.vendors.map(x => x.score)),
  ['Result', ''].concat(r.vendors.map(x => x.pass ? 'PASS' : 'FAIL: ' + x.failed.join(', '))),
]);
const missesCSV = r => csv(['vendor', 'alert_id', 'alert_type', 'severity', 'answer_key', 'vendor_verdict', 'kind', 'cause', 'quote', 'note'], r.vendors.flatMap(x => x.misses.map(m => [x.name, m.id, m.type, m.severity, m.key, m.ai, m.kind, m.cause || '', m.quote || '', m.note || ''])));

module.exports = { MAX, FLOORS, METRICS, CAUSES, prepare, validate, build, base, keywordReading, numbersOn, family, aiVerdict, keyVerdict, wilsonLow, splitCSV, scorecardCSV, missesCSV };
