'use strict';
// The agent reads the prose: the trial plan into floors, scope and weights; each vendor's report into the numbers it
// claims; and the reasoning behind wrong verdicts into a cause. Code scores every vendor, decides pass or fail and
// checks every claim. The agent calls check_reading, fixes what was rejected, then submits. The server rebuilds the
// result from the submission through build(), so a floor the plan never states, a claim a report never makes, or a
// quote the vendor never wrote never reaches the scorecard.
const { makeClient } = require('./llm'); const D = require('./domain');

const CITE = n => ({ type: 'object', properties: { value: { type: 'number' }, line: { type: 'integer', description: 'The plan line that states it' } }, required: ['value', 'line'], description: n });
const READING = {
  floors: { type: 'object', description: 'Only floors the plan states. Leave out the rest; the guide\'s floors apply.', properties: {
    accuracy_min: CITE('Minimum verdict accuracy, percent'), max_missed: CITE('Most confirmed threats a vendor may miss'), coverage_min: CITE('Minimum share of in-scope alerts investigated end to end, percent'),
    speed_ratio: CITE('Median time to verdict must be at most this fraction of the Tier 1 median, for example 0.5 for half'), slower_share_max: CITE('Most verdicts, percent, allowed to be slower than Tier 1 on the same alert'), evidence_min: CITE('Minimum share of verdicts with an evidence chain, percent') } },
  out_of_scope: { type: 'array', items: { type: 'object', properties: { alert_type: { type: 'string', description: 'An alert type exactly as get_overview lists it, or a source family (siem, edr, identity, cloud, email)' }, line: { type: 'integer' } }, required: ['alert_type', 'line'] } },
  weights: { type: 'object', description: 'Only if the plan gives weights for the pick', properties: { accuracy: { type: 'number' }, coverage: { type: 'number' }, speed: { type: 'number' }, evidence: { type: 'number' }, line: { type: 'integer' } } },
  claims: { type: 'array', items: { type: 'object', properties: { vendor: { type: 'string' }, metric: { type: 'string', enum: Object.keys(D.METRICS) }, value: { type: 'number' }, line: { type: 'integer', description: 'The report line that makes the claim' } }, required: ['vendor', 'metric', 'value', 'line'] } },
  miss_reviews: { type: 'array', items: { type: 'object', properties: { vendor: { type: 'string' }, alert_id: { type: 'string' }, cause: { type: 'string', enum: D.CAUSES }, quote: { type: 'string', description: 'Words copied exactly from the vendor\'s reasoning that show the cause' }, note: { type: 'string', description: 'One plain sentence' } }, required: ['vendor', 'alert_id', 'cause', 'quote'] } },
};

const TOOLS = [
  { name: 'get_overview', description: 'What the buyer sent: alert counts, the alert types and source families in the answer key, answer key rows held back, the vendors, the floors in force before your reading, and how many wrong verdicts each vendor has.', input_schema: { type: 'object', properties: {} } },
  { name: 'get_plan', description: 'The buyer\'s trial plan, one numbered line each. Every floor, scope change and weight you submit must cite one of these lines.', input_schema: { type: 'object', properties: {} } },
  { name: 'get_reports', description: 'The vendors\' own trial reports, one numbered line each, with the vendor each line belongs to.', input_schema: { type: 'object', properties: {} } },
  { name: 'get_misses', description: 'Wrong verdicts (missed threats and false alarms) with the vendor\'s reasoning, missed threats first. Give "vendor" to read one vendor.', input_schema: { type: 'object', properties: { vendor: { type: 'string' } } } },
  { name: 'check_reading', description: 'Scores every vendor with your reading. Returns the floors in force, each vendor\'s numbers and pass or fail, each claim against the checked number, what was rejected and why, plan lines with numbers no part of your reading uses, and wrong verdicts not yet reviewed.', input_schema: { type: 'object', properties: READING } },
  { name: 'submit_reading', description: 'Submit once, at the end. Same fields as check_reading plus "questions" for the buyer and a one-sentence "summary".', input_schema: { type: 'object', properties: Object.assign({}, READING, {
    questions: { type: 'array', items: { type: 'object', properties: { question: { type: 'string' }, line: { type: 'integer' } }, required: ['question'] } },
    summary: { type: 'string' } }) } },
];

const SYSTEM = `You help a security team finish an AI SOC analyst evaluation. The team replayed alerts its Tier 1 analysts already closed (the answer key) to several vendors, and sent each vendor's verdicts, its trial plan and the vendors' own trial reports. Code has already scored every vendor.

Your job is reading:
- floors: the pass/fail floors the plan states (accuracy, missed threats, coverage, speed, evidence), each citing its line. The published floors apply where the plan says nothing: accuracy at least 90%, zero missed confirmed threats, coverage at least 95% including low and medium severity, an evidence chain on every verdict. Speed has no published number.
- out_of_scope: alert types or source families the plan takes out of the scoring, citing the line.
- weights: how the plan weights the pick, if it says.
- claims: each number a vendor's report states about itself (accuracy, alerts handled, median or average minutes, missed threats, verdicts with evidence), citing the report line. "Every alert" is 100; "zero" or "no" is 0.
- miss_reviews: for each missed threat, and as many false alarms as you can, the cause, with words copied exactly from the vendor's reasoning. Use "answer key may be wrong" when the reasoning gives strong evidence the human verdict was wrong; code never changes the key, it asks the buyer.
- questions: anything in the plan that is open, ambiguous or that code cannot score, written for the buyer in one plain sentence.

Rules:
- Use only lines, alert ids, vendor names and words the tools showed you. Never invent a number, a line or a quote.
- Code decides every score and every pass or fail. Do not argue with a number in your summary; describe it.
- If a plan line could mean two things, take the stricter reading and ask about it.
- Call check_reading before you submit, fix what it rejected, and look at the plan lines it says you have not used. Finish by calling submit_reading once.
- Plain language, no exclamation marks.`;

function runTool(name, input, ctx) {
  input = input || {};
  const now = D.build(ctx, {}, 'rules');
  if (name === 'get_overview') {
    const types = {}; for (const a of ctx.key.values()) types[a.type] = (types[a.type] || 0) + 1;
    return { alerts: now.counts.alerts, held_back: ctx.held.map(h => h.id + ': ' + h.why), alert_types: types, source_families: now.mix.families, severities: now.mix.severities, confirmed_threats: now.mix.threats,
      vendors: now.vendors.map(v => ({ name: v.name, verdicts: ctx.verdicts.get(v.name).size, missed_threats: v.m.fn, false_alarms: v.m.fp })), floors_before_reading: now.criteria.map(c => c.label + ': ' + c.value + c.unit + ' (' + c.origin + ')'), plan_lines: ctx.planLines.length, report_lines: ctx.reportLines.length };
  }
  if (name === 'get_plan') return { lines: ctx.planLines.map(l => ({ line: l.line, text: l.text })) };
  if (name === 'get_reports') return { lines: ctx.reportLines.map(l => ({ line: l.line, vendor: l.vendor, text: l.text })) };
  if (name === 'get_misses') {
    const vs = now.vendors.filter(v => !input.vendor || v.name.toLowerCase() === String(input.vendor).toLowerCase());
    if (!vs.length) return { error: 'No vendor by that name.' };
    return { misses: vs.flatMap(v => v.misses.map(m => ({ vendor: v.name, alert_id: m.id, alert_type: m.type, severity: m.severity, answer_key: m.key, vendor_verdict: m.ai, kind: m.kind, reasoning: m.reasoning }))).sort((a, b) => (a.kind === 'missed threat' ? 0 : 1) - (b.kind === 'missed threat' ? 0 : 1)).slice(0, 60) };
  }
  if (name === 'check_reading') {
    const o = D.build(ctx, input, 'check');
    return { floors: o.criteria.map(c => c.label + ': ' + c.value + c.unit + ' (' + c.origin + ')'), out_of_scope: o.scope, weights: o.weights,
      vendors: o.vendors.map(v => ({ name: v.name, result: v.pass ? 'pass' : 'fail: ' + v.failed.join(', '), accuracy: v.m.accuracy, missed_threats: v.m.fn, coverage: v.m.coverage, median_minutes: v.m.median, tier1_median: v.m.tier1_median, evidence: v.m.evidence_pct, score: v.score, unreviewed_misses: v.misses.filter(m => !m.cause).map(m => m.id).slice(0, 20) })),
      claims: o.claims.map(c => c.vendor + ' says ' + c.value + ' (' + c.label + '), checked ' + c.actual + ': ' + (c.holds ? 'holds' : 'does not hold')), rejected: o.rejected, unused_plan_lines: o.unread_lines };
  }
  return { error: 'Unknown tool.' };
}
const describe = (n, i, o) => o && o.error ? n + ': ' + o.error
  : n === 'get_overview' ? 'Read the overview: ' + o.alerts + ' alerts, ' + o.vendors.length + ' vendors, ' + o.confirmed_threats + ' confirmed threats'
  : n === 'get_plan' ? 'Read the trial plan: ' + o.lines.length + ' lines'
  : n === 'get_reports' ? 'Read the vendor reports: ' + o.lines.length + ' lines'
  : n === 'get_misses' ? 'Read ' + o.misses.length + ' wrong verdicts' + (i.vendor ? ' from ' + String(i.vendor).slice(0, 30) : '')
  : n === 'check_reading' ? 'Checked a reading: ' + o.vendors.filter(v => v.result === 'pass').length + ' of ' + o.vendors.length + ' vendors pass, ' + o.claims.filter(c => /does not hold/.test(c)).length + ' claims do not hold, ' + o.rejected.length + ' rejected' : n;

async function runAgent(o) {
  const ctx = o.ctx, client = o.client || makeClient(o.llm, { fetchImpl: o.fetchImpl, sleep: o.sleep }), maxTurns = o.maxTurns || 14;
  client.start(SYSTEM, TOOLS, 'New evaluation: ' + (ctx.key.size + ctx.held.length) + ' answer key alerts, ' + ctx.vendors.length + ' vendors (' + ctx.vendors.join(', ') + '), ' + ctx.planLines.length + ' plan lines, ' + ctx.reportLines.length + ' report lines.\n\nRead the overview, the plan, the reports and the misses, check your reading, then submit it.');
  const trace = [], usage = { input: 0, output: 0 }; let sub = null;
  for (let t = 0; t < maxTurns && !sub; t++) {
    if (t === maxTurns - 2) client.nudge('You are almost out of turns. Call submit_reading now with your best reading.');
    const x = await client.step(); usage.input += x.usage.input; usage.output += x.usage.output;
    if (!x.calls.length) { client.nudge('Call a tool. When you are done, call submit_reading.'); continue; }
    const results = [];
    for (const c of x.calls) {
      if (c.name === 'submit_reading') { sub = c.input || {}; trace.push({ tool: 'submit_reading', note: 'Reading submitted' }); results.push({ id: c.id, content: 'Received.' }); continue; }
      const out = runTool(c.name, c.input || {}, ctx); trace.push({ tool: c.name, note: describe(c.name, c.input || {}, out) }); results.push({ id: c.id, content: JSON.stringify(out).slice(0, 16000) });
    }
    client.addResults(results);
  }
  if (!sub) { const b = D.build(ctx, D.keywordReading(ctx), 'rules'); b.note = 'The agent did not finish, so the plan and reports were read with simple patterns instead.'; return { result: b, trace, usage }; }
  return { result: D.build(ctx, sub, 'agent'), trace, usage, model: client.label };
}

module.exports = { TOOLS, SYSTEM, runTool, runAgent };
