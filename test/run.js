'use strict';
// Checks for the scoring logic. No model involved.
const assert = require('assert'); const fs = require('fs'); const path = require('path');
const D = require('../lib/domain'); const S = require('../lib/sample');
let n = 0; const t = (name, f) => { f(); n++; console.log('ok  ' + name); };
const ctx = () => D.prepare({}).ctx;
const R = D.base(ctx()), V = name => R.vendors.find(v => v.name === name);
const withReading = extra => D.build(ctx(), Object.assign({}, S.READING, extra), 'agent');

t('the sample loads: 241 key rows, 3 vendors, 11 plan lines, report lines keep their pasted numbers', () => { const c = ctx(); assert.equal(c.key.size, 238); assert.equal(c.held.length, 2); assert.deepEqual(c.vendors, ['Vendor A', 'Vendor B', 'Vendor C']); assert.equal(c.planLines.length, 11); assert.equal(c.reportLines.find(l => l.line === 13).vendor, 'Vendor C'); assert.equal(c.isSample, true); });
t('pasting the sample back counts as the sample, Windows line endings too', () => assert.equal(D.prepare({ answer_key: S.ANSWER_KEY.replace(/\n/g, '\r\n'), verdicts: S.VERDICTS, plan: S.PLAN, reports: S.REPORTS }).ctx.isSample, true));
t('demo files match the built-in sample', () => { const rd = f => fs.readFileSync(path.join(__dirname, '../demo', f), 'utf8'); assert.equal(rd('answer-key.csv'), S.ANSWER_KEY); assert.equal(rd('verdicts.csv'), S.VERDICTS); assert.equal(rd('trial-plan.txt'), S.PLAN); assert.equal(rd('vendor-reports.txt'), S.REPORTS); });
t('verdict words, source families and stated numbers are read the usual ways', () => {
  assert.deepEqual(['True Positive', 'FP', 'Needs human review', 'timeout', ''].map(D.aiVerdict), ['malicious', 'benign', 'escalated', 'none', 'none']);
  assert.deepEqual(['confirmed', 'False positive', 'pending'].map(D.keyVerdict), ['malicious', 'benign', null]);
  assert.deepEqual([['Okta', 'Password spray'], ['AWS', 'Firewall rule opened to internet'], ['Splunk', 'Rare admin login'], ['Proofpoint', 'x'], ['CrowdStrike', 'Unsigned binary']].map(x => D.family(x[0], x[1])), ['identity', 'cloud', 'siem', 'email', 'edr']);
  assert.ok(D.numbersOn('under half of our Tier 1 median, and no more than 10% slower').includes(0.5)); assert.ok(D.numbersOn('Full transcript for every alert').includes(100)); });
t('answer key checks: a conflicting duplicate and a pending verdict are held, a stray vendor row is ignored', () => {
  assert.deepEqual(R.held.map(h => h.id).sort(), [S.CONFLICT, S.PENDING].sort()); assert.match(R.held.find(h => h.id === S.CONFLICT).why, /different verdicts/);
  assert.deepEqual(R.stray, [{ vendor: 'Vendor C', id: 'ALR-9001' }]); assert.deepEqual([R.counts.scored, R.counts.out_of_scope, R.counts.threats], [232, 6, 15]); });
t('the hook: Vendor B reports the highest accuracy (97%) and fails; only Vendor A passes', () => {
  assert.equal(R.naive.name, 'Vendor B'); assert.equal(R.naive.acc, 97); assert.equal(R.naive.pass, false); assert.equal(R.pick.name, 'Vendor A'); assert.equal(R.counts.passing, 1);
  assert.match(R.hook, /you choose Vendor B \(97%\).*fails missed threats and coverage.*1 confirmed threat benign.*78% of alerts.*Only Vendor A passes/); });
t('Vendor A: 93.9% accuracy, no missed threats, 98.3% coverage, evidence on every verdict, with a sample-size caution', () => {
  const a = V('Vendor A'); assert.deepEqual([a.m.accuracy, a.m.fn, a.m.fp, a.m.coverage, a.m.evidence_pct, a.pass], [93.9, 0, 14, 98.3, 100, true]);
  assert.equal(a.m.accuracy_low, 90); assert.match(a.cautions[0], /could be as low as 90%/); });
t('Vendor B: one missed password spray, 78% coverage, and an escalated threat counts against coverage, not as a miss', () => {
  const b = V('Vendor B'); assert.deepEqual([b.m.accuracy, b.m.fn, b.m.coverage, b.m.escalated], [96.1, 1, 78, 49]); assert.deepEqual(b.failed, ['missed', 'coverage']);
  assert.equal(b.misses.find(m => m.kind === 'missed threat').id, S.FN_ID); assert.deepEqual(b.uninvestigated.map(u => u.type), ['Crypto mining finding']); assert.equal(b.m.lowmed_coverage, 75.1); });
t('Vendor C: accurate and fast, but 19 verdicts closed by policy with no evidence fail the evidence floor', () => { const c = V('Vendor C'); assert.deepEqual([c.m.accuracy, c.m.fn, c.m.evidence_pct, c.m.covered - c.m.evidence], [94.3, 0, 91.6, 19]); assert.deepEqual(c.failed, ['evidence']); });
t('speed is checked against Tier 1 on the same alerts', () => { const a = V('Vendor A'); assert.deepEqual([a.m.median, a.m.tier1_median, a.m.ratio, a.m.slower, a.floors.speed.pass], [4.4, 25, 0.18, 3, true]); });
t('claims: the accuracy figures roughly hold; B\'s 99% handled and C\'s every-alert transcript do not', () => {
  const c = (v, m) => R.claims.find(x => x.vendor === v && x.metric === m);
  assert.deepEqual(['Vendor A', 'Vendor B', 'Vendor C'].map(v => c(v, 'accuracy_pct').holds), [true, true, true]);
  assert.deepEqual([c('Vendor B', 'coverage_pct').holds, c('Vendor B', 'coverage_pct').actual, c('Vendor C', 'evidence_pct').holds, c('Vendor C', 'missed_threats').holds], [false, 78, false, true]); });
t('floors come from the plan with their lines; with no reading the guide floors apply', () => {
  assert.equal(R.criteria.find(c => c.key === 'accuracy_min').value, 92); assert.equal(R.criteria.find(c => c.key === 'accuracy_min').origin, 'plan line 4');
  const g = D.build(ctx(), {}, 'rules'); assert.equal(g.criteria.find(c => c.key === 'accuracy_min').value, 90); assert.equal(g.counts.out_of_scope, 0); assert.equal(g.counts.scored, 238); assert.match(g.criteria.find(c => c.key === 'speed_ratio').origin, /default here/); });
t('code decides pass or fail: a plan floor of 95% accuracy fails every vendor', () => {
  const plan = S.PLAN.replace('at least 92 percent, not 90', 'at least 95 percent, not 90'), c = D.prepare({ answer_key: S.ANSWER_KEY, verdicts: S.VERDICTS, plan, reports: S.REPORTS }).ctx;
  const r = D.build(c, Object.assign({}, S.READING, { floors: Object.assign({}, S.READING.floors, { accuracy_min: { value: 95, line: 4 } }) }), 'agent'); assert.equal(r.counts.passing, 0); assert.equal(r.pick, null); assert.match(r.hook, /No vendor passes/); });
t('weights pick among passers: loosen the evidence floor and Vendor A still outscores Vendor C', () => {
  const plan = S.PLAN.replace('Every verdict needs', 'At least 90% of verdicts need'), c = D.prepare({ answer_key: S.ANSWER_KEY, verdicts: S.VERDICTS, plan, reports: S.REPORTS }).ctx;
  const r = D.build(c, Object.assign({}, S.READING, { floors: Object.assign({}, S.READING.floors, { evidence_min: { value: 90, line: 8 } }) }), 'agent');
  assert.equal(r.counts.passing, 2); assert.equal(r.pick.name, 'Vendor A'); assert.ok(r.vendors.find(v => v.name === 'Vendor A').score > r.vendors.find(v => v.name === 'Vendor C').score); });
t('what the reading cannot invent is rejected', () => {
  const r = withReading({
    floors: { accuracy_min: { value: 85, line: 4 }, coverage_min: { value: 95, line: 99 }, bogus: { value: 1, line: 1 } },
    out_of_scope: [{ alert_type: 'Password spray', line: 3 }, { alert_type: 'Phishing', line: 3 }, { alert_type: 'Red team drill marker', line: 6 }],
    claims: [{ vendor: 'Vendor A', metric: 'accuracy_pct', value: 97, line: 7 }, { vendor: 'Vendor Z', metric: 'accuracy_pct', value: 97, line: 7 }, { vendor: 'Vendor B', metric: 'uptime', value: 99, line: 6 }],
    miss_reviews: [{ vendor: 'Vendor A', alert_id: S.FN_ID, cause: 'missing context', quote: 'whatever words here' }, { vendor: 'Vendor B', alert_id: S.FN_ID, cause: 'bad luck', quote: 'treated as the corporate VPN range' }, { vendor: 'Vendor B', alert_id: S.FN_ID, cause: 'wrong context', quote: 'the vendor never wrote this sentence' }],
  });
  const why = r.rejected.map(x => x.why).join(' | ');
  ['does not state that number', 'plan line that does not exist', 'not a floor', 'does not name it', 'does not take anything out of scope', 'not in Vendor A', 'no vendor by that name', 'not a metric', 'not a wrong verdict', 'is not one of the causes', 'not found in the vendor'].forEach(w => assert.ok(why.includes(w), w));
  assert.equal(r.criteria.find(c => c.key === 'accuracy_min').value, 90); assert.equal(r.counts.out_of_scope, 0); assert.equal(r.claims.length, 0); });
t('valid miss reviews attach to the wrong verdicts, and an answer key dispute becomes a question', () => {
  const b = V('Vendor B').misses.find(m => m.id === S.FN_ID); assert.equal(b.cause, 'wrong context');
  assert.equal(V('Vendor A').misses.find(m => m.id === S.DISPUTE_ID).cause, 'answer key may be wrong'); assert.ok(R.questions.some(q => q.question.includes(S.DISPUTE_ID))); });
t('questions: held key rows, the stray rows, claims that do not hold and the plan\'s open question', () => {
  const qs = R.questions.map(q => q.question).join('\n'); [S.CONFLICT, S.PENDING, 'ALR-9001', '99% of alerts handled', 'Full investigation transcript', 'Line 11'].forEach(w => assert.ok(qs.includes(w), w)); });
t('the pattern reading gets the floors, scope and 7 claims, and misses the every-alert claim', () => {
  const c = ctx(), k = D.keywordReading(c), r = D.build(c, k, 'rules');
  assert.deepEqual(Object.keys(k.floors).sort(), ['accuracy_min', 'coverage_min', 'evidence_min', 'max_missed', 'slower_share_max', 'speed_ratio']); assert.equal(r.counts.out_of_scope, 6);
  assert.equal(r.claims.length, 7); assert.ok(!r.claims.some(x => x.metric === 'evidence_pct')); assert.equal(r.rejected.length, 0); assert.equal(r.pick.name, 'Vendor A'); assert.equal(r.weights.origin, 'plan line 9'); });
t('a vendor with no times fails speed; one with no reasoning column has no evidence chain', () => {
  const vv = 'vendor,alert_id,verdict\n' + [...ctx().key.values()].map(a => 'Solo,' + a.id + ',' + a.verdict).join('\n');
  const r = D.build(D.prepare({ answer_key: S.ANSWER_KEY, verdicts: vv, plan: 'x', reports: 'y' }).ctx, {}, 'rules'), s = r.vendors[0];
  assert.deepEqual([s.m.accuracy, s.floors.speed.pass, s.floors.evidence.pass, s.pass], [100, false, false, false]); assert.ok(r.warnings.some(w => /no evidence or reasoning column/.test(w))); });
t('CSV exports: scorecard rows per dimension, every wrong verdict with its cause', () => {
  const sc = D.scorecardCSV(R).trim().split('\n'); assert.equal(sc[0], 'dimension,floor,Vendor A,Vendor B,Vendor C'); assert.ok(sc.some(l => l.startsWith('Result') && l.includes('PASS') && l.includes('FAIL: missed, coverage')));
  const mc = D.missesCSV(R).trim().split('\n'); assert.equal(mc.length - 1, 14 + 7 + 13); assert.ok(mc.some(l => l.includes(S.FN_ID) && l.includes('wrong context'))); });
t('bad input gets a plain error', () => {
  assert.match(D.prepare({ answer_key: 'one line' }).error, /answer key/); assert.match(D.prepare({ answer_key: 'id,foo\n1,2', verdicts: 'x' }).error, /verdict column/);
  assert.match(D.prepare({ answer_key: 'alert_id,human_verdict\n1,pending', verdicts: 'x' }).error, /usable verdict/); assert.match(D.prepare({ answer_key: S.ANSWER_KEY, verdicts: 'vendor,alert_id,verdict\nA,,benign' }).error, /alert id/); });
t('the built page bundles the checks and loads the sample', () => { const h = fs.readFileSync(path.join(__dirname, '../docs/index.html'), 'utf8'); assert.ok(!h.includes('/*BUNDLE*/')); assert.ok(h.includes('const DOMAIN=')); assert.ok(h.includes('Reported accuracy against the checked result')); });
console.log(n + ' tests passed');
