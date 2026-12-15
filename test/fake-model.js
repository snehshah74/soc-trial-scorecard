'use strict';
// Scripted stand-in for an OpenAI-compatible chat API, for tests. Not a real model.
// It reads the overview, plan, reports and misses, then checks and submits a reading that adds three things the files
// do not support: an accuracy floor of 85 the plan never states, a claim of 100% coverage for Vendor A that its report
// never makes, and a miss review whose quote is not in the vendor's reasoning. The server must drop all three.
const S = require('../lib/sample');
const call = (id, name, args) => ({ id, type: 'function', function: { name, arguments: JSON.stringify(args) } });
const plan = Object.assign({}, S.READING, {
  floors: Object.assign({}, S.READING.floors, { accuracy_min: { value: 85, line: 4 } }),
  claims: S.READING.claims.concat([{ vendor: 'Vendor A', metric: 'coverage_pct', value: 100, line: 2 }]),
  miss_reviews: S.READING.miss_reviews.concat([{ vendor: 'Vendor B', alert_id: S.FN_ID, cause: 'stopped early', quote: 'did not check IP reputation at all' }]),
});
const steps = [[call('a1', 'get_overview', {}), call('a2', 'get_plan', {})], [call('a3', 'get_reports', {}), call('a4', 'get_misses', { vendor: 'Vendor B' })], [call('a5', 'check_reading', plan)], [call('a6', 'submit_reading', plan)]];
function fetchImpl() {
  return async (url, o) => {
    const m = JSON.parse(o.body), nt = m.messages.filter(x => x.role === 'assistant').length;
    return { ok: true, json: async () => ({ choices: [{ message: { role: 'assistant', content: null, tool_calls: steps[Math.min(nt, steps.length - 1)] } }], usage: { prompt_tokens: 50, completion_tokens: 20 } }) };
  };
}
module.exports = { fetchImpl, plan };
