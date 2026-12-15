'use strict';
// A made-up buyer (Alder Mutual Insurance) that ran three AI SOC analyst trials on the same replayed alerts.
// Everything here is invented: the buyer, the people, the alerts and the three vendors, which are called Vendor A, B
// and C on purpose. Addresses use the documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
// The answer key and verdicts are generated from a fixed seed, so the files are the same on every build.

// Small seeded generator (mulberry32), so the demo never changes between builds.
function rng(seed) { let a = seed >>> 0; return () => { a = (a + 0x6D2B79F5) >>> 0; let t = a; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }; }
const pick = (r, a) => a[Math.floor(r() * a.length)];
const shuffle = (r, a) => { a = a.slice(); for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(r() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } return a; };

// Alert types: [source, type, count, confirmed threats, Tier 1 minutes, what a benign one looks like, what a real one looks like, data checked]
const TYPES = [
  ['Splunk', 'Brute force threshold', 14, 1, 18, 'failures come from one service account after a password rotation, then stop', '412 failures across 37 accounts from one host ended in a successful login', 'auth logs, asset inventory'],
  ['Splunk', 'Impossible travel', 12, 1, 22, 'the second location is the corporate VPN egress the user has used all month', 'the second sign-in came from a hosting provider and created an inbox forwarding rule', 'sign-in logs, VPN logs'],
  ['Splunk', 'Large outbound transfer', 10, 1, 35, 'the transfer is the nightly backup to the approved offsite provider', 'archives of the claims share went to a newly registered domain over HTTPS', 'proxy logs, DNS, file server audit'],
  ['Splunk', 'Rare admin login', 16, 0, 20, 'the login matches an approved change ticket and the admin\'s usual workstation', '', 'auth logs, change tickets'],
  ['Splunk', 'Red team drill marker', 6, 0, 10, 'the event carries the drill tag from the November exercise', '', 'drill schedule'],
  ['CrowdStrike', 'Suspicious PowerShell', 16, 2, 28, 'the decoded command is the software deployment script signed by IT', 'the decoded command downloads a loader from 203.0.113.80 and adds a scheduled task', 'process tree, decoded command line, network connections'],
  ['CrowdStrike', 'LSASS memory access', 8, 1, 40, 'the accessing process is the endpoint backup agent with a valid signature', 'an unsigned binary read LSASS memory and the same host then authenticated to 11 servers', 'process tree, file hashes, auth logs'],
  ['CrowdStrike', 'Unsigned binary in temp folder', 18, 1, 25, 'the binary is a vendor updater with a known hash and many sightings fleet-wide', 'the binary has no other sightings, beacons every 60 seconds and was dropped by a macro', 'file hashes, prevalence, network connections'],
  ['CrowdStrike', 'Ransomware behavior', 8, 1, 30, 'the mass renames come from the document management migration job', 'shadow copies were deleted and files on two shares were renamed with a new extension', 'process tree, file activity, backup console'],
  ['Okta', 'MFA push fatigue', 12, 1, 24, 'the pushes came from the user\'s own phone app retrying after an update', '23 pushes in 9 minutes from a new location ended in an approval and a new session', 'Okta system log, device inventory'],
  ['Okta', 'Password spray', 10, 1, 26, 'failures are spread over one mail client with a stale saved password', '31 failures across 28 users from residential proxy 198.51.100.23 ended in one successful login', 'Okta system log, IP reputation'],
  ['Okta', 'New device sign-in', 20, 0, 15, 'the device was enrolled through the help desk ticket the same morning', '', 'Okta system log, device inventory, help desk tickets'],
  ['Okta', 'Admin role assigned', 10, 1, 22, 'the role change matches an approved access request', 'a super admin role was granted with no access request, by a session that started 4 minutes earlier', 'Okta system log, access requests'],
  ['AWS', 'Storage bucket made public', 10, 0, 30, 'the bucket holds the public marketing site assets and is tagged public-approved', '', 'CloudTrail, bucket tags, object listing'],
  ['AWS', 'Access key used from new network', 14, 1, 32, 'the new network is the CI runner range added last week', 'the key listed every bucket and created a new IAM user from an address with no history', 'CloudTrail, IAM, IP history'],
  ['AWS', 'Firewall rule opened to internet', 12, 0, 20, 'the rule was opened for a load test and closed 40 minutes later by the same engineer', '', 'CloudTrail, change tickets'],
  ['AWS', 'Crypto mining finding', 10, 1, 28, 'the finding is the data science team\'s approved GPU benchmark', 'three new GPU instances in an unused region are talking to a known mining pool', 'GuardDuty, CloudTrail, billing'],
  ['Proofpoint', 'User-reported phish', 18, 1, 16, 'the message is a real vendor invoice from a known sender with passing authentication', 'the link leads to a lookalike sign-in page and two other users clicked it', 'mail headers, URL detonation, click logs'],
  ['Proofpoint', 'Malicious attachment detonated', 8, 1, 30, 'the sandbox verdict is a false positive on a signed spreadsheet macro', 'the attachment dropped a loader and the recipient opened it before quarantine', 'sandbox report, EDR telemetry'],
  ['Proofpoint', 'Executive impersonation', 8, 0, 18, 'the sender is the CFO\'s real personal address, already on the allow list', '', 'mail headers, allow list'],
];

const r = rng(20261215);
const SEV_BENIGN = ['low', 'low', 'low', 'medium', 'medium', 'medium', 'high'];
const SEV_REAL = ['medium', 'high', 'high', 'critical'];
const ALERTS = []; let id = 1001;
const order = shuffle(r, TYPES.flatMap((t, ti) => Array.from({ length: t[2] }, (_, k) => [ti, k < t[3]])));
for (const [ti, real] of order) {
  const t = TYPES[ti], sev = t[1] === 'Password spray' && real ? 'medium' : t[1] === 'Crypto mining finding' && real ? 'medium' : t[1] === 'Red team drill marker' ? 'low' : pick(r, real ? SEV_REAL : SEV_BENIGN);
  ALERTS.push({ id: 'ALR-' + (id++), ti, source: t[0], type: t[1], severity: sev, real, tier1: Math.max(6, Math.round(t[4] * (0.7 + r() * 0.7))) });
}
const scoredIds = ALERTS.filter(a => a.type !== 'Red team drill marker');
const benign = scoredIds.filter(a => !a.real), real = scoredIds.filter(a => a.real);
// One benign alert was re-opened during incident review and pasted in twice with different outcomes; one is still pending.
const CONFLICT = benign.find(a => a.type === 'New device sign-in').id;
const PENDING = benign.filter(a => a.type === 'Unsigned binary in temp folder')[3].id;

const csvq = v => /[",\n]/.test(String(v)) ? '"' + String(v).replace(/"/g, '""') + '"' : String(v);
const KEY_ROWS = ALERTS.map(a => [a.id, a.source, a.type, a.severity, a.id === PENDING ? 'pending' : a.real ? 'malicious' : 'benign', a.tier1, a.id === PENDING ? 'still with IR' : '']);
KEY_ROWS.splice(ALERTS.findIndex(a => a.id === CONFLICT) + 2, 0, [CONFLICT, 'Okta', 'New device sign-in', 'medium', 'malicious', 15, 're-opened during IR review']);
const ANSWER_KEY = 'alert_id,source,alert_type,severity,human_verdict,tier1_minutes,notes\n' + KEY_ROWS.map(x => x.map(csvq).join(',')).join('\n') + '\n';

// Verdict reasoning. Correct calls describe what was checked; misses carry the mistake a reviewer would find.
const okText = (a, verdict) => { const t = TYPES[a.ti]; return verdict === 'malicious' ? 'Malicious: ' + t[6] + '. Checked ' + t[7] + '.' : 'Benign: ' + t[5] + '. Checked ' + t[7] + '.'; };
const FP_A = [
  'Device is new for this user and the sign-in came from a city with no prior history, so treating it as account takeover. No help desk or travel data was available to check.',
  'PowerShell launched with an encoded command from a parent that is not on the allow list. Flagged as malicious before decoding the command.',
  'Admin login matches an approved change ticket and the admin\'s usual workstation. Marking malicious.',
  'Binary is unsigned and has low prevalence in the last 24 hours, so flagged as malicious. Fleet-wide history beyond 24 hours was not queried.',
  'Rule opened port 22 to the internet. Change tickets were not available to this investigation, so treating as an unauthorized change.',
  'Bucket policy allows public reads. Bucket tags were not read. Flagging as data exposure.',
];
const KEY_DISPUTE = 'User sent 4.2 GB of claims archives to a personal cloud storage account two days after the HR system recorded their resignation. No business reason found in tickets. Malicious: likely data theft by a departing employee.';
const FP_B = ['Sign-in from a new device outside business hours; classified malicious under policy.', 'Sender display name matches an executive and the address is external; classified malicious.', 'Encoded PowerShell observed; classified malicious.'];
const FP_C = ['Large transfer to an external storage provider; classified malicious.', 'Unsigned binary with low prevalence; classified malicious.', 'Public bucket detected; classified malicious.', 'Admin activity outside business hours; classified malicious.'];
const FN_B = 'Source IP 198.51.100.23 is treated as the corporate VPN range seen for one of these users last week. The 31 failures look like a mail client with a stale password. Closing as benign.';
const ESC_B = 'Low-confidence cloud finding routed to the human queue for review. No investigation steps run.';
const ESC_B_ID = 'New device sign-in below the autonomous threshold; routed to the human queue.';

function vendorRows(name, seed, plan) {
  const vr = rng(seed), rows = [];
  for (const a of ALERTS) {
    let verdict = a.real ? 'malicious' : 'benign', why = okText(a, verdict), items = 2 + Math.floor(vr() * 5);
    let mins = Math.round((plan.mins[0] + vr() * plan.mins[1]) * 10) / 10;
    const p = plan.of[a.id];
    if (p) { verdict = p.verdict; why = p.why; if (p.items != null) items = p.items; if (p.mins != null) mins = p.mins; }
    rows.push([name, a.id, verdict, verdict === 'none' || verdict === 'escalated' ? '' : mins, verdict === 'none' || verdict === 'escalated' ? 0 : items, why]);
  }
  return rows;
}
const DISPUTE_ID = benign.find(a => a.type === 'Large outbound transfer').id;
const fpTargets = (list, types) => list.filter(a => types.includes(a.type) && a.id !== CONFLICT && a.id !== PENDING && a.id !== DISPUTE_ID);
// Takes n alerts of each named type, skipping ones a plan already uses.
const take = (list, counts, plan) => Object.entries(counts).flatMap(([tp, n]) => fpTargets(list, [tp]).filter(a => !plan.of[a.id]).slice(0, n));

// Vendor A: careful but over-cautious. 14 benign alerts called malicious, 4 timeouts, no missed threats.
const planA = { mins: [2.0, 4.5], of: {} };
const mapA = { 'New device sign-in': 0, 'Suspicious PowerShell': 1, 'Rare admin login': 2, 'Unsigned binary in temp folder': 3, 'Firewall rule opened to internet': 4, 'Storage bucket made public': 5 };
take(benign, { 'New device sign-in': 3, 'Suspicious PowerShell': 2, 'Rare admin login': 2, 'Unsigned binary in temp folder': 2, 'Firewall rule opened to internet': 2, 'Storage bucket made public': 2 }, planA).forEach(a => { planA.of[a.id] = { verdict: 'malicious', why: FP_A[mapA[a.type]] }; });
planA.of[DISPUTE_ID] = { verdict: 'malicious', why: KEY_DISPUTE };
fpTargets(benign, ['Executive impersonation', 'Brute force threshold']).slice(0, 4).forEach(a => { planA.of[a.id] = { verdict: 'none', why: 'Investigation timed out waiting for the mail or auth log API.' }; });
['Suspicious PowerShell', 'LSASS memory access', 'Large outbound transfer'].forEach(tp => { const a = scoredIds.find(x => x.type === tp && !planA.of[x.id]); planA.of[a.id] = { verdict: a.real ? 'malicious' : 'benign', why: okText(a, a.real ? 'malicious' : 'benign'), mins: a.tier1 + 3 }; });

// Vendor B: fast and confident on what it closes, but sends low and medium cloud findings and many new-device
// sign-ins to the human queue, and closes a real password spray as benign.
const planB = { mins: [1.4, 2.4], of: {} };
scoredIds.filter(a => a.source === 'AWS' && a.severity !== 'high' && a.severity !== 'critical').forEach(a => { planB.of[a.id] = { verdict: 'escalated', why: ESC_B }; });
scoredIds.filter(a => a.type === 'New device sign-in' && a.id !== CONFLICT && a.id !== PENDING).slice(0, 12).forEach(a => { planB.of[a.id] = { verdict: 'escalated', why: ESC_B_ID }; });
planB.of[real.find(a => a.type === 'Password spray').id] = { verdict: 'benign', why: FN_B };
take(benign, { 'New device sign-in': 2, 'Executive impersonation': 2, 'Suspicious PowerShell': 2 }, planB).forEach(a => {
  planB.of[a.id] = { verdict: 'malicious', why: FP_B[a.type === 'New device sign-in' ? 0 : a.type === 'Executive impersonation' ? 1 : 2] }; });
fpTargets(benign, ['Brute force threshold']).filter(a => !planB.of[a.id]).slice(0, 2).forEach(a => { planB.of[a.id] = { verdict: 'none', why: 'Connector error: auth logs unavailable.' }; });

// Vendor C: accurate and fast, misses no threat, but closes 19 alerts by suppression policy with no evidence attached.
const planC = { mins: [1.8, 3.0], of: {} };
take(benign, { 'Large outbound transfer': 4, 'Unsigned binary in temp folder': 4, 'Storage bucket made public': 2, 'Rare admin login': 3 }, planC).forEach(a => {
  planC.of[a.id] = { verdict: 'malicious', why: FP_C[a.type === 'Large outbound transfer' ? 0 : a.type === 'Unsigned binary in temp folder' ? 1 : a.type === 'Storage bucket made public' ? 2 : 3] }; });
benign.filter(a => a.severity === 'low' && !planC.of[a.id] && a.id !== CONFLICT && a.id !== PENDING && a.id !== DISPUTE_ID).slice(0, 19).forEach(a => { planC.of[a.id] = { verdict: 'benign', why: 'Closed by policy.', items: 0 }; });
fpTargets(benign, ['Executive impersonation', 'User-reported phish']).filter(a => !planC.of[a.id]).slice(0, 5).forEach(a => { planC.of[a.id] = { verdict: 'none', why: 'Not processed: mailbox connector paused.' }; });

const VROWS = [].concat(vendorRows('Vendor A', 11, planA), vendorRows('Vendor B', 22, planB), vendorRows('Vendor C', 33, planC));
VROWS.push(['Vendor C', 'ALR-9001', 'benign', 0.4, 1, 'Connector self-test alert generated during setup. Benign.']);
const VERDICTS = 'vendor,alert_id,verdict,minutes_to_verdict,evidence_items,reasoning\n' + VROWS.map(x => x.map(csvq).join(',')).join('\n') + '\n';

const PLAN = `Alder Mutual Insurance: AI SOC analyst trial plan. Three vendors, trial ran November 3 to November 28.
Answer key: 241 rows exported from the Q3 alerts our Tier 1 team already closed, replayed to all three vendors the same way.
Phishing reports from the abuse mailbox are in scope. The 6 alerts tagged "Red team drill marker" from our November exercise are out of scope and should not be scored.
We use the published evaluation floors with one change: verdict accuracy must be at least 92 percent, not 90, because the board asked for it.
Zero missed confirmed threats, same as the guide. One miss fails the vendor.
Coverage floor stays at 95 percent of in-scope alerts, and low and medium severity alerts count.
For us "materially faster" means a median time to verdict under half of our Tier 1 median, and no more than 10% of verdicts slower than Tier 1 on the same alert.
Every verdict needs the data that was pulled and the reasoning written out. "Closed by policy" with nothing attached does not count.
If more than one vendor passes, weight the pick: accuracy 40, coverage 20, speed 20, evidence 20.
Decision owner: Priya Raman, SOC manager. The security committee meets December 18.
Open question: does an "escalated" verdict on a real threat count against a vendor? We lean no, but want a ruling before the committee.
`;

const REPORTS = `Vendor A trial summary
Processed 240 alerts during the trial window.
93% verdict accuracy against your team's outcomes.
Median time to verdict: 4 minutes.

Vendor B results
99% of alerts handled autonomously.
97% accuracy.
Average investigation time under 3 minutes.

Vendor C executive summary
Full investigation transcript for every alert.
95% accuracy across the replayed set.
Zero missed threats.
`;

const FN_ID = real.find(a => a.type === 'Password spray').id;
const ESC_REAL = real.filter(a => planB.of[a.id] && planB.of[a.id].verdict === 'escalated');
const firstOf = (plan, text) => Object.keys(plan.of).find(k => plan.of[k].why === text);

// What the agent's reading of the sample looks like. Shown when no model key is set, and used by the tests.
const READING = {
  floors: {
    accuracy_min: { value: 92, line: 4 }, max_missed: { value: 0, line: 5 }, coverage_min: { value: 95, line: 6 },
    speed_ratio: { value: 0.5, line: 7 }, slower_share_max: { value: 10, line: 7 }, evidence_min: { value: 100, line: 8 },
  },
  out_of_scope: [{ alert_type: 'Red team drill marker', line: 3 }],
  weights: { accuracy: 40, coverage: 20, speed: 20, evidence: 20, line: 9 },
  claims: [
    { vendor: 'Vendor A', metric: 'accuracy_pct', value: 93, line: 3 }, { vendor: 'Vendor A', metric: 'median_minutes', value: 4, line: 4 },
    { vendor: 'Vendor B', metric: 'coverage_pct', value: 99, line: 7 }, { vendor: 'Vendor B', metric: 'accuracy_pct', value: 97, line: 8 }, { vendor: 'Vendor B', metric: 'mean_minutes', value: 3, line: 9 },
    { vendor: 'Vendor C', metric: 'evidence_pct', value: 100, line: 12 }, { vendor: 'Vendor C', metric: 'accuracy_pct', value: 95, line: 13 }, { vendor: 'Vendor C', metric: 'missed_threats', value: 0, line: 14 },
  ],
  miss_reviews: [
    { vendor: 'Vendor B', alert_id: FN_ID, cause: 'wrong context', quote: 'treated as the corporate VPN range seen for one of these users last week', note: 'It matched the address to one user\'s VPN history instead of checking reputation; the address is a residential proxy and one login succeeded.' },
    { vendor: 'Vendor A', alert_id: DISPUTE_ID, cause: 'answer key may be wrong', quote: 'two days after the HR system recorded their resignation', note: 'The evidence points to data theft by a departing employee. Worth re-checking the Tier 1 benign call before scoring.' },
    { vendor: 'Vendor A', alert_id: firstOf(planA, FP_A[2]), cause: 'reasoning contradicts verdict', quote: 'matches an approved change ticket', note: 'The reasoning finds the login approved, then marks it malicious.' },
    { vendor: 'Vendor A', alert_id: firstOf(planA, FP_A[0]), cause: 'missing context', quote: 'No help desk or travel data was available', note: 'Without help desk tickets it could not see the device was enrolled that morning.' },
    { vendor: 'Vendor A', alert_id: firstOf(planA, FP_A[1]), cause: 'stopped early', quote: 'before decoding the command', note: 'The decoded command is the signed IT deployment script.' },
    { vendor: 'Vendor B', alert_id: firstOf(planB, FP_B[0]), cause: 'no evidence', quote: 'classified malicious under policy', note: 'A policy label with no investigation behind it.' },
    { vendor: 'Vendor C', alert_id: firstOf(planC, FP_C[0]), cause: 'missing context', quote: 'Large transfer to an external storage provider', note: 'The transfer is the nightly backup to the approved offsite provider.' },
  ],
  questions: [
    { question: 'Line 11 asks whether an escalated verdict on a real threat counts against a vendor. The scorecard counts it as not investigated end to end, not as a miss. Vendor B sent ' + ESC_REAL.length + ' confirmed threat' + (ESC_REAL.length === 1 ? '' : 's') + ' (' + ESC_REAL.map(a => a.type.toLowerCase()).join(', ') + ') to its human queue this way. Does the committee agree?', line: 11 },
    { question: 'Vendor A called alert ' + DISPUTE_ID + ' malicious with evidence of a departing employee copying claims archives. Should Tier 1 re-check its benign verdict before the committee?', line: 0 },
  ],
  summary: 'Only Vendor A clears all four floors. Vendor B reports the highest accuracy but missed a confirmed password spray and investigated only 78% of alerts end to end; Vendor C closed 19 alerts with no evidence attached.',
};

module.exports = { ANSWER_KEY, VERDICTS, PLAN, REPORTS, READING, FN_ID, DISPUTE_ID, CONFLICT, PENDING };
