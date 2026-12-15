# SOC trial scorecard

A scorecard agent for a buyer running AI SOC analyst trials side by side. It replays the buyer's own adjudicated alerts as the answer key, scores each vendor against floors the buyer wrote in their trial plan, and checks what each vendor says about itself against what it actually did.

The buyer sends four things:

- **The answer key** (CSV): alert id, source, alert type, severity, the human verdict and how long Tier 1 took.
- **Each vendor's verdicts** (CSV): vendor, alert id, verdict, minutes to verdict, evidence items and reasoning.
- **The trial plan** (text): the floors, what is out of scope, the weights and who decides.
- **The vendors' own reports** (text): one section per vendor, as they sent them.

You get back:

- **A scorecard** (CSV) with six dimensions per vendor: accuracy, coverage including low and medium alerts, missed threats, false positives, time to verdict against Tier 1 on the same alerts, and evidence on every verdict. Each floor shows where it came from (a plan line or a default).
- **Pass or fail per vendor,** and a pick among the vendors that pass, weighted as the plan says.
- **Why each wrong verdict happened** (CSV): the cause, with a quote from the vendor's own reasoning.
- **What each vendor says, checked:** every number in a vendor report set against the measured number.
- **Answer key checks:** duplicate rows that disagree and verdicts still pending are held out, and vendor rows for alerts that are not in the key are listed.
- **Questions for the decision owner,** one per open item.

## How the agent works

Code computes every number and every pass or fail. The model only reads prose:

1. `get_overview`, `get_plan` and `get_reports` show the counts, the plan and the reports as numbered lines.
2. The agent turns the plan into floors ("at least 92 percent, not 90"), scope ("red team drill alerts are out of scope") and weights, each citing its line; and turns each report into claims ("99% of alerts handled autonomously").
3. `get_misses` shows each wrong verdict with the vendor's reasoning, and the agent names a cause for each.
4. `check_reading` runs everything on the draft and returns what was rejected. The agent fixes it and calls `submit_reading`.

The server rebuilds the result from the submission. A floor has to be written on the line it cites; an out-of-scope type has to be named on its line; a claim has to sit in that vendor's section with its number stated; a miss review has to be on a real wrong verdict, with a cause from the list and a quote that is in the vendor's reasoning. The model cannot change a score or a result.

## Scoring rules

- A verdict counts as covered when it is malicious or benign. Escalated to a human, or no verdict, counts against coverage, not as a miss.
- Accuracy is correct verdicts over covered alerts. A missed threat is a confirmed threat the vendor called benign.
- An evidence chain means at least one evidence item and reasoning of 40 characters or more.
- Accuracy also shows a 95% lower bound, so a small trial does not look surer than it is.
- A vendor's number holds if it is within 1.5 points of the measured one; minutes hold if the measured median is no more than half a minute above the claim.

## Try it

The demo is made up: Alder Mutual Insurance, 240 alerts from Splunk, CrowdStrike, Okta, AWS and Proofpoint over two weeks, 15 confirmed threats, and three fictional vendors. Files are in `demo/`, and the page loads them by default.

```
npm test        # 37 tests, no model needed
npm start       # http://localhost:3000
```

| Vendor | Says | Checked accuracy | Result |
| --- | --- | --- | --- |
| Vendor B | 97% accuracy, 99% handled | 96.1%, but 1 missed password spray and 78% coverage | Fails |
| Vendor C | 95% accuracy, a transcript for every alert | 94.3%, but 19 alerts closed by policy with no evidence | Fails |
| Vendor A | 93% accuracy | 93.9%, no missed threats, 98.3% coverage, evidence on every verdict | Passes |

Pick by reported accuracy and you choose Vendor B. Checked against the answer key, only Vendor A clears the floors. The scorecard also flags that Vendor A's accuracy could be as low as 90% at this sample size, and that one of Vendor A's false positives may be a wrong answer key row (its reasoning describes a departing employee copying files).

With no model key the page still works: the sample shows a stored reading, and other input gets a pattern reading that finds the floors, scope and most claims.

## Deploy on Cloudflare

```
npm run build
npx wrangler secret put GROQ_API_KEY       # or GEMINI_API_KEY; both have free tiers
npx wrangler secret put ACCESS_CODE        # optional, gates agent runs
npx wrangler deploy
```

Optional: `LLM_PROVIDER` and `LLM_MODEL` to pick a model, `ALLOWED_ORIGIN`, `RUNS_PER_HOUR` (default 12 per address). Keys live only in Cloudflare secrets or a local `.env`, never in the repo. The page in `docs/` also runs on GitHub Pages; set `apiBase` in `docs/config.js` to the Worker's address for the agent.

## Limits

- The guide this follows gives no number for time to verdict. The defaults here (median at most half of Tier 1's, and no more than 10% of verdicts slower than Tier 1 on the same alert) are this tool's own, and a plan line overrides them.
- It scores what it is given. It does not connect to a SIEM or to any vendor.
- The demo buyer, alerts and vendors are made up.
