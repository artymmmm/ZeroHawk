---
description: Remaining limits of the opencode go subscription (rolling 5h / weekly / monthly)
---

Check the opencode go subscription limits:

!`curl -s --max-time 10 https://opencode.ai/inference/go/v1/usage -H "Authorization: Bearer ${OPENCODE_API_KEY:-nokey}" || echo "endpoint unavailable"`

Interpret the response:

- `rolling` — a 5-hour window (20% of the monthly allowance), starting with the first request in the window; `weekly` — 50% of the monthly one, resets Monday 00:00 UTC; `monthly` — per the billing cycle.
- For each counter report `status`, `percent` and `resetsAt`.
- `rate-limited` on rolling — means pausing the pipeline's heavy stages (`/analyze`, `/validate`, `/exploit`) until `resetsAt`; cheap stages may continue on the free models (`muse-ember-1.1-free`, `subq-savant-1.4-free`).
- If the response is 401 or "endpoint unavailable" — the key is not set: say where to get a personal API key (OpenCode Console → API) and export `OPENCODE_API_KEY`, or view the spend at opencode.ai/console.
- At the end — a recommendation: which pipeline stages can be launched right now, given the remaining rolling and weekly.
