---
description: Funnel and status of runs
---

Show the status of the hunting system. Run catalog:

!`ls -d runs/*/ 2>/dev/null || echo "no runs yet"`

Also check the remaining subscription limits:

!`curl -s --max-time 10 https://opencode.ai/inference/go/v1/usage -H "Authorization: Bearer ${OPENCODE_API_KEY:-nokey}" || echo "endpoint unavailable"`

For each run (or the one given in $ARGUMENTS) read `findings.jsonl` and `journal.md`, compute the funnel: candidate → reproduced → screened-out / not-reproduced → impact class (`exploitdev_status`) / not-exploitable → report draft → critic accept/revise/reject → patched → remediated → submitted. Show a table by statuses, the list of confirmed findings (impact class from `exploitdev_status`) with ID and CWE, report drafts with critic verdicts, and open work: which findings lack a PoC, an exploitdev verdict, a patch, a draft or a critic verdict. Report the limit percentages (rolling/weekly/monthly) and a recommendation on what to run now.
