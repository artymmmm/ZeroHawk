---
description: Funnel and status of runs
---

Show the status of the hunting system. Run catalog:

!`ls -d runs/*/ 2>/dev/null || echo "no runs yet"`

For each run (or the one given in $ARGUMENTS) read `findings.jsonl` and `journal.md`, compute the funnel: candidate → reproduced → screened-out / not-reproduced → impact class (`exploitdev_status`) / not-exploitable → report draft → critic accept/revise/reject → patched → remediated → submitted. Show a table by statuses, the list of confirmed findings (impact class from `exploitdev_status`) with ID and CWE, report drafts with critic verdicts, and open work: which findings lack a PoC, an exploitdev verdict, a patch, a draft or a critic verdict. End with a recommendation on what to run next.
