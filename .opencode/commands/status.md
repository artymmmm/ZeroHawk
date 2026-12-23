---
description: Воронка и статус прогонов
---

Покажи статус системы охоты. Каталог прогонов:

!`ls -d runs/*/ 2>/dev/null || echo "прогонов нет"`

Проверь также остаток лимитов подписки:

!`curl -s --max-time 10 https://opencode.ai/inference/go/v1/usage -H "Authorization: Bearer ${OPENCODE_API_KEY:-nokey}" || echo "endpoint недоступен"`

Для каждого прогона (или указанного в $ARGUMENTS) прочитай `findings.jsonl` и `journal.md`, посчитай воронку: candidate → reproduced → screened-out / not-reproduced → impact-класс (`exploitdev_status`) / not-exploitable → черновик отчёта → critic accept/revise/reject → patched → remediated → submitted. Покажи таблицей по статусам, список подтверждённых находок (impact-класс из `exploitdev_status`) с ID и CWE, черновики отчётов с вердиктами критика, и незакрытые работы: у каких находок нет PoC, exploitdev-вердикта, патча, черновика или вердикта критика. Доложи проценты лимитов (rolling/weekly/monthly) и рекомендацию, что запускать сейчас.
