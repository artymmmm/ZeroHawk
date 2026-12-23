---
description: Остаток лимитов подписки opencode go (rolling 5ч / weekly / monthly)
---

Проверь лимиты подписки opencode go:

!`curl -s --max-time 10 https://opencode.ai/inference/go/v1/usage -H "Authorization: Bearer ${OPENCODE_API_KEY:-nokey}" || echo "endpoint недоступен"`

Интерпретируй ответ:

- `rolling` — окно 5 часов (20% месячной нормы), стартует с первого запроса в окне; `weekly` — 50% месячной, сброс в понедельник 00:00 UTC; `monthly` — по биллинг-циклу.
- Для каждого счётчика доложи `status`, `percent` и `resetsAt`.
- `rate-limited` на rolling — значит объёмные стадии конвейера (`/analyze`, `/validate`, `/exploit`) ставить на паузу до `resetsAt`; дешёвые стадии можно продолжать на бесплатных моделях (`muse-ember-1.1-free`, `subq-savant-1.4-free`).
- Если ответ 401 или «endpoint недоступен» — ключ не задан: скажи, где взять personal API key (OpenCode Console → API) и экспортировать `OPENCODE_API_KEY`, либо посмотреть расход в консоли opencode.ai/console.
- В конце — рекомендация: какие стадии конвейера можно запускать прямо сейчас, исходя из остатка rolling и weekly.
