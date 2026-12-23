---
description: Stage 12 — патчи и поиск вариантов уязвимости
---

Запусти стадию 9 конвейера. Аргументы: $ARGUMENTS — путь к `runs/...` и опционально ID находки (F-NNN).

Прочитай `RUN_DIR/findings.jsonl`. Если указан F-NNN — только его; иначе все прошедшие CVE-планку (`reproduced` с подтверждённым `exploitdev_status` impact-классом, без патча). Для режима `binary-first` патч невозможен — субагент `patcher` выпишет корневую причину и рекомендацию. После каждого patcher-запуска — обязательный субагент `fixverify` (независимая read-only верификация, методика «Cross-cutting methods (borrowed)» в `kb/craft.md`): вердикт занеси в `patches/<ID>.md` и `journal.md`; `not-remediated` → находка возвращается patcher'у, `inconclusive` → доложи человеку. Доложи: патчи, вердикты fixverify, новые ID вариантов уязвимости (их дальше — в `/validate`).
