# Профили стека: что проверять первым делом

Назначение: по стеку цели дать обязательный первопроходный чек-лист и вид подтверждающего артефакта. Это НЕ справочник CWE — модели его знают. Это карта «стек → классы → верификация», привязанная к контрактам конвейера (findings.jsonl, evidence/, песочница).

Intake определяет профиль и копирует релевантные секции в `runs/<run>/kb.md`; analyst обязан отработать чек-лист по своей цели и отчитаться по каждому пункту (нашёл / исключил и почему).

**Чек-лист — нижняя граница, не верхняя.** Обязательная планка гарантирует, что типовые классы не пропущены, — и только. Зона вне чек-листа — не «нерекомендованная», а нормальное место для находок: нестандартные классы, их комбинации, логические баги, неизвестные ранее техники. По опыту OpenAI, агенты находили принципиально новые способы эксплуатации, не входившие ни в один известный список; поиск, ограниченный чек-листом, такого не даст никогда. Отчётная дисциплина одна и та же: по пунктам чек-листа — «нашёл / исключил», по всему остальному — свободно, с тем же стандартом артефакта.

## Version-pinned references (mandatory checklist item, every profile)

Every behavior claim must be verified against documentation of the EXACT versions recorded for the target (`target.json` `version_pinned`, scout notes: language runtime, framework, key libraries) — not "latest" docs. Wrong-version docs make the claim an assumption: state it as such in the card, with what would confirm or refute it. Per-stack pointers (pin the version line):

| Stack | Pin references to |
| --- | --- |
| C/C++ | cppreference per language standard; project docs/ABI pages for the pinned release |
| Java | JDK API docs for the pinned line (default behavior differs across JDKs); framework docs for the pinned minor |
| Python | docs.python.org/\<version\> (stdlib behavior changes between minors); PEP status for the pinned version |
| PHP | php.net manual per version (semantics of `==`, arrays, scope changed across majors); framework docs pinned |
| JS/Node | MDN per language version; Node API docs for the pinned release line |
| Go | pkg.go.dev per module version; go.mod toolchain line |

This section is part of the kb pack intake copies into `runs/<run>/kb.md`; analysts report per checklist item which doc version backed the claim.

## Tool lane (step 0.5, orchestrator, agent-free)

Deterministic scanners/linters are run ONCE by the ORCHESTRATOR right after intake (`kb/tool_prepass.py` → `runs/<run>/tools/`: raw reports + per-tool `status.jsonl`) — tool coverage never depends on agent behavior. Consolidation (step 3.5: `kb/consolidate_tools.py` for the mechanical screen + the `consolidator` subagent for per-row judgment) merges security-relevant findings with the analyst registry. Consumption rules for every downstream stage: tool output is a candidate signal (scout queue boost, consolidation hypothesis cards) and a falsification aid (analyst, triage) — NEVER a verdict; a partial/failed/not-installed tool run means unknown coverage for that stack, not a clean file; statuses are recorded per tool, per run.

## C/C++: парсеры, кодеки, библиотеки форматов

- Поверхность: attacker-controlled длины/смещения/счётчики из файла или протокола → memcpy/индексация/аллокации.
- Чек-лист: границы (длина vs буфер, off-by-one, знаковость WORD/DWORD), целые (переполнение счётчик*размер, усечение), жизненный цикл (UAF, double free, free в error-путях), ownership (кто владеет буфером, free через чужой указатель), гонки (однопоточность ≠ безопасные глобальные структуры), debug-пути (`#ifdef DEBUG`, недостижимые по умолчанию), alloc-бомбы (счётчик из файла → calloc без верхнего предела).
- Инструменты: сборка ASAN/UBSAN в песочнице; cppcheck/clang-tidy предпроход; AFL++ при harness.
- Артефакт: трейс санитайзера с указанием функции из карточки находки.

## C/C++: kernel / драйверы

- Поверхность: syscall/ioctl/netlink, достижимые от unprivileged.
- Чек-лист: usercopy-границы, refcount (leak → UAF), локи (какие реально защищают объект), copy_to/from_user по недоверенным длинам, integer truncation на границе user/kernel, нестандартные ioctls без проверки привилегий.
- Инструменты: KASAN/KCSAN ядро в VM-бэкенде; syzkaller corpus по syscall-поверхности.
- Артефакт: краш с KASAN-трейсом в консоли ВМ (`sandbox.sh console`).

## Memory-safe + unsafe-барьер (Rust unsafe / Go cgo / JNI / C-extension)

- Поверхность: сам барьер — unsafe-блоки, cgo-вызовы, C-расширения Python/Node.
- Чек-лист: инварианты, которые safe-код считает соблюдёнными (длина Rust-среза vs длина C-буфера), время жизни указателей через границу, паники/исключения внутри extern-вызовов, transmute.
- Инструменты: ASAN поверх FFI-границы; клэнг-анализ по C-части.
- Артефакт: трейс санитайзера с кадром в unsafe-блоке/библиотеке.

## Web-приложения (любой язык, свой стенд)

- Поверхность: эндпоинты, роли, сессии, загрузки.
- Чек-лист: authz per-object (IDOR: подмена ID в запросе при чужой сессии — самый урожайный класс), инжекции (SQL/NoSQL/шаблоны/команды), SSRF (URL из запроса → исходящие), обработка upload (content-type confusion, path traversal при сохранении), десериализация, CSRF/сессионные флаги, race на повторные запросы (балансы, лимиты).
- Инструменты: semgrep по sink'ам; ручные запросы на своём стенде через прокси-лог (mitmproxy).
- Артефакт: пара запрос/ответ — ожидаемое vs наблюдаемое, с токенами двух тестовых ролей.

## CLI-инструменты

- Чек-лист: обработка argv/окружения, path traversal по входному пути, symlink-гонки на временных файлах, форматные строки, инжекция в вывод/логи.
- Артефакт: скрипт запуска + вывод, демонстрирующий пересечение границы (файл вне sandbox-каталога, чужой процесс).

## Сетевые демоны / парсеры протоколов

- Чек-лист: парсинг до аутентификации, length-поля vs реальный кадр, DoS по ресурсам (аллокации из заголовков), неполная валидация при ресинхронизации.
- Инструменты: boofuzz/Peach на своём стенде; AFL++ по кодировке кадров.
- Артефакт: краш демона с трейсом + минимальный воспроизводящий кадр (hex-дамп).

## Архиваторы / извлечение файлов

- Чек-лист: zip-slip (пути с ../ при извлечении), symlink в архиве, счётчики записей без предела, декомпрессионные бомбы, collisions имен.
- Артефакт: файл, созданный вне целевого каталога извлечения.

## Криптоприменяющий код

- Чек-лист: не то, что знает модель (ECB плохо), а связки: nonce из attacker-контролируемого источника, сравнение секретов без constant-time, ключи в логах, IV переиспользование в протоколе.
- Артефакт: скрипт, демонстрирующий предсказуемость nonce/утечку через timing на стенде.

## Управляемые языки: общий корень и идиоматика

Общий корень (одинаков для Python/PHP/JS, покрывается профилем Web-приложения):
инжекции (SQL/шаблоны/команды), path traversal, SSRF, authz per-object (IDOR),
upload-handling, race на бизнес-логике, крипто-связки. Ниже — только то, что
РАЗЛИЧАЕТСЯ: идиоматические sinks и цепочки. Боты (semgrep/CodeQL/Dependabot)
знают generic-паттерны; находки живут в идиоматике, которую боты не покрывают.
Верификация «fixed at pin» в этих экосистемах — по версии релиза (не по
commit-ancestor), история уязвимостей тянется через OSV/GHSA
(`fetch-history.py --osv <ecosystem> <package>`), NVD-покрытие слабее.

### Python

- Поверхность: десериализация, subprocess/shell, пути и архивы, eval-семейство, FFI-барьер (C-расширения возвращают весь C-чеклист выше).
- Чек-лист:
  - Десериализация: pickle (RCE by design — искать любой pickle.loads на данных извне), yaml.load/yaml.FullLoader (gadget-цепочки, класс CVE-2020-14343: FullLoader НЕ безопасен), marshal/shelve.
  - Команды: `shell=True` + строковая сборка argv; os.system; экранирование своими руками вместо shlex.quote/subprocess-списков.
  - eval/exec на конфигах и данных; format-string/info-leak: `"{0.__class__.__init__.__globals__}".format(obj)`; f-string SQL.
  - Пути: `os.path.join("/etc", "/passwd")` → `"/passwd"` (абсолютный второй аргумент молча отбрасывает первый); open() по пользовательскому пути; zip extract без нормализации членов (zip-slip); **tarfile.extractall** (traversal via `../`/абсолютные имена членов — класс CVE-2007-4559).
  - ReDoS: катастрофический бэктрекинг на attacker-длинах входа.
  - XML: lxml/ElementTree XXE, отсутствие defusedxml.
  - Web-идиоматика: Jinja2 SSTI, DEBUG=True утечки, SQL через text()/сырые f-string вместо ORM, PIL decompression bombs (Image.MAX_IMAGE_PIXELS обходим pre-auth).
  - FFI: C-расширения (lxml, PIL, psycopg) — профиль «memory-safe + unsafe-барьер».
- Инструменты: semgrep + bandit предпроход; pip-audit для known-fixed; PoC в venv на своём стенде; ASAN поверх C-расширения при FFI-находке.
- Артефакт: скрипт с payload + наблюдаемый эффект (выполненная команда/файл/утёкший глобал); для FFI — трейс ASAN.

### PHP

- Поверхность: unserialize-гаджеты и phar://, include-семейство, upload-блэклисты, WP-идиоматика.
- Чек-лист:
  - **unserialize() на пользовательских данных** — сигнатурный класс: гаджет-охота по собственным классам кодовой базы (magic __wakeup/__destruct/__toString → sink); **phar://** — file_exists/getimagesize по пользователю запускает unserialize метаданных phar.
  - SQLi: конкатенация строк вместо prepared; `$wpdb->query("... $_REQUEST[...]")` (WP-идиоматика).
  - LFI→RFI: include/require с пользовательским сегментом; обёртки php://filter (исходный код в base64), data://, zip://.
  - Upload: блэклист расширений вместо whitelist; двойное расширение (.php.png); .htaccess загрузка; доверие content-type/getimagesize.
  - Команды: system/exec/shell_exec/passthru/обратные кавычки; escapeshellarg только на последнем аргументе (классический обход).
  - Логические ловушки: `==` вместо `===` (магические хэши: `"0e123"=="0e456"` true), in_array без strict, md5 для токенов, session fixation.
  - Устаревшее, но живое в легаси: $$var, create_function, preg_replace /e.
  - WP-плагины: AJAX-обработчики без current_user_can (nopriv+пропущенная проверка роли = #1 класс), nonce-проверки CSRF отсутствуют, опции сериализуются unserialize'ом.
- Инструменты: semgrep (p/php); docker php-fpm образ на стенде; гаджет-PoC своими классами.
- Артефакт: PoC-объект + сработавший magic-метод/sink; для authz — пара запросов с токенами двух ролей.

### JS / Node

- Поверхность: prototype pollution, exec-vs-spawn, пути, шаблоны, ORM-инжекции.
- Чек-лист:
  - **Prototype pollution**: merge/extend/deepclone пользовательского JSON (`__proto__`, `constructor.prototype`) → sink'ы: аргументы child_process, опции шаблонизаторов, конфиги; клиентская: `jQuery.extend(true, {}, user)`. Цепочка pollution→RCE — основной трофейный класс.
  - Команды: `exec` со строкой идёт через sh -c (инжекция `$(...)`/бэктиков); `spawn` со списком аргументов безопасен — искать exec/execSync с конкатенацией.
  - Пути: path.join НЕ нормализует `../`; res.sendFile с escape из root; unzip-библиотеки без санитизации членов.
  - Шаблоны: SSTI в EJS/Eta/nunjucks (историч. RCE через опции/рендер пользовательского шаблона).
  - ORM: operator injection (Sequelize where: `{"$like"...}`), Mongo `$where`/`$ne` auth bypass.
  - auth: JWT alg:none/неверифицированный header, отсутствие CSRF на state-changing.
  - vm-модуль как «песочница» — НЕ граница безопасности (классический escape); eval/Function на конфигах.
  - ReDoS: уязвимые regex на attacker-длинах.
  - Десериализация: node-serialize (IIFE в payload), serialize-javascript обходы экранирования.
- Инструменты: semgrep (p/javascript), npm audit; ReDoS-проверка crafted-входом с таймингом; pollution — before/after дампы прототипа.
- Артефакт: дамп прототипа до/после + эффект в sink'е; для RCE — файл/процесс в песочнице; тайминг-таблица для ReDoS.

### Java

- Поверхность: JVM-десериализация, expression/скрипт-движки и их sandbox'ы, HQL-инъекции, XXE, SSRF через URLConnection, zip-slip, права-модель монолитов (wiki/portal/Jenkins-класс).
- Чек-лист:
  - **Десериализация**: `ObjectInputStream.readObject` на данных извне (stored payload/cookie/import); XStream до 1.4.18 — allow-by-default (RCE by design); Jackson `enableDefaultTyping`/`@JsonTypeInfo` на пользовательском JSON; гаджет-инвентарь строится по dependency tree (shaded commons-collections/beanutils/groovy/rome/xalan), не по собственным классам репо.
  - **Expression/скрипт-движки** (сигнатурный класс Java-монолитов): `ScriptEngine.eval|Velocity.evaluate|GroovyShell.evaluate|SpEL parseExpression|JEXL` на пользовательских данных; sandbox-эскейпы (Groovy `SecureASTCustomizer`, Velocity `.class`-access, SpEL `T(...)` vs `SimpleEvaluationContext`); ключевой вопрос — права какого принципала гейтят sink: права ПОСЛЕДНЕГО РЕДАКТОРА контента vs исполняющего пользователя (класс XWiki CVE-2025-24893 script macros, KEV); preview/email/scheduler-контексты рендера могут молча повышать права.
  - **HQL/SQLi**: конкатенация в `createQuery`; sort/dir/column-параметры (идентификаторы не биндятся — CVE-2025-52472 класс); HQL без UNION, но с subselect; имя entity из пользовательского ввода = произвольная сущность.
  - **XXE**: каждая фабрика на parse-пути (DocumentBuilderFactory/SAXParser/XMLInputFactory/TransformerFactory/SAXReader) без `disallow-doctype-decl`/`accessExternalDTD` на КОНКРЕТНОМ инстансе; дефолты зависят от JDK-версии — проверять на пин-JDK.
  - **SSRF**: `new URL` + `openConnection` из запроса; схемы `file://`/`jar://` без allowlist; redirect-following; DNS-rebinding окно между `getByName` и connect.
  - **Пути/архивы**: `ZipEntry.getName()` без canonical-path containment (zip-slip); canonical-check ДО открытия файла обходится symlink'ом; `getResourceAsStream` по пользовательскому пути = чтение classpath (WEB-INF, секреты).
  - **Команды**: `Runtime.exec(String)` — НЕ shell (tokenize по пробелам, `;`/backticks мертвы); реальная инъекция = собранная `sh -c`-обёртка или option injection (`-D...`, `--config path`). Фальсификация: строковая форма без метасимволов — не находка.
  - **Крипто/RNG**: `java.util.Random` для токенов (предсказуем), MD5/SHA1 для секретов, `Cipher.getInstance("AES")` = ECB по умолчанию; remember-me/reset-токены из `Random` = предсказуемый класс.
  - **Authz-модель**: REST-эндпоинты без `@RolesAllowed`/`@PreAuthorize` при покрытых соседях; права на уровне UI-рендера, но не state-changing endpoint; tenant/wiki-farm scope confusion (IDOR монолитов); filter-цепочки web.xml, обходимые нормализацией пути (`..;`, encoding, dispatch FORWARD/ERROR).
- Инструменты: ручной grep-преход по sink-идиомам (боты CodeQL/semgrep покрывают generic, не идиоматику); `mvn dependency:tree` для гаджет-инвентаря; JUnit/curl regression на пачтере; стенд — официальный docker-образ вендора (tomcat/jetty + WAR + DB), multi-role сиды, JDK пин-линии (Nashorn убран в JDK 15+).
- Артефакт: пара запросов двух ролей для authz; gadget-trace (stack trace readObject→gadget→sink) для десериализации; marker file/process + права регистрирующего vs исполняющего для RCE через скрипт-макрос; контент известного файла для traversal/XXE.

### Go

- Поверхность: argument injection в helper-бинарники (git/ssh/docker plumbing — сигнатурный класс Go-форжей), SSRF-by-feature (webhooks/mirror/proxy = продукт), path containment после filepath.Join, ORDER BY-инъекции в xorm/gorm, mass assignment через json.Unmarshal в экспортируемые поля, math/rand-токены.
- Чек-лист:
  - **Argument injection**: `exec.Command` никогда не запускает shell — инъекция = пользовательские данные как элемент argv helper-бинарника: git `-c core.sshCommand=...` / `--upload-pack` / `--config` (= RCE), ssh `-oProxyCommand`, docker `--config`. Фальсификация: `;`/backticks в argv инертны; реальная shell-инъекция только при `sh -c`-обёртке.
  - **Path containment**: `filepath.Join(base, "../../x")` чистит результат, но НЕ содержит — проверка должна быть на JOINленном/CLEAN-пути (`filepath.Rel` или prefix-check на Abs+Clean); `http.ServeFile` отбивает `..` в r.URL.Path, но не программные пути из БД.
  - **SSRF**: http.Client по умолчанию гоняет до 10 redirect'ов включая понижение схемы; `url.Parse` принимает backslash/`///host`; нет custom `DialContext` = rebinding-окно; webhooks/mirror хранят attacker-URL и стреляют правами сервера.
  - **SQL**: идентификаторы (ORDER BY/sort/column) не биндятся — конкатенация; xorm `SQL()/Where()` и gorm `Raw()/Expr()/Order()` с пользовательскими фрагментами.
  - **Mass assignment**: `json.Unmarshal(body, &obj)` перезаписывает все присутствующие в JSON экспортируемые поля (admin/role/owner) — нет DTO/allowlist = находка; gorm `Updates(struct)` пишет все non-zero поля.
  - **RNG**: `math/rand` для токенов (до Go 1.20 глобальный source детерминирован) вместо crypto/rand; предсказуемость демонстрировать на пин-тулчейне.
  - **JWT**: `jwt.Parse` без `ValidMethods` = alg confusion; `subtle.ConstantTimeCompare` отсутствует на сравнении токенов/OTP.
  - **Authz**: маршруты без auth-middleware при покрытых соседях (в Go нет аннотаций — смотреть блок регистрации роутера); admin-check на list, но не на sub-action; API-token путь пропускает 2FA-проверки веб-пути.
  - **Архивы**: tar/zip `Header.Name` без containment (zip-slip), extraction без лимитов размеров/счётчиков.
- Инструменты: golangci-lint pre-pass at intake (signal, not verdict); grep-преход + инвентарь `go.mod`/`go.sum` (аналог dependency tree — бинарник = поверхность); стенд — официальный docker-образ вендора на пин-тег; `go test` regression на пачтере; CGO/SQLite-драйвер должен совпадать с пин-сборкой (mattn vs modernc).
- Артефакт: constructed argv (лог/дебаг) + marker process для arg-injection; лог внутреннего listener'а для SSRF; пара запросов двух ролей для authz; object-state before/after для mass assignment; predicted token + принятый запрос для RNG.
