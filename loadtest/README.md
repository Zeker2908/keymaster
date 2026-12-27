# Нагрузочные и функциональные тесты API keymaster (k6)

Нагрузочные профили эмулируют работу админа в панели через **gateway** (как реальный
клиент), а не напрямую в keymaster: логин → просмотр пользователей → карточки/правила →
редкие записи → выход. Полный контрактный тест `full.js` дополнительно проходит все
эндпоинты API, включая негативные сценарии.

## Состав

| Файл | Что делает |
|---|---|
| `k6/common.js` | конфиг из env, HTTP-хелперы, кастомные метрики (`login_duration`, `lt_business_errors`, `lt_users_created`) |
| `k6/smoke.js` | 1 VU, 1 полный цикл — проверка стенда и скриптов |
| `k6/session.js` | основной профиль: сессии админа с think time и порогами |
| `k6/full.js` | полный функциональный контрактный тест по всем эндпоинтам API (1 VU, 1 проход) |
| `k6/lifecycle.js` | многоролевой нагрузочный цикл: первый админ → роли/клиент/делегация → регистратор → второй админ и правила → ротация секрета |
| `../docker-compose.loadtest.yml` | отключает тормоза, ускоряет обновление правил gatekeeper и добавляет сервис `k6` (profile `loadtest`) |

## Профиль `session.js`

Одна итерация = одна сессия пользователя (~5–10 c с учётом think time 1–3 c):

- `100%` — login и logout (реальная стоимость Argon2 на каждом входе);
- `100%` — список пользователей;
- `100%` — карточка случайного пользователя (из выдачи или засеянных);
- `25%` — правила роли (`/admin/roles/{role}/rules`);
- `15%` — публичные правила;
- `10%` — refresh с ротацией токена;
- `2%` — создание пользователя (и в половине случаев назначение роли);
- `3%` — неудачный логин (проверяем 401, не считаем его ошибкой транспорта).

Доли меняются env: `ROLE_RULES_RATE`, `PUBLIC_RULES_RATE`, `REFRESH_RATE`,
`CREATE_USER_RATE`, `FAILED_LOGIN_RATE` — можно перекосить профиль (например, только чтения:
`CREATE_USER_RATE=0 FAILED_LOGIN_RATE=0`).

## Полный функциональный тест `full.js`

Последовательный проход (1 VU, 1 итерация, ~180 запросов и ~500 проверок) по всем
эндпоинтам API из README/OpenAPI. Пользовательский трафик идёт через gateway,
служебные вызовы (`/v1/rules`, `/v1/jwks`) — напрямую в keymaster по `KEYMASTER_URL`,
health и метрики — на management-интерфейсе keymaster по `KEYMASTER_MANAGEMENT_URL`
(порт `9000`).

Что проверяет:

- здоровье gateway (`/health/live|ready`), keymaster (`/health/live|ready|started`),
  `/metrics`; `/v1/rules` (`ETag`, `If-None-Match` → 304, `Cache-Control`, `X-Rules-Version`)
  и `/v1/jwks` (только публичные поля, `Cache-Control: no-store`);
- единый конверт ошибок `ErrorResponse`, эхо `X-Request-Id`, JWT access-токен
  (`sub`, `roles`, `iss`, `aud`, `exp`, `kid`) и формат refresh-токена;
- вход (200/401/400), ротация refresh, повтор старого токена → 401 и отзыв цепочки,
  logout/logout-all, web-flow на HttpOnly cookie (login/refresh/logout/logout-all),
  смена собственного пароля;
- пользователи и принципалы: создание/дубликат/слабый пароль, пагинация и валидация
  списка, получение/404/невалидный UUID, назначение и снятие ролей (идемпотентно,
  защита `account`), disable/enable с отзывом сессий, сброс пароля администратором;
- роли и правила: создание/дубликат/валидация, правила ролей и публичные правила,
  `ROLE_PROTECTED`/`RULE_PROTECTED`, `RULE_ALREADY_EXISTS`, `INVALID_RULE`, удаление,
  изменение и возврат ETag документа `/v1/rules`;
- делегации ролей: список, добавление/удаление, `ROLE_PROTECTED`, `DELEGATION_CHAIN`,
  `DELEGATION_UNSAFE`, создание пользователей регистратором (прямой вызов с
  `X-User-Id`/`X-User-Roles`);
- API-клиенты: создание (секрет один раз, `Cache-Control: no-store`), дубликат,
  запрещённые/неизвестные роли, `client_credentials` через Basic (успех, неверный
  секрет, отсутствие авторизации, неверный `grant_type`), ротация секрета и disable/enable;
- signing-ключи: список без приватных полей, создание преемника (`PLANNED`), дубликат
  `KEY_SUCCESSOR_EXISTS`, невалидное расписание, неизвестный/недопустимый алгоритм,
  отказ отзыва активного ключа без готового преемника, отзыв запланированного ключа,
  неизвестный и невалидный `kid`.

## Многоролевой нагрузочный цикл `lifecycle.js`

Одна итерация VU — жизненный цикл проекта `<project>` с уникальными ролями
`<project>.registrar` (менеджер) и `<project>.user` (делегируемая роль):

1. Первый админ входит, меняет собственный пароль через `POST /auth/password`,
   перелогинивается с новым паролем.
2. Создаёт роли, API-клиента, назначает ему `registrar`, выдаёт роли правило
   `POST /api/keymaster/v1/admin/users` (`service=keymaster`), делегирует
   `registrar -> user`, создаёт второго админа.
3. Клиент получает токен по `client_credentials` и через gateway регистрирует
   `REGISTER_USERS` пользователей с ролью `user`.
4. Первый админ обновляет токен (`POST /auth/refresh`) и выходит.
5. Второй админ входит, создаёт `RANDOM_ROLE_RULES` правил роли `user` и
   `RANDOM_PUBLIC_RULES` публичных правил для случайных сервисов/путей, проверяет
   списки правил и документ `/v1/rules` (200 + `ETag`, затем 304).
6. С вероятностью `SECRET_ROTATE_RATE` ротирует секрет клиента, проверяет старый
   секрет на 401, новый — на 200 и регистрирует клиентом ещё одного пользователя.
   С вероятностями `USER_TOGGLE_RATE` и `FAILED_LOGIN_RATE` делает disable/enable
   пользователя и неудачный вход.
7. С вероятностью `CLEANUP_RATE` (по умолчанию 1) удаляет созданные правила, чтобы
   не упереться в `RULES_MAX_TOTAL_RULES`, и выходит.

Первый админ на каждый VU создаётся в `setup()` bootstrap-админом
(`lta.<run>.<vu>`): менять пароль одной учёткой из параллельных VU нельзя, смена
пароля отзывает сессии. После смены пароля VU запоминает новый пароль для следующей
итерации.

Сразу после добавления правила регистратору gateway может отдавать `403`, пока не
обновит снимок `/v1/rules`. `lifecycle.js` считает такой `403` ожидаемым и повторяет
запрос до `RULE_PROPAGATION_TIMEOUT` (по умолчанию 20 c) с шагом
`RULE_PROPAGATION_POLL`; в override для gatekeeper выставлено `RULES_REFRESH_SECS=1`,
поэтому обычно хватает нескольких попыток. Без override правило доедет за 15 c, и цикл
будет заметно медленнее.

## Запуск

Сначала поднять стенд и заново создать keymaster с настройками для нагрузки
(иначе логины упрутся в штатные лимиты):

```bash
docker compose -f docker-compose.yml -f docker-compose.loadtest.yml up -d keymaster
```

Smoke (быстрая проверка, что всё зелёное):

```bash
docker compose -f docker-compose.yml -f docker-compose.loadtest.yml --profile loadtest \
  run --rm k6 run /scripts/smoke.js
```

Полный контракт всех эндпоинтов (1 VU, один последовательный проход):

```bash
docker compose -f docker-compose.yml -f docker-compose.loadtest.yml --profile loadtest \
  run --rm k6 run /scripts/full.js
```

Многоролевой цикл проекта (по умолчанию 10 VUs, 2m, ramp 20 c):

```bash
VUS=10 DURATION=2m RAMP=20s docker compose -f docker-compose.yml -f docker-compose.loadtest.yml \
  --profile loadtest run --rm k6 run /scripts/lifecycle.js
```

Быстрая проверка цикла без долгой нагрузки:

```bash
VUS=1 DURATION=20s RAMP=3s docker compose -f docker-compose.yml -f docker-compose.loadtest.yml \
  --profile loadtest run --rm k6 run /scripts/lifecycle.js
```

Нагрузка (20 VUs, 3 минуты, ramp 30 c):

```bash
VUS=20 DURATION=3m RAMP=30s docker compose -f docker-compose.yml -f docker-compose.loadtest.yml \
  --profile loadtest run --rm k6 run /scripts/session.js
```

После прогона вернуть обычные лимиты и сессии:

```bash
docker compose up -d keymaster
```

Без compose (k6 на хосте):

```bash
docker run --rm --network host -v "$PWD/loadtest/k6:/scripts:ro" \
  -e BASE_URL=http://localhost:8080 -e ADMIN_PASSWORD='<пароль bootstrap-админа>' \
  -e VUS=10 -e DURATION=2m \
  grafana/k6:1.8.3 run /scripts/session.js
```

Полный тест без compose (keymaster доступен напрямую на 8082, management-интерфейс — на 9000):

```bash
docker run --rm --network host -v "$PWD/loadtest/k6:/scripts:ro" \
  -e BASE_URL=http://localhost:8080 -e KEYMASTER_URL=http://localhost:8082 \
  -e KEYMASTER_MANAGEMENT_URL=http://localhost:9000 \
  -e ADMIN_PASSWORD='<пароль bootstrap-админа>' \
  -e SIGNING_ALLOWED_ALGORITHMS=PS256 \
  grafana/k6:1.8.3 run /scripts/full.js
```

Многоролевой цикл без compose (стенд уже поднят с override, иначе упрётся в лимиты):

```bash
docker run --rm --network host -v "$PWD/loadtest/k6:/scripts:ro" \
  -e BASE_URL=http://localhost:8080 -e KEYMASTER_URL=http://localhost:8082 \
  -e ADMIN_PASSWORD='<пароль bootstrap-админа>' \
  -e VUS=5 -e DURATION=1m -e RAMP=15s \
  grafana/k6:1.8.3 run /scripts/lifecycle.js
```

## Переменные

| Переменная | По умолчанию | Смысл |
|---|---|---|
| `BASE_URL` | `http://localhost:8080` | вход через gateway (в compose — `http://gatekeeper:8080`) |
| `KEYMASTER_URL` | `http://localhost:8082` | прямой keymaster для `/v1/rules`, `/v1/jwks` (в compose — `http://keymaster:8080`) |
| `KEYMASTER_MANAGEMENT_URL` | `http://localhost:9000` | management-интерфейс keymaster для `/health/*`, `/metrics` (в compose — `http://keymaster:9000`) |
| `ADMIN_LOGIN` / `ADMIN_PASSWORD` | `admin` / — (обязательна) | бутстрап-админ; в compose берётся из `BOOTSTRAP_ADMIN_PASSWORD` в `.env`, при запуске k6 без compose передайте `-e ADMIN_PASSWORD=...` |
| `SIGNING_ALLOWED_ALGORITHMS` | `""` (в compose — `PS256`) | разрешённые алгоритмы signing-ключа через запятую; если задано, `full.js` проверяет 400 `KEY_ALGORITHM_NOT_ALLOWED` для другого алгоритма |
| `REFRESH_TOKEN_COOKIE_NAME` | `__Secure-refresh_token` | имя refresh-cookie для web-flow в `full.js` |
| `VUS` | `10` | пиковая конкурентность |
| `DURATION` | `2m` | длительность полки |
| `RAMP` | `20s` | разгон и спад |
| `THINK_MIN` / `THINK_MAX` | `1` / `3` | пауза «человека» между действиями, c |
| `SEED_USERS` | `20` | сколько `lt.seed.N` создать в setup |
| `ROLE` / `USER_PREFIX` | `loadtest` / `lt` | роль и префикс тестовых сущностей |
| `REGISTER_USERS` | `3` | сколько пользователей клиент регистрирует за цикл `lifecycle.js` |
| `RANDOM_ROLE_RULES` / `RANDOM_PUBLIC_RULES` | `3` / `2` | сколько правил роли и публичных правил создаёт второй админ за цикл |
| `SECRET_ROTATE_RATE` | `0.30` | вероятность ротации секрета клиента после регистрации пользователей |
| `USER_TOGGLE_RATE` / `FAILED_LOGIN_RATE` | `0.15` / `0.10` | вероятности disable/enable пользователя и неудачного входа |
| `CLEANUP_RATE` | `1` | вероятность удалить созданные правила в конце цикла (1 — всегда, 0 — копить) |
| `RULE_PROPAGATION_TIMEOUT` / `RULE_PROPAGATION_POLL` | `20` / `0.25` | сколько секунд ждать обновления правил в gateway и пауза между повторами, c |

## Почему нужен `docker-compose.loadtest.yml`

Штатные защиты не дают нагрузить API с одного IP и одной учётки:

- IP-лимит входа 30/мин, лимит на логин 50/15 мин, на пару IP+логин 5/5 мин → `429`;
- IP-лимит `/auth/token` 30/мин и лимит на пару IP+`client_id` 5/5 мин → `429` для
  `client_credentials` из `lifecycle.js`;
- минутный/дневный лимит создания пользователей и сброса пароля не-админом (30/мин,
  2000/день на `X-User-Id`) → `429`, если клиент регистрирует больше 30 пользователей
  или сбрасывает пароли чаще лимита за минуту;
- `MAX_SESSIONS=20`: каждая итерация открывает сессию, лишние вытесняют старые;
- штатный `RULES_REFRESH_SECS=15` у gatekeeper: новое правило регистратора доедет
  до gateway только через 15 c.

Override отключает IP-лимиты входа и токена, поднимает лимиты логина/пары/создания
пользователей/сброса пароля и `MAX_SESSIONS` до 1000, а gatekeeper'у ставит обновление
правил раз в секунду (`RULES_REFRESH_SECS=1`). В обычном режиме тест честно упрётся в `429` — это
ожидаемо и показывает, что троттлинг работает.

## Пороги

- `checks > 99%`, `http_req_failed < 1%`, `lt_business_errors < 1%`;
- `http_req_duration p95 < 800 ms`, `p99 < 2 s`;
- логин отдельно: `login_duration p95 < 1.5 s` (Argon2 ~100 ms на этом стенде).

У `full.js` свои пороги: `checks > 99.9%`, `http_req_failed < 1%`,
`http_req_duration p95 < 5 s`; негативные ответы (400/401/403/404/409) объявлены
ожидаемыми через `http.expectedStatuses`, поэтому в `http_req_failed` не попадают.

У `lifecycle.js`: `checks > 99%`, `http_req_failed < 1%`, `lc_business_errors < 1%`,
`http_req_duration p95 < 3 s / p99 < 6 s`, вход первого админа `p95 < 2 s`, запросы
регистрации клиентом `p95 < 2.5 s`. Ожидаемые `403` при ожидании правила, `401`
неверного секрета/пароля и `304` объявлены через `http.expectedStatuses` и в
`http_req_failed` не попадают. Метрики: `lc_cycles`, `lc_users_created`,
`lc_rules_created/deleted`, `lc_secret_rotations`, `lc_rule_propagation_polls`,
`lc_cycle_duration`, `lc_business_errors`.

Если порог упал — смотреть дашборд Grafana (`http://localhost:3000`, «Keymaster — стенд»):
RPS/5xx/латентность, SQL pool, память и CPU контейнеров, логи с ошибками.

## Данные

### `session.js` / `smoke.js`

`setup()` создаёт роль `loadtest` и `SEED_USERS` пользователей `lt.seed.N` (ответ `409`
значит «уже есть» и не считается ошибкой). Сессии иногда создают `lt.<random>`.
DELETE API для пользователей нет, поэтому чистка — вручную:

```bash
docker compose exec -T postgres psql -U keymaster -d keymaster <<'SQL'
DELETE FROM principal_role WHERE principal_id IN (SELECT id FROM principal WHERE login LIKE 'lt.%');
DELETE FROM principal WHERE login LIKE 'lt.%';
DELETE FROM role WHERE name = 'loadtest';
SQL
```

### `full.js`

Каждый запуск создаёт уникальные сущности с суффиксом прогона: роли `k6-<run>-*`,
пользователей и клиентов `k6.<run>.*`. Bootstrap-админ и его пароль не меняются;
созданные по ходу правила, делегации и запланированный signing-ключ удаляются/отзываются
в конце прохода, активный signing-ключ не ротируется. Отозванные ключи остаются в
истории, а созданные пользователи/роли/клиенты — в БД (DELETE-эндпоинтов для них нет).
Чистка без сброса тома:

```bash
docker compose exec -T postgres psql -U keymaster -d keymaster <<'SQL'
DELETE FROM principal_role
 WHERE principal_id IN (SELECT id FROM principal WHERE login LIKE 'k6.%')
    OR role_id IN (SELECT id FROM role WHERE name LIKE 'k6-%');
DELETE FROM role_delegation
 WHERE manager_role_id IN (SELECT id FROM role WHERE name LIKE 'k6-%')
    OR assignable_role_id IN (SELECT id FROM role WHERE name LIKE 'k6-%');
DELETE FROM role_rule WHERE role_id IN (SELECT id FROM role WHERE name LIKE 'k6-%');
DELETE FROM principal WHERE login LIKE 'k6.%';
DELETE FROM role WHERE name LIKE 'k6-%';
DELETE FROM public_rule WHERE path LIKE '/api/keymaster/v1/public/k6-%';
SQL
```

`audit_log` append-only (триггер запрещает DELETE/UPDATE), поэтому записи аудита
остаются; полный сброс стенда — `docker compose down -v`.

### `lifecycle.js`

`setup()` создаёт bootstrap-админом по одному «первому админу» на VU
(`lta.<run>.<vu>`). Каждый цикл создаёт роли `plc<...>.registrar` и
`plc<...>.user`, клиента `plc<...>.client`, второго админа `plc<...>.adm` и
пользователей `plc<...>.uN` / `plc<...>.ur`. Правило регистратора, правила роли и
публичные правила по умолчанию удаляются в конце цикла (`CLEANUP_RATE=1`), поэтому
число правил не растёт; при `CLEANUP_RATE<1` они остаются до ручной чистки. Пароли
первых админов меняются каждый цикл, bootstrap-админ не меняется. Пользователи,
клиенты, роли и делегации остаются в БД (DELETE-эндпоинтов для них нет):

```bash
docker compose exec -T postgres psql -U keymaster -d keymaster <<'SQL'
DELETE FROM principal_role
 WHERE principal_id IN (SELECT id FROM principal WHERE login LIKE 'plc%' OR login LIKE 'lta.%')
    OR role_id IN (SELECT id FROM role WHERE name LIKE 'plc%');
DELETE FROM role_delegation
 WHERE manager_role_id IN (SELECT id FROM role WHERE name LIKE 'plc%')
    OR assignable_role_id IN (SELECT id FROM role WHERE name LIKE 'plc%');
DELETE FROM role_rule WHERE role_id IN (SELECT id FROM role WHERE name LIKE 'plc%');
DELETE FROM public_rule WHERE path LIKE '/api/svc-plc%';
DELETE FROM principal WHERE login LIKE 'plc%' OR login LIKE 'lta.%';
DELETE FROM role WHERE name LIKE 'plc%';
SQL
```

## Что не покрыто

- `force=true` при отзыве активного signing-ключа — провоцирует внеплановую ротацию
  активного ключа на стенде (проверяется интеграционными тестами);
- срабатывание `429` под штатными лимитами — отдельный негативный профиль; `full.js`,
  `session.js` и `lifecycle.js` рассчитаны на override из `docker-compose.loadtest.yml`;
- OpenAPI/Swagger (`/openapi`, `/swagger-ui` на management-порту `9000`) и детальный
  состав метрик `/metrics` (в `full.js` проверяется только наличие метрики логина);
- удаление пользователей/ролей/клиентов — таких эндпоинтов в API нет.
