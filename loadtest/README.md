# Нагрузочные тесты keymaster (k6)

Эмулируют работу админа в панели через **gateway** (как реальный клиент), а не напрямую
в keymaster: логин → просмотр пользователей → карточки/правила → редкие записи → выход.

## Состав

| Файл | Что делает |
|---|---|
| `k6/common.js` | конфиг из env, HTTP-хелперы, кастомные метрики (`login_duration`, `lt_business_errors`, `lt_users_created`) |
| `k6/smoke.js` | 1 VU, 1 полный цикл — проверка стенда и скриптов |
| `k6/session.js` | основной профиль: сессии админа с think time и порогами |
| `../docker-compose.loadtest.yml` | отключает тормоза и добавляет сервис `k6` (profile `loadtest`) |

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
  -e BASE_URL=http://localhost:8080 -e VUS=10 -e DURATION=2m \
  grafana/k6:1.8.3 run /scripts/session.js
```

## Переменные

| Переменная | По умолчанию | Смысл |
|---|---|---|
| `BASE_URL` | `http://localhost:8080` | вход через gateway (в compose — `http://gatekeeper:8080`) |
| `ADMIN_LOGIN` / `ADMIN_PASSWORD` | `admin` / `ChangeMe-Stand-2026!` | бутстрап-админ |
| `VUS` | `10` | пиковая конкурентность |
| `DURATION` | `2m` | длительность полки |
| `RAMP` | `20s` | разгон и спад |
| `THINK_MIN` / `THINK_MAX` | `1` / `3` | пауза «человека» между действиями, c |
| `SEED_USERS` | `20` | сколько `lt.seed.N` создать в setup |
| `ROLE` / `USER_PREFIX` | `loadtest` / `lt` | роль и префикс тестовых сущностей |

## Почему нужен `docker-compose.loadtest.yml`

Штатные защиты не дают нагрузить API с одного IP и одной учётки:

- IP-лимит входа 30/мин, лимит на логин 50/15 мин, на пару IP+логин 5/5 мин → `429`;
- `MAX_SESSIONS=20`: каждая итерация открывает сессию, лишние вытесняют старые.

Override отключает IP-лимит, поднимает лимиты логина/пары и `MAX_SESSIONS` до 1000.
В обычном режиме (без override) тест честно упрётся в `429` — это ожидаемо и показывает,
что троттлинг работает.

## Пороги

- `checks > 99%`, `http_req_failed < 1%`, `lt_business_errors < 1%`;
- `http_req_duration p95 < 800 ms`, `p99 < 2 s`;
- логин отдельно: `login_duration p95 < 1.5 s` (Argon2 ~100 ms на этом стенде).

Если порог упал — смотреть дашборд Grafana (`http://localhost:3000`, «Keymaster — стенд»):
RPS/5xx/латентность, SQL pool, память и CPU контейнеров, логи с ошибками.

## Данные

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

Или полный сброс стенда: `docker compose down -v`.

## Что не покрыто

- смена/сброс пароля, блокировка пользователей — деструктивно для стенда;
- client credentials (`/v1/auth/token` — заглушка);
- web-flow с refresh-cookie (логин/refresh в браузере) — при необходимости добавляется
  через `http.cookieJar()`;
- проверка `429` под включёнными лимитами — отдельный негативный профиль.
