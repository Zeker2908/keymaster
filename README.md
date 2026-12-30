<div align="center">

# 🔐 keymaster

**Identity & Access Service для API-гейтвея `gatekeeper`**

JWT-токены · JWKS · RBAC-правила · API-клиенты · ротация ключей подписи · аудит

[![Java 25](https://img.shields.io/badge/Java-25-orange?logo=openjdk&logoColor=white)](https://openjdk.org/projects/jdk/25/)
[![Quarkus 3.40](https://img.shields.io/badge/Quarkus-3.40-4695EB?logo=quarkus&logoColor=white)](https://quarkus.io/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-19-4169E1?logo=postgresql&logoColor=white)](https://www.postgresql.org/)
[![Docker Hub](https://img.shields.io/badge/Docker%20Hub-zeker2908%2Fkeymaster-2496ED?logo=docker&logoColor=white)](#docker-hub)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](LICENSE)

[Что это](#что-это) · [Возможности](#возможности) · [Архитектура](#архитектура) · [Быстрый старт](#быстрый-старт) · [Docker](#docker-и-docker-compose) · [API](#api) · [Тестирование](#тестирование) · [Документация](#документация)

</div>

## Что это

`keymaster` — небольшой сервис аутентификации и управления доступом, который работает в паре с API-прокси [`gatekeeper`](https://github.com/Zeker2908/gatekeeper). `gatekeeper` — auth-прокси, который поднимается sidecar'ом в одном поде с каждым микросервисом: принимает запросы, проверяет JWT и RBAC-правила и только потом пропускает их в приложение. `keymaster` хранит правила ролей и публичные правила в разрезе `service` — по одному набору на каждый микросервис. Он совмещает три роли:

1. **Identity Provider:** логин, access-JWT, refresh-токены с ротацией и защитой от повторного использования, client credentials для API-клиентов.
2. **Хранитель ключей подписи:** генерация, шифрованное хранение, публикация публичной части в JWKS и плановая ротация по правилам гейтвея.
3. **Управление политиками доступа:** пользователи, роли, API-клиенты, делегации, RBAC-правила в формате гейтвея (в разрезе `service`) и append-only аудит изменений.

Проверкой каждого запроса сервис **не занимается**: это делает `gatekeeper`. Access-токен говорит гейтвею, кто пришёл и какие у него роли, а правила `/v1/rules?service=<имя>` — что этим ролям разрешено для конкретного сервиса. К бэкенду токен не доходит: гейтвей передаёт только доверенные заголовки `x-user-id`, `x-user-roles`, `x-forwarded-for` и `x-request-id`.

### Сценарий использования

1. Админ заводит роли проекта и правила путей для конкретного сервиса (`service=projecta`, роль `projecta.user` → `/projecta/**`).
2. Бэкенд проекта через API-клиента с ролью-регистратором и делегациями создаёт пользователей через `POST /v1/admin/users`. Пользователи локальны для проекта, их логины имеют формат `<project>.<local-id>` (например, `projecta.<uuid>`).
3. Пользователь логинится в `keymaster` через гейтвей и получает токен.
4. Sidecar-гейтвей проверяет подпись по `/v1/jwks` и правила по `/v1/rules?service=<UPSTREAM_SERVICE_NAME>`, а затем проксирует запрос в upstream-сервис с заголовками `x-user-id`, `x-user-roles`, `x-forwarded-for` и `x-request-id`.
5. Для сценария «забыл пароль» бэкенд проекта сам подтверждает владение почтой/телефоном, принимает новый пароль и меняет его через `PUT /v1/admin/users/{id}/password` в пределах делегированных ему ролей.

### Не цели

Без отдельного [ADR](docs/adr/) не добавляем: полную OIDC-совместимость, соцлогин, мультитенантность, MFA (реализован только опциональный TOTP — [ADR-002](docs/adr/002-totp.md)). Один экземпляр — это один «мир»: общая база пользователей, ролей и ключей и один `aud`; правила разбиты по полю `service`, поэтому один `keymaster` может обслуживать несколько `gatekeeper`-sidecar'ов (по одному на микросервис).

## Возможности

| Блок | Что реализовано |
|---|---|
| **Аутентификация** | Логин по `username`/паролю, access-JWT (`sub`, `roles`, `iss`, `aud`, `exp`, `kid`), refresh-токены с ротацией, reuse detection и лимитом сессий, web-flow с refresh в `HttpOnly` cookie, смена собственного пароля |
| **API-клиенты** | Client credentials (`POST /v1/auth/token`), секрет показывается один раз, ротация секрета, отзыв через disable |
| **Пользователи и роли** | Создание пользователей, смена/сброс пароля, назначение и снятие ролей, защита последнего админа, блокировка с отзывом сессий |
| **Делегации** | Регистратор без роли `admin` может назначать только явно делегированные роли и сбрасывать пароль только пользователям, все проектные роли которых входят в его делегации; защита от цепочек и от выдачи доступа к админ-API; лимиты создания и сброса пароля |
| **Правила доступа** | Allow-only RBAC-правила для гейтвея в разрезе `service`, валидация путей и методов, защита админ-путей, выдача по `/v1/rules?service=<имя>`, условный GET с `ETag` и `304`, версия документа в `X-Rules-Version` |
| **Ключи подписи** | RS256/384/512, PS256/384/512, ES256/384/512; шифрованное хранение AES-256-GCM, предпубликация, плановая и экстренная ротация, JWKS |
| **Безопасность** | Argon2id с ограниченным пулом хэширования, троттлинг входа и токенов, экранирование секретов в логах, append-only аудит |
| **Наблюдаемость** | Health checks, метрики Prometheus, логи с `requestId`/`userId`, готовый Grafana-дашборд, OpenAPI/Swagger UI |
| **Admin UI** | Встроенная консоль на Qute/HTMX/Alpine/Tailwind: отдельный loopback-listener (выключен по умолчанию), серверные сессии в PostgreSQL (общие для нескольких инстансов), роли/пользователи/клиенты/правила/ключи/аудит |

## Архитектура

```mermaid
flowchart TD
    client["Клиент / другой сервис"]

    subgraph podA["Pod микросервиса A"]
        gwA["gatekeeper sidecar"]
        appA["upstream-сервис A<br/>127.0.0.1"]
        gwA -->|"x-user-*<br/>x-forwarded-for<br/>x-request-id"| appA
    end

    subgraph podB["Pod микросервиса B"]
        gwB["gatekeeper sidecar"]
        appB["upstream-сервис B<br/>127.0.0.1"]
        gwB -->|"x-user-*<br/>x-forwarded-for<br/>x-request-id"| appB
    end

    client -->|Bearer JWT| gwA
    client -->|Bearer JWT| gwB

    gwA -.->|"GET /v1/jwks<br/>GET /v1/rules?service=A"| km["keymaster / IdP"]
    gwB -.->|"GET /v1/jwks<br/>GET /v1/rules?service=B"| km

    km --> db[("PostgreSQL")]
    km -.->|метрики| prom["Prometheus"]
    km -.->|stdout-логи| loki["Loki / Alloy"]
    prom --> graf["Grafana"]
    loki --> graf
```

- **Sidecar на каждый сервис:** `gatekeeper` не является общим API-гейтвеем или балансировщиком. Он запускается внутри пода вместе с одним upstream-сервисом и слушает его входящий трафик; `Service`/Ingress направляет запросы на порт `gatekeeper`, а приложение слушает только `127.0.0.1`. Для каждого микросервиса — свой экземпляр `gatekeeper` со своим `UPSTREAM_SERVICE_NAME`.
- **Граница доверия:** `keymaster` доверяет заголовкам `x-user-*` и должен быть недоступен в обход гейтвея ([ADR-001](docs/adr/001-stack-and-trust-boundary.md)). В sidecar-схеме защищаемый upstream-сервис слушает `127.0.0.1`, а единственным входом является `gatekeeper`; в compose порт `keymaster` опубликован только на `127.0.0.1:8082` для отладки.
- **Контракт с гейтвеем:** `gatekeeper` — sidecar одного upstream-сервиса. Переменная `UPSTREAM_SERVICE_NAME` обязательна, а `RULES_URL` указывает на `/api/keymaster/v1/rules` без параметра `service`: гейтвей сам добавляет и кодирует `?service=<UPSTREAM_SERVICE_NAME>`. Параметр `service` в `RULES_URL` запрещён, иначе конфигурация гейтвея отклоняется. `gatekeeper` синхронно загружает JWKS и правила при старте; если правила не загрузились (например, `400`, `404` или `503`), процесс завершается с ошибкой, а не работает без правил.
- **Токены:** access-JWT короткоживущий (по умолчанию 15 минут), потому что гейтвей не проверяет отзыв access-токенов. Refresh-токены хранятся в БД только в виде SHA-256-хеша.
- **Правила:** `/v1/rules` отдаёт согласованный снимок `{"public": [...], "rules": {"role": [...]}}` без поля `service`. Параметр `?service=<имя>` обязателен: без него или с невалидным именем — `400`, для сервиса без единого правила — `404 SERVICE_NOT_FOUND`, поэтому sidecar с непривязанными правилами сразу завершится на старте. `ETag` считается от содержимого документа, поэтому меняется при любых правках, включая миграции и ручной SQL ([ADR-011](docs/adr/011-internal-endpoints.md)).
- **Ключи:** новый ключ сначала публикуется в JWKS как `PLANNED`, затем становится активным; старый остаётся в JWKS, пока не истекут подписанные им токены. Отозванные и снятые ключи удаляются плановой очисткой после `SIGNING_KEY_RETENTION` ([ADR-009](docs/adr/009-key-lifecycle.md), [ADR-013](docs/adr/013-jwks-publication.md)). Приватные ключи зашифрованы кольцом мастер-ключей; аварийная ротация мастер-ключа — [ADR-024](docs/adr/024-master-key-rotation.md).

## Стек

| Компонент | Выбор |
|---|---|
| Платформа | Quarkus 3.40 LTS, Java 25, Maven Wrapper |
| Модель | Реактивная: Quarkus REST, Hibernate Reactive Panache, reactive-pg-client |
| БД | PostgreSQL, схема `keymaster`, миграции Flyway через отдельный JDBC-пул (`max-size=2`) |
| Хэширование паролей | Argon2id (`argon2-jvm`) на ограниченном worker-пуле |
| Подпись токенов | RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512 |
| Наблюдаемость | Micrometer → Prometheus (management-порт `9000`), SmallRye Health, OpenAPI/Swagger UI, Grafana/Loki/Alloy |
| Тесты | JUnit 5, Mockito, `@QuarkusTest`, Dev Services (PostgreSQL), REST Assured, k6 |

## Быстрый старт

### Требования

- **Docker** и **Docker Compose** — для стенда и для интеграционных тестов (Dev Services поднимают PostgreSQL).
- **JDK 25** — для локальной сборки и запуска тестов.

### Запуск стенда

```bash
git clone https://github.com/Zeker2908/keymaster.git
cd keymaster
cp .env.example .env
# заполните в .env: DB_PASS, KEYMASTER_MASTER_KEYS (JSON-кольцо, ключ: openssl rand -base64 32),
# BOOTSTRAP_ADMIN_PASSWORD и GRAFANA_PASSWORD
docker compose up -d --build
```

> Секреты в репозитории не хранятся: без заполненного `.env` (или переменных окружения) `docker compose` завершится с ошибкой и подскажет, какую переменную нужно задать.

Проверка готовности:

```bash
curl -fsS http://localhost:8080/health/ready       # gatekeeper (точка входа)
curl -fsS http://localhost:9000/health/ready       # keymaster: management-интерфейс
```

После первого запуска доступны:

| Сервис | URL | Примечание |
|---|---|---|
| `gatekeeper` | http://localhost:8080 | единая точка входа стенда; sidecar для сервиса `keymaster` |
| `keymaster` (напрямую) | http://localhost:8082/api/keymaster | только loopback, для отладки |
| `keymaster` management | http://localhost:9000 | только loopback: health, метрики, Swagger UI и OpenAPI (без префикса `/api/keymaster`) |
| Swagger UI | http://localhost:9000/swagger-ui | включается `SWAGGER_UI_ENABLED=true` (в compose включён) |
| OpenAPI JSON | http://localhost:9000/openapi?format=json | включается `OPENAPI_ENABLED=true` (в compose включён) |
| Метрики Prometheus | http://localhost:9000/metrics | management-интерфейс, только loopback |
| Grafana | http://localhost:3000 | `${GRAFANA_USER:-admin}` / `${GRAFANA_PASSWORD}` из `.env` |
| Prometheus | http://localhost:9090 | метрики контейнеров и приложения |
| PostgreSQL | `localhost:5432` | `${DB_NAME:-keymaster}` / `${DB_USER:-keymaster}` / `DB_PASS` из `.env` |

Bootstrap-админ для стенда задаётся в `.env` (`BOOTSTRAP_ADMIN_LOGIN` / `BOOTSTRAP_ADMIN_PASSWORD`). После первого входа пароль можно сменить через `POST /api/keymaster/v1/auth/password`.

Шаблон `.env` лежит в [`.env.example`](.env.example); сам `.env` в `.gitignore`:

```dotenv
DB_NAME=keymaster
DB_USER=keymaster
DB_PASS=<пароль БД>
JWT_ISSUER=keymaster
JWT_AUDIENCE=gatekeeper
# JSON-кольцо мастер-ключей; ключ — 32 байта в base64: openssl rand -base64 32
KEYMASTER_MASTER_KEYS={"active_version":1,"keys":{"1":"<сгенерировать>"}}
BOOTSTRAP_ADMIN_LOGIN=admin
BOOTSTRAP_ADMIN_PASSWORD=<пароль по политике: >= 15 символов, буква, цифра, спецсимвол>
GRAFANA_USER=admin
GRAFANA_PASSWORD=<пароль Grafana>
```

Остановка стенда:

```bash
docker compose down      # сохранить данные в томах
docker compose down -v   # удалить тома (БД, логи, метрики)
```

### Локальный запуск без Docker для приложения

```bash
bash mvnw quarkus:dev
```

В dev-режиме PostgreSQL поднимается автоматически через Dev Services; bootstrap-админ и dev-ключи уже настроены в `application.properties` для профилей `dev`/`test`. Для prod-подобного запуска:

```bash
bash mvnw package
DB_HOST=localhost DB_NAME=keymaster DB_USER=keymaster DB_PASS=change-me \
JWT_ISSUER=keymaster JWT_AUDIENCE=gatekeeper \
KEYMASTER_MASTER_KEYS='{"active_version":1,"keys":{"1":"<base64-32-bytes>"}}' \
java -jar target/quarkus-app/quarkus-run.jar
```

> В репозитории `mvnw` лежит без бита исполнения — используйте `bash mvnw` или один раз выполните `chmod +x mvnw`.

## Admin UI

Встроенная административная консоль на Qute + HTMX + Alpine.js + Tailwind CSS поднимается отдельным HTTP-listener'ом и по умолчанию **выключена**. Runtime Node.js и внешние CDN не нужны: статические ресурсы и шаблоны поставляются внутри приложения.

- **Включение:** `ADMIN_UI_ENABLED=true` (bind только на loopback: `ADMIN_UI_HOST=127.0.0.1`, порт `ADMIN_UI_PORT=8083`). Не-loopback host отклоняется при старте.
- **Доступ:** нужен пользователь с ролью `admin`; вход идёт через существующий `AuthService`, а браузер получает только `HttpOnly; Secure; SameSite=Strict` host-only cookie `__Host-km_admin`.
- **Сессии в БД:** серверные сессии хранятся в таблице `admin_session`, поэтому несколько инстансов приложения используют одни и те же сессии и переживают перезапуск. В БД лежит только SHA-256-хеш идентификатора сессии; access-, refresh- и CSRF-токены зашифрованы AES-GCM мастер-ключом (`KeyCipher`) с AAD, привязанным к хешу сессии, чтобы дамп или резервная копия БД не раскрывали действующие bearer-токены. Ротация refresh-токенов сериализуется блокировкой строки сессии, просроченные сессии удаляются фоновой очисткой с отзывом refresh-токенов, а при ротации мастер-ключа активные сессии перешифровываются фоновой задачей вместе с signing-ключами ([ADR-024](docs/adr/024-master-key-rotation.md)).
- **Параметры:** `ADMIN_UI_SESSION_TTL` (`PT12H`), `ADMIN_UI_MAX_SESSIONS` (`1000`), `ADMIN_UI_CLEANUP_INTERVAL` (`PT1M`), `ADMIN_UI_ACCESS_REFRESH_LEEWAY` (`PT1M`), `ADMIN_UI_COOKIE_NAME` (`__Host-km_admin`).
- **HTTPS:** cookie имеет флаг `Secure`. Listener отдаёт HTTP на loopback, поэтому для доступа из браузера публикуйте его через TLS reverse proxy: прокси должен сохранять `Host` и передавать `X-Forwarded-Proto: https` (Origin/Referer проверяются по `Host` и этой схеме).
- **Разделы:** Dashboard, Users, API Clients, Roles & Delegations, Access Rules, Signing Keys, Audit Log. Все изменения идут через существующие сервисы KeyMaster, а действия администратора пишутся в append-only аудит.
- **Смена пароля:** доступна из меню пользователя; после смены пароля все сессии отзываются и требуется повторный вход.
- **Безопасность (TOTP):** в разделе `/admin/security` администратор может самостоятельно включить TOTP (пароль → QR-код и секрет → подтверждение кодом), сохранить показанные один раз коды восстановления и отключить второй фактор по паролю и TOTP/коду восстановления. Включение и отключение отзывают сессии и требуют повторного входа.

## Docker и Docker Compose

### Dockerfile

[`Dockerfile`](Dockerfile) собирает **native image** в два этапа:

1. `quay.io/quarkus/ubi-quarkus-mandrel-builder-image:jdk-25` — сборка native-бинарника (`./mvnw package -Pnative`, тесты пропускаются).
2. `quay.io/quarkus/quarkus-micro-image:2.0` — минимальный runtime-образ с бинарником `/work/application`; приложение слушает порт `8080`, management-интерфейс — `9000`.

```bash
docker build -t keymaster:local .
```

### Docker Hub

Готовый образ уже опубликован на Docker Hub под именем **`zeker2908/keymaster`** (тег `latest` и версии, например `1.5.0`). Его можно использовать вместо локальной сборки:

```bash
docker pull zeker2908/keymaster:latest
```

В [`docker-compose.yml`](docker-compose.yml) сервис `keymaster` по умолчанию собирается из локального `Dockerfile`. Чтобы использовать готовый образ из Docker Hub, замените у сервиса `keymaster` блок `build:` на:

```yaml
  keymaster:
    image: zeker2908/keymaster:latest
```

> После замены блока `build:` на `image:` стенд запускается командой `docker compose up -d` без сборки `keymaster`. Если вы меняли исходники или хотите собрать приложение локально, используйте `docker compose up -d --build` — образ соберётся из [`Dockerfile`](Dockerfile).

### Compose-файлы

| Файл | Назначение |
|---|---|
| [`docker-compose.yml`](docker-compose.yml) | Полный локальный стенд: PostgreSQL, `keymaster`, `gatekeeper` и стек наблюдаемости (Loki, Alloy, Prometheus, cAdvisor, Grafana) |
| [`docker-compose.loadtest.yml`](docker-compose.loadtest.yml) | Override для нагрузочных тестов: отключает IP-лимиты входа и `/auth/token`, поднимает лимиты логина/пары/создания пользователей/сброса пароля и `MAX_SESSIONS` до 1000, ускоряет обновление правил gatekeeper (`RULES_REFRESH_SECS=1`), добавляет сервис `k6` под профилем `loadtest` |

### Сервисы стенда

| Сервис | Образ | Порты | Назначение |
|---|---|---|---|
| `postgres` | `postgres:19-alpine` | `5432` | БД `keymaster`, том `pgdata` |
| `keymaster` | `zeker2908/keymaster:latest` (или сборка из `Dockerfile`) | `127.0.0.1:8082`, `127.0.0.1:9000` | приложение (`8082`); management-интерфейс — health, метрики, OpenAPI/Swagger (`9000`) |
| `gatekeeper` | `zeker2908/gatekeeper:latest` | `8080` | sidecar-прокси стенда: проверяет JWT и RBAC для `UPSTREAM_SERVICE_NAME=keymaster` |
| `loki` | `grafana/loki:3.6.4` | внутренний | хранилище логов |
| `alloy` | `grafana/alloy:v1.10.2` | внутренний | сбор логов контейнеров (читает `docker.sock`; только для стенда) |
| `prometheus` | `prom/prometheus:v3.5.0` | `127.0.0.1:9090` | сбор метрик, retention 7 дней |
| `cadvisor` | `gcr.io/cadvisor/cadvisor:v0.55.1` | внутренний | метрики контейнеров для дашборда |
| `grafana` | `grafana/grafana:12.3.0` | `127.0.0.1:3000` | дашборды «Keymaster — стенд» и логи |

Сервисы используют общую сеть проекта; порты приложения, management-интерфейса и Grafana/Prometheus опубликованы только на loopback. Данные хранятся в томах `pgdata`, `loki-data`, `prometheus-data`, `grafana-data`, `alloy-data`. Полный список сервисов и переменных окружения — в [`docker-compose.yml`](docker-compose.yml).

### Связка с gatekeeper

В стенде показан один `gatekeeper` — sidecar для сервиса `keymaster` (в Kubernetes такой экземпляр поднимается в поде каждого микросервиса):

| Переменная | Значение в стенде | Назначение |
|---|---|---|
| `UPSTREAM_SERVICE_NAME` | `keymaster` | имя сервиса; `gatekeeper` запрашивает правила как `/v1/rules?service=keymaster` |
| `RULES_URL` | `http://keymaster:8080/api/keymaster/v1/rules` | URL правил **без** `service` — параметр добавляется автоматически |
| `JWKS_URL` | `http://keymaster:8080/api/keymaster/v1/jwks` | URL публичных ключей |
| `JWT_ISSUER`, `JWT_AUDIENCE` | `keymaster`, `gatekeeper` | должны совпадать с одноимёнными настройками `keymaster` |
| `RULES_REFRESH_SECS`, `JWKS_REFRESH_SECS` | `15`, `60` | интервалы опроса; в «боевом» конфиге gatekeeper по умолчанию `60` и `300` |

`gatekeeper` синхронно загружает JWKS и правила при старте. Если для `UPSTREAM_SERVICE_NAME` нет правил, `keymaster` вернёт `404 SERVICE_NOT_FOUND`, и sidecar завершится с ошибкой — поэтому правила для сервиса нужно создать до запуска его экземпляра. Чтобы подключить ещё один сервис, поднимите отдельный `gatekeeper` с другим `UPSTREAM_SERVICE_NAME`, теми же `RULES_URL`/`JWKS_URL` и правилами с соответствующим `service` в `keymaster`. Остальные параметры (`UPSTREAM_URL`, `MAX_BODY_MB`, `TRUSTED_PROXIES`, `HEALTHCHECK_URL` и т. д.) описаны в [README gatekeeper](https://github.com/Zeker2908/gatekeeper).

> **Важно:** `GET /v1/jwks` и `GET /v1/rules` не требуют аутентификации и считаются публичными в правилах гейтвея, но их **нельзя открывать в интернет**. Ingress обязан закрывать эти пути от внешнего трафика: обращаться к ним должны только sidecar'ы `gatekeeper` изнутри контура кластера. Наружу публикуется пользовательский API через `gatekeeper`, а не служебные эндпоинты `keymaster`.

## API

Базовый путь приложения: **`/api/keymaster`**. Через стенд запросы идут на `http://localhost:8080/api/keymaster/...` (через `gatekeeper`), напрямую — на `http://localhost:8082/api/keymaster/...`. Служебные эндпоинты `/v1/jwks` и `/v1/rules` sidecar'ы вызывают напрямую по `JWKS_URL` и `RULES_URL`; для `/v1/rules` обязателен `?service=<UPSTREAM_SERVICE_NAME>`. Несмотря на отсутствие аутентификации и наличие этих методов в публичных правилах, доступ к ним снаружи должен быть закрыт ингрессом — они предназначены только для sidecar'ов `gatekeeper` внутри контура кластера.

Служебные эндпоинты Quarkus (`/health/*`, `/metrics`, `/openapi`, `/swagger-ui`) вынесены на management-интерфейс — отдельный HTTP-сервер на порту `9000` (`http://localhost:9000` в стенде). `quarkus.management.root-path=/`, поэтому они доступны от корня management-сервера: без префикса `/q` и без `/api/keymaster`. Через `gatekeeper` они не маршрутизируются.

- **Swagger UI:** `http://localhost:9000/swagger-ui` (при `SWAGGER_UI_ENABLED=true`).
- **OpenAPI JSON:** `http://localhost:9000/openapi?format=json` (при `OPENAPI_ENABLED=true`; можно включить без Swagger UI).
- **Postman:** [`postman/keymaster.postman_collection.json`](postman/keymaster.postman_collection.json) — готовая коллекция для стенда за `gatekeeper`.

### Аутентификация

| Метод и путь | Назначение |
|---|---|
| `POST /v1/auth/login` | Логин, выдача access и refresh-токенов; при включённом TOTP — `202` с challenge |
| `POST /v1/auth/web/login` | Логин для web: access в теле, refresh в `HttpOnly` cookie; при TOTP — `202` с challenge |
| `POST /v1/auth/login/totp` | Второй шаг входа: проверка TOTP или кода восстановления по challenge |
| `POST /v1/auth/web/login/totp` | Второй шаг входа для web: access в теле, refresh в cookie |
| `POST /v1/auth/token` | Client credentials для API-клиентов (HTTP Basic) |
| `POST /v1/auth/refresh` | Ротация refresh-токена |
| `POST /v1/auth/web/refresh` | Ротация refresh-токена из cookie |
| `POST /v1/auth/logout` | Выход: отзыв переданного refresh-токена |
| `POST /v1/auth/web/logout` | Выход для web: отзыв cookie и очистка cookie |
| `POST /v1/auth/logout/all` | Выход из всех сессий по refresh-токену |
| `POST /v1/auth/web/logout/all` | Выход из всех сессий для web |
| `POST /v1/auth/password` | Смена собственного пароля; требует заголовки гейтвея и роль `account`, отзывает все сессии |
| `POST /v1/auth/totp/setup` | Начать настройку TOTP: проверить пароль, получить секрет и `otpauth://`-ссылку |
| `POST /v1/auth/totp/confirm` | Подтвердить первый код, включить TOTP и получить коды восстановления |
| `POST /v1/auth/totp/disable` | Отключить собственный TOTP по паролю и TOTP/коду восстановления |
| `POST /v1/auth/totp/recovery-codes/regenerate` | Перегенерировать коды восстановления по паролю и TOTP/коду восстановления |

Списки принципалов, правил роли и публичных правил возвращают страницу `PageResponse`:
`{"content": [...], "page": 0, "size": 20, "totalElements": 42, "totalPages": 3}`.
Параметры `page` (с 0) и `size` (1–200) опциональны; невалидные значения дают `400`.

### Пользователи и принципалы

| Метод и путь | Назначение |
|---|---|
| `POST /v1/admin/users` | Создать пользователя; роль `account` назначается автоматически; логин `3–64` символа (рекомендуется `<project>.<local-id>`) |
| `GET /v1/admin/principals?page=0&size=20` | Страница всех принципалов (пользователи и API-клиенты) |
| `GET /v1/admin/principals/{id}` | Получить принципала и его роли |
| `PUT /v1/admin/users/{id}/password` | Сбросить пароль пользователя (админ или регистратор в пределах делегированных ролей) |
| `DELETE /v1/admin/users/{id}/totp` | Сбросить TOTP и коды восстановления пользователя, отозвать его сессии |
| `PUT /v1/admin/principals/{id}/roles/{role}` | Назначить роль (идемпотентно) |
| `DELETE /v1/admin/principals/{id}/roles/{role}` | Снять роль (защита последнего админа) |
| `POST /v1/admin/principals/{id}/disable` | Заблокировать принципала и отозвать сессии |
| `POST /v1/admin/principals/{id}/enable` | Разблокировать принципала |

### API-клиенты

| Метод и путь | Назначение |
|---|---|
| `POST /v1/admin/clients` | Создать API-клиента; секрет возвращается один раз |
| `POST /v1/admin/clients/{id}/secret` | Ротировать секрет API-клиента |

### Роли, правила и делегации

| Метод и путь | Назначение |
|---|---|
| `POST /v1/admin/roles` | Создать роль |
| `GET /v1/admin/roles/{manager}/delegations` | Роли, назначаемые управляющей ролью |
| `PUT /v1/admin/roles/{manager}/delegations/{assignable}` | Разрешить назначать роль (идемпотентно) |
| `DELETE /v1/admin/roles/{manager}/delegations/{assignable}` | Запретить назначать роль (идемпотентно) |
| `GET /v1/admin/roles/{role}/rules?page=0&size=20` | Страница правил роли; `?service=` — фильтр по микросервису |
| `POST /v1/admin/roles/{role}/rules` | Добавить правило роли (`service`, `method`, `path`) |
| `DELETE /v1/admin/roles/{role}/rules/{ruleId}` | Удалить правило роли |
| `GET /v1/admin/rules/public?page=0&size=20` | Страница публичных правил; `?service=` — фильтр по микросервису |
| `POST /v1/admin/rules/public` | Добавить публичное правило (`service`, `method`, `path`) |
| `DELETE /v1/admin/rules/public/{ruleId}` | Удалить публичное правило |
| `GET /v1/rules` | Согласованный набор RBAC-правил для гейтвея; обязательный `?service=` выбирает микросервис (без него или с невалидным — `400`, для сервиса без правил — `404`), формат ответа не меняется; поддерживает `If-None-Match` и `304` |

### Ключи подписи и служебные эндпоинты

| Метод и путь | Назначение |
|---|---|
| `GET /v1/admin/keys` | Список signing-ключей и вычисленных состояний без приватного материала |
| `POST /v1/admin/keys` | Запланировать преемника активного ключа (`PLANNED`) |
| `POST /v1/admin/keys/{kid}/revoke` | Отозвать ключ (для активного — только при готовом преемнике или с `force=true`) |
| `GET /v1/jwks` | Публичные ключи подписи в формате JWKS (`Cache-Control: no-store`); только для sidecar'ов `gatekeeper`, закрыт ингрессом от интернета |
| `GET /v1/rules` | RBAC-правила для гейтвея (обязательный `?service=`; `400` без него или при невалидном имени, `404` для сервиса без правил; `ETag`, `Cache-Control: private, no-cache`, `X-Rules-Version`); только для sidecar'ов `gatekeeper`, закрыт ингрессом от интернета |

### Правила доступа к admin-API

- Все `/v1/admin/*`, кроме `POST /v1/admin/users` и `PUT /v1/admin/users/{id}/password`, требуют заголовки `X-User-Id` (UUID) и `X-User-Roles` с ролью `admin`. Их проставляет гейтвей; при отсутствии или невалидности — `401`, без роли `admin` — `403`.
- `POST /v1/admin/users` и `PUT /v1/admin/users/{id}/password` требуют только валидный UUID в `X-User-Id`; `X-User-Roles` необязателен. Админ может назначать любые роли и сбрасывать пароль любому пользователю без лимита. Регистратор без `admin` — только роли, делегированные его ролям ([ADR-023](docs/adr/023-role-delegations.md)): нет делегаций — `403 FORBIDDEN`, запрошены неделегированные роли — `403 ROLE_NOT_DELEGATED`; сброс пароля разрешён, только если все проектные роли пользователя (кроме автоматической `account`) входят в делегированные роли, иначе — `403 ROLE_NOT_DELEGATED`. Клиентам сброс недоступен (`404 USER_NOT_FOUND`), как и неизвестным пользователям. Для не-админов действуют отдельные лимиты 30 попыток в минуту и 2000 в день на `X-User-Id` для создания и для сброса пароля (`429` с `Retry-After`).
- Роли в `X-User-Roles` разделяются запятыми, обрезаются и сравниваются точно, без нормализации регистра.

### Ошибки

- Обычные ошибки API: JSON-конверт `{timestamp, status, error, message, path, details, requestId}`; `requestId` совпадает с заголовком `X-Request-Id` ответа (заголовок возвращается и при успешных ответах).
- Ошибки OAuth2-эндпоинта `POST /v1/auth/token`: формат RFC 6749 `{error, error_description, error_uri}` с соответствующими OAuth2-заголовками (`Cache-Control: no-store`, `Pragma: no-cache`).
- Коды ошибок перечислены в `ErrorCode` и `OAuth2ErrorCode`; примеры: `INVALID_CREDENTIALS`, `ROLE_NOT_DELEGATED`, `RULE_PROTECTED`, `KEY_ALGORITHM_NOT_ALLOWED`, `TOO_MANY_REQUESTS`, `SERVICE_OVERLOADED`.

## Конфигурация

Полный список свойств и значений по умолчанию — в [`src/main/resources/application.properties`](src/main/resources/application.properties). В `%prod` у секретов нет значений по умолчанию: без обязательных переменных сервис не стартует.

### Основные переменные

| Переменная | По умолчанию | Назначение |
|---|---|---|
| `APP_HOST` | `0.0.0.0` | Адрес, на котором слушает HTTP-интерфейс приложения (`quarkus.http.host`) |
| `APP_PORT` | `8080` | Порт HTTP-интерфейса приложения (`quarkus.http.port`); management-интерфейс остаётся на `9000` |
| `LOG_LEVEL` | `INFO` | Уровень логирования в prod |
| `DB_HOST`, `DB_NAME`, `DB_USER`, `DB_PASS` | — (`%prod`) | Подключение к PostgreSQL |
| `JWT_ISSUER` | — (`%prod`) | Значение `iss` в access-токенах |
| `JWT_AUDIENCE` | — (`%prod`) | Значение `aud`; должно совпадать с конфигом гейтвея |
| `KEYMASTER_MASTER_KEYS` | — (`%prod`) | JSON-кольцо мастер-ключей AES-256-GCM для приватных ключей и секретов админ-сессий: `{"active_version":N,"keys":{"N":"<base64 32 bytes>"}}`; аварийная ротация — [ADR-024](docs/adr/024-master-key-rotation.md) |
| `OPENAPI_ENABLED` | `false` | Включает `/openapi` на management-порту `9000` |
| `SWAGGER_UI_ENABLED` | `false` | Включает `/swagger-ui` на management-порту `9000` независимо от OpenAPI |
| `BOOTSTRAP_ADMIN_ENABLED` | `false` | Создать первого админа при старте, если нет ни одного активного |
| `BOOTSTRAP_ADMIN_LOGIN`, `BOOTSTRAP_ADMIN_PASSWORD` | — | Логин и пароль bootstrap-админа (только для стенда) |
| `BOOTSTRAP_SIGNING_KEY_ENABLED` | `true` | Создать начальный signing-ключ, если в БД нет ключей |
| `BOOTSTRAP_SIGNING_KEY_ALGORITHM` | `RS256` | Алгоритм начального ключа |
| `SIGNING_ALGORITHM` | `RS256` | Алгоритм подписи access-токенов |
| `SIGNING_ALLOWED_ALGORITHMS` | `RS256` | Разрешённые алгоритмы ключей через запятую (в `%test` — все 9) |

### Токены, сессии и cookies

| Переменная | По умолчанию | Назначение |
|---|---|---|
| `ACCESS_TOKEN_TTL` | `PT15M` | Время жизни access-токена |
| `ACCESS_TOKEN_LEEWAY` | `PT30S` | Leeway проверки токена |
| `JWKS_POLL_INTERVAL` | `PT300S` | Ожидаемый интервал опроса JWKS гейтвеем |
| `KEY_ROTATION_PERIOD` | `P30D` | Период ротации ключей |
| `KEY_ROTATION_TOLERANCE` | `P1D` | Допустимое превышение периода |
| `KEY_ROTATION_CHECK_INTERVAL` | `PT1M` | Интервал проверки планировщика ротации |
| `KEY_ROTATION_INITIAL_DELAY` | `PT30S` | Задержка первого тика планировщика |
| `KEY_ROTATION_SCHEDULER_ENABLED` | `true` | Включён ли планировщик ротации (в `%test` выключен) |
| `SIGNING_KEY_RETENTION` | `P30D` | Сколько хранить ключи после перехода в терминальное состояние (`revoked_at`/`remove_at`) до удаления |
| `SIGNING_KEY_PURGE_INTERVAL` | `PT1H` | Интервал запуска очистки старых signing-ключей |
| `SIGNING_KEY_PURGE_INITIAL_DELAY` | `PT1M` | Задержка первого запуска очистки |
| `SIGNING_KEY_PURGE_SCHEDULER_ENABLED` | `true` | Включена ли плановая очистка signing-ключей (в `%test` выключена) |
| `MASTER_KEY_REENCRYPT_INTERVAL` | `PT1M` | Интервал перешифрования signing-ключей на активную версию мастер-ключа |
| `MASTER_KEY_REENCRYPT_INITIAL_DELAY` | `PT30S` | Задержка первого тика перешифрования |
| `MASTER_KEY_REENCRYPT_SCHEDULER_ENABLED` | `true` | Включён ли планировщик перешифрования (в `%test` выключен) |
| `REFRESH_TOKEN_TTL` | `P7D` | Срок жизни refresh-токена |
| `REFRESH_TOKEN_ABSOLUTE_TTL` | `P30D` | Абсолютный срок жизни цепочки refresh-сессии |
| `MAX_SESSIONS` | `20` | Максимум активных сессий на принципала |
| `REFRESH_TOKEN_COOKIE_NAME` | `__Secure-refresh_token` | Имя refresh-cookie для web-flow |
| `REFRESH_TOKEN_COOKIE_SECURE` | `true` | Флаг `Secure` у cookie |
| `REFRESH_TOKEN_COOKIE_SAME_SITE` | `LAX` | Атрибут `SameSite` у cookie |
| `ARGON2_ITERATIONS`, `ARGON2_MEMORY`, `ARGON2_PARALLELISM` | `3`, `32768`, `1` | Параметры Argon2id |
| `ARGON2_MAX_CONCURRENT_HASHES`, `ARGON2_MAX_QUEUE` | `4`, `64` | Ограничение пула хэширования; при перегрузке — `503` с `Retry-After` |

### Троттлинг

| Переменная | По умолчанию | Назначение |
|---|---|---|
| `AUTH_LOGIN_IP_LIMIT_ENABLED` | `true` | IP-лимит входа (отключать для нагрузочных тестов с одного IP) |
| `AUTH_LOGIN_IP_LIMIT_MAX_ATTEMPTS`, `AUTH_LOGIN_IP_LIMIT_WINDOW` | `30`, `PT1M` | Лимит попыток входа с одного IP |
| `AUTH_LOGIN_LOGIN_LIMIT_MAX_ATTEMPTS`, `AUTH_LOGIN_LOGIN_LIMIT_WINDOW` | `50`, `PT15M` | Лимит попыток входа для логина |
| `AUTH_LOGIN_PAIR_LIMIT_MAX_ATTEMPTS`, `AUTH_LOGIN_PAIR_LIMIT_WINDOW` | `5`, `PT5M` | Лимит попыток для пары IP + логин |
| `AUTH_TOKEN_IP_LIMIT_ENABLED` | `true` | IP-лимит для `/v1/auth/token` |
| `AUTH_TOKEN_IP_LIMIT_MAX_ATTEMPTS`, `AUTH_TOKEN_IP_LIMIT_WINDOW` | `30`, `PT1M` | IP-лимит client credentials |
| `AUTH_TOKEN_PAIR_LIMIT_MAX_ATTEMPTS`, `AUTH_TOKEN_PAIR_LIMIT_WINDOW` | `5`, `PT5M` | Лимит для пары IP + `client_id` |
| `ADMIN_USER_CREATION_MINUTE_LIMIT_MAX_ATTEMPTS`, `ADMIN_USER_CREATION_MINUTE_LIMIT_WINDOW` | `30`, `PT1M` | Минутный лимит создания пользователей не-админом на `X-User-Id` |
| `ADMIN_USER_CREATION_DAILY_LIMIT_MAX_ATTEMPTS`, `ADMIN_USER_CREATION_DAILY_LIMIT_WINDOW` | `2000`, `P1D` | Дневной лимит создания пользователей не-админом |
| `ADMIN_PASSWORD_RESET_MINUTE_LIMIT_MAX_ATTEMPTS`, `ADMIN_PASSWORD_RESET_MINUTE_LIMIT_WINDOW` | `30`, `PT1M` | Минутный лимит сброса пароля не-админом на `X-User-Id` |
| `ADMIN_PASSWORD_RESET_DAILY_LIMIT_MAX_ATTEMPTS`, `ADMIN_PASSWORD_RESET_DAILY_LIMIT_WINDOW` | `2000`, `P1D` | Дневной лимит сброса пароля не-админом |

### Правила

| Переменная | По умолчанию | Назначение |
|---|---|---|
| `RULES_MAX_ROLES` | `1000` | Максимум ролей в документе правил |
| `RULES_MAX_RULES_PER_ROLE` | `200` | Максимум правил на роль |
| `RULES_MAX_PUBLIC_RULES` | `2000` | Максимум публичных правил |
| `RULES_MAX_TOTAL_RULES` | `2000` | Максимум правил всего |
| `RULES_MAX_PATH_LENGTH` | `256` | Максимальная длина пути правила |
| `RULES_PROTECTED_ADMIN_PREFIXES` | `/api/keymaster/v1/admin,/admin` | Префиксы админ-путей, защищаемые от выдачи ролям |

## Тестирование

Для тестов нужны **JDK 25** и **Docker**: интеграционные тесты поднимают настоящий PostgreSQL через Quarkus Dev Services, а E2E-тест — контейнер `gatekeeper`.

```bash
# Полный прогон unit и интеграционных тестов (surefire)
bash mvnw test

# Сборка и проверка (failsafe-интеграционные тесты по умолчанию отключены: skipITs=true)
bash mvnw verify

# Один тест или группа
bash mvnw test -Dtest=LoginIntegrationTest
bash mvnw test -Dtest='AuthServiceTest,PasswordHasherTest'

# Native-сборка (как в Dockerfile)
bash mvnw package -Pnative -DskipTests
```

### Что покрывается

| Уровень | Примеры | Особенности |
|---|---|---|
| **Unit-тесты** | `KeyLifecycleTest`, `RotationPlannerTest`, `PathPatternTest`, `RulesValidatorTest`, `PasswordPolicyTest`, `EntityTagTest`, `KeyCipherTest`, `MasterKeyRingTest` | JUnit 5 + Mockito, без БД и HTTP |
| **Интеграционные (`@QuarkusTest`)** | `LoginIntegrationTest`, `RefreshIntegrationTest`, `AdminResourceIntegrationTest`, `DelegationAdminIntegrationTest`, `RuleAdminIntegrationTest`, `JwksResourceIntegrationTest`, `SigningKeyRotationServiceIntegrationTest`, `SigningKeyPurgeIntegrationTest`, `MasterKeyReencryptionIntegrationTest`, `ClientResourceIntegrationTest` | HTTP через REST Assured, реальный PostgreSQL через Dev Services, проверка кодов ошибок, заголовков, аудита и транзакций |
| **Конкурентность** | `SigningKeyServiceRaceTest`, `SigningKeyRotationSchedulerIntegrationTest` | Гонки при ротации и блокировках ключей |
| **E2E с реальным гейтвеем** | `RealGatewayRotationE2ETest` | Поднимает контейнер `zeker2908/gatekeeper:latest` с `UPSTREAM_SERVICE_NAME=keymaster` и проверяет ротацию ключа в JWKS гейтвея; автоматически пропускается через `Assumptions`, если Docker или образ недоступны |
| **Контракт и OpenAPI** | `OpenApiTest`, `GatewayKeyRotationSimulationTest`, `RulesValidatorTest`, `JwksResourceIntegrationTest` | Проверка парсера и валидатора правил, формата JWKS/JWT и публикации OpenAPI/Swagger UI |
| **Нагрузочные (k6)** | [`loadtest/README.md`](loadtest/README.md) | Отдельный стенд с [`docker-compose.loadtest.yml`](docker-compose.loadtest.yml) |

На момент последнего прогона (27.12.2026, JDK 25): **491 тест в 74 классах, 0 failures, 0 errors, 0 skipped**. Из них 43 класса — `@QuarkusTest`.

### Особенности тестов

- Интеграционные тесты работают с настоящей БД и реальными HTTP-эндпоинтами; тесты создают уникальные логины и роли и убирают за собой созданные сущности.
- `audit_log` — append-only (триггеры запрещают `UPDATE`/`DELETE`/`TRUNCATE`), поэтому тесты ищут записи аудита по `target_id` и не пытаются очистить журнал.
- Часть тестов временно меняет глобальное состояние (например, набор администраторов), поэтому рассчитаны на последовательный запуск (surefire по умолчанию последовательный).
- Для `@QuarkusTest` включены OpenAPI и Swagger UI (`%test.keymaster.openapi.enabled=true`, `%test.keymaster.swagger-ui.enabled=true`), все 9 алгоритмов подписи и отключены фоновые планировщики ротации, очистки и перешифрования мастер-ключом; тесты планировщиков включают отдельные профили.
- `RealGatewayRotationE2ETest` требует Docker и локального образа/доступа к `zeker2908/gatekeeper:latest`; без них тест пропускается, а не падает.

### Нагрузочные тесты (k6)

Сценарии лежат в [`loadtest/k6/`](loadtest/k6/), подробное описание профилей, порогов и очистки данных — в [`loadtest/README.md`](loadtest/README.md).

```bash
# Стенд с отключёнными лимитами для нагрузки
docker compose -f docker-compose.yml -f docker-compose.loadtest.yml up -d keymaster

# Smoke: 1 VU, один полный цикл
docker compose -f docker-compose.yml -f docker-compose.loadtest.yml --profile loadtest \
  run --rm k6 run /scripts/smoke.js

# Полный функциональный контракт всех эндпоинтов (1 VU, ~180 запросов)
docker compose -f docker-compose.yml -f docker-compose.loadtest.yml --profile loadtest \
  run --rm k6 run /scripts/full.js

# Многоролевой цикл проекта: админы, клиент-регистратор, роли, делегации, правила, ротация секрета
VUS=10 DURATION=2m RAMP=20s docker compose -f docker-compose.yml -f docker-compose.loadtest.yml \
  --profile loadtest run --rm k6 run /scripts/lifecycle.js

# Нагрузочный профиль сессий админа (по умолчанию 10 VUs, 2m)
VUS=20 DURATION=3m RAMP=30s docker compose -f docker-compose.yml -f docker-compose.loadtest.yml \
  --profile loadtest run --rm k6 run /scripts/session.js

# Вернуть штатные лимиты
docker compose up -d keymaster
```

`docker-compose.loadtest.yml` нужен потому, что штатные лимиты (вход и `/auth/token` с одного IP, 5 попыток на пару IP + логин/клиент, создание пользователей и сброс пароля не-админом, `MAX_SESSIONS=20`, обновление правил gatekeeper раз в 15 c) неизбежно дадут `429` или сильную задержку при нагрузке с одного адреса. Подробнее — в [`loadtest/README.md`](loadtest/README.md).

## Наблюдаемость

### Health checks

Эндпоинты доступны на management-интерфейсе `http://keymaster:9000` (в стенде с хоста — `http://localhost:9000`):

| Путь | Назначение |
|---|---|
| `GET /health/live` | Liveness |
| `GET /health/ready` | Readiness (включая БД) |
| `GET /health/started` | Startup |

В `docker-compose.yml` healthcheck `keymaster` проверяет `/health/ready` на `127.0.0.1:9000` без `curl`/`wget` — через `/dev/tcp` в `bash` (в `quarkus-micro-image` есть bash).

### Метрики Prometheus

Эндпоинт: `GET /metrics` на management-порту `9000` (`http://keymaster:9000/metrics`). Prometheus в стенде скрейпит `keymaster:9000/metrics` (см. [`monitoring/prometheus/prometheus.yml`](monitoring/prometheus/prometheus.yml)); через `gatekeeper` метрики не проксируются.

- `keymaster_auth_login_total{result="success|failure"}` — исходы логина; `429` и инфраструктурные `503/5xx` в счётчик не попадают.
- `keymaster_signing_key_age_seconds` — возраст активного signing-ключа.
- `keymaster_signing_key_activated_at_seconds` — Unix-время активации текущего ключа.
- `keymaster_signing_key_retires_at_seconds` — Unix-время, до которого текущий ключ подписывает токены.
- `keymaster_signing_key_next_activate_at_seconds` — Unix-время вступления в силу следующего ключа.
- `keymaster_signing_key_seconds_to_next_rotation` — сколько секунд осталось до вступления следующего ключа.
- `keymaster_signing_rotation_actions_total{action}` — выполненные действия ротации (`CreateSuccessor`, `RepairCurrent`, `PromoteSuccessor`, `EmergencyKey`).
- `keymaster_signing_key_too_old_total` — тики, на которых активный ключ старше `rotation-period + rotation-tolerance`.
- `keymaster_signing_rotation_failures_total` — упавшие тики планировщика ротации.
- `keymaster_master_key_reencrypt_pending` — сколько signing-строк и активных админ-сессий ещё зашифровано не активной версией мастер-ключа.
- `keymaster_master_key_reencrypted_total` — успешно перешифрованные signing-ключи и админ-сессии.
- `keymaster_master_key_reencrypt_failures_total` — ошибки расшифровки/перешифрования signing-строк и админ-сессий.
- `keymaster_master_key_reencrypt_tick_failures_total` — упавшие тики планировщика перешифрования.

Готовый дашборд Grafana «Keymaster — стенд» лежит в [`monitoring/grafana/dashboards/keymaster.json`](monitoring/grafana/dashboards/keymaster.json) и провижинится автоматически. Логи собираются Alloy из stdout контейнеров и отправляются в Loki; в логах есть `requestId` и `userId`.

## Безопасность

- **Пароли:** Argon2id, хэширование на ограниченном пуле; при перегрузке — `503` с `Retry-After`, а не исчерпание памяти. Политика пароля и нормализация описаны в [ADR-005](docs/adr/005-password-hashing.md), пароль не логируется и затирается в `char[]` на успешных и аварийных путях.
- **Refresh-токены:** в БД хранится только SHA-256-хеш; при повторном использовании старого токена отзывается вся цепочка refresh-токенов этой сессии. Есть TTL, абсолютный TTL и лимит сессий.
- **Секреты в логах и ответах:** пароли, хэши и приватные ключи не попадают в ответы, `details` аудита и логи; `Cache-Control: no-store` на чувствительных ответах.
- **Аудит:** append-only `audit_log` (триггеры запрещают `UPDATE`/`DELETE`/`TRUNCATE`), запись в той же транзакции, что и изменение ([ADR-007](docs/adr/007-audit.md)). Ответы `403` и `429` в аудит не пишутся.
- **Делегации ролей:** только явно делегированные роли, не транзитивны; запрещены для `admin`/`account`, циклов и цепочек, а также для ролей с правилами на защищённые админ-пути ([ADR-023](docs/adr/023-role-delegations.md)).
- **Создание пользователей регистратором:** лимиты 30/мин и 2000/день на `X-User-Id`; лимит расходуется до проверки пароля и хэширования. Конфликт логина для регистратора даёт `409 LOGIN_ALREADY_EXISTS` — ограниченная утечка факта существования логина снижается лимитами (см. ADR-023).
- **Сброс пароля регистратором:** только для пользователей, все проектные роли которых входят в делегированный объём (не пересечение ролей), поэтому нельзя сбросить пароль пользователя с чужой ролью или `admin`; роль `account` учитывается как автоматическая. Лимиты 30/мин и 2000/день на `X-User-Id`, успешный сброс отзывает все refresh-сессии и пишет `credentials.changed_at` от имени актора; `403`/`404`/`429` не аудируются.
- **Граница доверия:** сервис доверяет заголовкам `x-user-*` и должен быть недоступен в обход гейтвея ([ADR-001](docs/adr/001-stack-and-trust-boundary.md)). В compose порт `keymaster` опубликован только на `127.0.0.1` для отладки. Бэкенд проекта сам подтверждает владение почтой/телефоном и передаёт новый пароль только по доверенному каналу; `keymaster` не хранит контакты и не отправляет письма.
- **Bootstrap-админ:** пароль из env (`BOOTSTRAP_ADMIN_PASSWORD`) годится только для тестового стенда; после первого входа смените пароль через `POST /v1/auth/password` ([ADR-012](docs/adr/012-bootstrap-admin.md)).
- **Мастер-ключ:** `KEYMASTER_MASTER_KEYS` — JSON-кольцо версий, каждый ключ 32 случайных байта в base64; в compose значение обязательно задаётся через `.env`, значение по умолчанию отсутствует. Аварийная ротация — по [ADR-024](docs/adr/024-master-key-rotation.md): трёхфазный rollout, фоновое перешифрование и crypto-shredding отозванных/снятых ключей. Если утекли и бэкап БД, и мастер-ключ, одной ротации недостаточно — нужны аварийная ротация signing-ключей и отзыв сессий/токенов, а старые бэкапы остаются скомпрометированными.
- **Троттлинг:** in-memory счётчики (Caffeine) на экземпляр; при горизонтальном масштабировании лимиты не суммируются между экземплярами ([ADR-015](docs/adr/015-login-throttling.md)).

## Документация

### Архитектурные решения (ADR)

Формат: контекст, решение, последствия. Все документы лежат в [`docs/adr/`](docs/adr/); статусы и детали — в самих файлах.

| № | Решение |
|---|---|
| [ADR-001](docs/adr/001-stack-and-trust-boundary.md) | Стек (Quarkus 3.40 LTS, Java 25, реактивный, Flyway через JDBC) и граница доверия |
| [ADR-002](docs/adr/002-totp.md) | TOTP как опциональный второй фактор: challenge в БД, recovery-коды, шифрование секрета мастер-ключом |
| [ADR-003](docs/adr/003-login-identifier.md) | Идентификатор входа: username без почты, проектный логин `[a-z0-9._-]{3,64}`, `sub` равен UUID принципала |
| [ADR-004](docs/adr/004-registration.md) | Регистрация только через админ-API; инвайт-коды позже |
| [ADR-005](docs/adr/005-password-hashing.md) | Хэширование паролей: Argon2id, параметры, ограниченный пул, политика и нормализация |
| [ADR-006](docs/adr/006-principal-model.md) | Единая модель принципалов (user и client), `sub` равен UUID |
| [ADR-007](docs/adr/007-audit.md) | Аудит: append-only журнал, запись в одной транзакции с изменением, `target_id` как текст |
| [ADR-008](docs/adr/008-signing-key-storage.md) | Хранение приватных ключей: AES-256-GCM, мастер-ключ из env, AAD равен `kid` |
| [ADR-009](docs/adr/009-key-lifecycle.md) | Жизненный цикл ключа: временные метки, предпубликация, единственный подписант |
| [ADR-010](docs/adr/010-signing-algorithm.md) | Алгоритм подписи: RS256 (RSA 2048) и поддерживаемые семейства |
| [ADR-011](docs/adr/011-internal-endpoints.md) | Служебные эндпоинты (`/v1/jwks`, `/v1/rules`) вне `/admin`, только для sidecar'ов `gatekeeper`, закрыты ингрессом от интернета |
| [ADR-012](docs/adr/012-bootstrap-admin.md) | Bootstrap-админ из env: идемпотентно, только для стенда |
| [ADR-013](docs/adr/013-jwks-publication.md) | Публикация JWKS: предпубликация ключей и поведение при ротации |
| [ADR-014](docs/adr/014-access-token.md) | Access-токен: claims, TTL, leeway, подпись |
| [ADR-015](docs/adr/015-login-throttling.md) | Троттлинг входа: IP, логин и пара (IP, логин), единая нормализация, TTL кэша |
| [ADR-023](docs/adr/023-role-delegations.md) | Делегации ролей регистраторам, защита админ-путей, сброс пароля в делегированном объёме, лимиты и аудит |
| [ADR-024](docs/adr/024-master-key-rotation.md) | Аварийная ротация мастер-ключа: JSON-кольцо в env, версия у строки, фоновое перешифрование, crypto-shredding, трёхфазный rollout |

### Другие материалы

- [`loadtest/README.md`](loadtest/README.md) — нагрузочные и функциональные k6-тесты.
- [`postman/keymaster.postman_collection.json`](postman/keymaster.postman_collection.json) — Postman-коллекция для ручной проверки стенда.
- [README gatekeeper](https://github.com/Zeker2908/gatekeeper) — sidecar-прокси: конфигурация, RBAC-правила, заголовки upstream и Kubernetes-развёртывание.
- [`docker-compose.yml`](docker-compose.yml) — локальный стенд и наблюдаемость.
- [`docker-compose.loadtest.yml`](docker-compose.loadtest.yml) — override для k6-нагрузки.
- [`Dockerfile`](Dockerfile) — multi-stage сборка native-образа.
- [`src/main/resources/application.properties`](src/main/resources/application.properties) — все настройки и значения по умолчанию.
- [`monitoring/grafana/dashboards/keymaster.json`](monitoring/grafana/dashboards/keymaster.json) — дашборд Grafana.

### Открытые вопросы

- Denylist частых паролей отложен: предполагается статический файл в `HashSet`, без БД.
- Троттлинг in-memory: при распределённом развёртывании потребуется общее хранилище (например, Redis).

## Структура проекта

```text
.
├── src/main/java/ru/zeker/keymaster/
│   ├── bootstrap/      # bootstrap-админ и начальный signing-ключ
│   ├── config/         # конфигурация и валидаторы
│   ├── domain/         # модели, правила, ключи, OAuth, константы
│   ├── dto/            # запросы и ответы API
│   ├── exception/      # коды ошибок, исключения, мапперы
│   ├── mapper/         # MapStruct-мапперы
│   ├── repository/     # Panache-репозитории
│   ├── resource/       # JAX-RS ресурсы и фильтры
│   ├── service/        # бизнес-логика: auth, jwt, key, rules, throttle, ...
│   └── util/           # Secrets, EntityTag, ExceptionTranslator и др.
├── src/main/resources/
│   ├── application.properties
│   └── db/migration/   # Flyway-миграции (V1–V8)
├── src/test/java/      # unit, @QuarkusTest, E2E, тесты конкурентности
├── docs/adr/           # архитектурные решения
├── loadtest/           # k6-сценарии и их README
├── monitoring/         # Prometheus, Grafana, Loki, Alloy
├── postman/            # Postman-коллекция
├── docker-compose.yml
├── docker-compose.loadtest.yml
├── Dockerfile
├── pom.xml
└── README.md
```

## Лицензия

Проект распространяется под лицензией **GNU General Public License v3.0** — см. [`LICENSE`](LICENSE).
