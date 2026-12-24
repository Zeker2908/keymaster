// Полный функциональный контрактный тест API keymaster через k6.
//
// Проходит все публичные и административные эндпоинты из README/OpenAPI:
//   - health, метрики, JWKS, документ /rules (с ETag/304);
//   - вход, refresh с ротацией и reuse detection, logout/logout-all, web-cookie flow,
//     client credentials, смена пароля;
//   - пользователи, принципалы, роли, блокировка/разблокировка, сброс пароля;
//   - API-клиенты, ротация секрета;
//   - делегации ролей и создание пользователей регистратором;
//   - правила ролей и публичные правила;
//   - signing-ключи: список, планирование преемника, отзыв запланированного ключа.
//
// Запуск через compose (стенд с отключёнными лимитами входа):
//   docker compose -f docker-compose.yml -f docker-compose.loadtest.yml \
//     --profile loadtest run --rm k6 run /scripts/full.js
//
// Переменные:
//   BASE_URL              — gateway (по умолчанию http://localhost:8080)
//   KEYMASTER_URL         — прямой keymaster для /rules и /jwks (http://localhost:8082)
//   KEYMASTER_MANAGEMENT_URL — management-интерфейс keymaster для health и /metrics (http://localhost:9000)
//   ADMIN_LOGIN/PASSWORD  — бутстрап-админ (ADMIN_PASSWORD обязателен)
//   SIGNING_ALLOWED_ALGORITHMS — разрешённые алгоритмы ключей через запятую (для негативной проверки)
import http from 'k6/http';
import { check } from 'k6';
import encoding from 'k6/encoding';

const trimSlash = (url) => url.replace(/\/+$/, '');

const env = {
  baseUrl: trimSlash(__ENV.BASE_URL || 'http://localhost:8080'),
  keymasterUrl: trimSlash(__ENV.KEYMASTER_URL || 'http://localhost:8082'),
  keymasterManagementUrl: trimSlash(__ENV.KEYMASTER_MANAGEMENT_URL || 'http://localhost:9000'),
  adminLogin: __ENV.ADMIN_LOGIN || 'admin',
  adminPassword: __ENV.ADMIN_PASSWORD || '',
  cookieName: __ENV.REFRESH_TOKEN_COOKIE_NAME || '__Secure-refresh_token',
  signingAllowedAlgorithms: __ENV.SIGNING_ALLOWED_ALGORITHMS || '',
};

// Через gateway путь keymaster имеет префикс /api/keymaster.
const BASE = `${env.baseUrl}/api/keymaster`;
const KM = `${env.keymasterUrl}/api/keymaster`;
const MGMT = env.keymasterManagementUrl;

function generatedPassword() {
  return ['K6', randomId(20), 'Aa1'].join('-');
}

const PASSWORD = generatedPassword();
const NEW_PASSWORD = generatedPassword();
const WRONG_PASSWORD = generatedPassword();

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const KID_RE = /^[A-Za-z0-9_-]{43}$/;

export const options = {
  scenarios: {
    api_full: {
      executor: 'per-vu-iterations',
      vus: 1,
      iterations: 1,
      maxDuration: '5m',
      gracefulStop: '5s',
    },
  },
  thresholds: {
    checks: ['rate>0.999'],
    http_req_failed: ['rate<0.01'],
    http_req_duration: ['p(95)<5000'],
  },
  summaryTrendStats: ['avg', 'min', 'med', 'p(90)', 'p(95)', 'p(99)', 'max'],
};

function randomId(length = 6) {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789';
  let value = '';
  for (let i = 0; i < length; i += 1) {
    value += alphabet[Math.floor(Math.random() * alphabet.length)];
  }
  return value;
}

function newUuid() {
  const hex = '0123456789abcdef';
  let value = '';
  for (let i = 0; i < 32; i += 1) {
    value += hex[Math.floor(Math.random() * hex.length)];
  }
  const variant = '89ab'[Math.floor(Math.random() * 4)];
  return `${value.slice(0, 8)}-${value.slice(8, 12)}-4${value.slice(13, 16)}-${variant}${value.slice(17, 20)}-${value.slice(20, 32)}`;
}

function header(res, name) {
  const wanted = name.toLowerCase();
  const headers = res.headers || {};
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === wanted) {
      const value = headers[key];
      return Array.isArray(value) ? value.join(', ') : value;
    }
  }
  return undefined;
}

function bodyJson(res) {
  try {
    return res.json();
  } catch (e) {
    return null;
  }
}

function call(label, method, url, opts) {
  const options = opts || {};
  const headers = Object.assign({}, options.headers || {});
  let body = options.body;

  if (options.form !== undefined) {
    headers['Content-Type'] = 'application/x-www-form-urlencoded';
    body = options.form;
  } else if (body !== undefined && body !== null) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(body);
  }

  if (options.token) {
    headers.Authorization = `Bearer ${options.token}`;
  }

  const expected = Array.isArray(options.expect)
    ? options.expect
    : [options.expect === undefined ? 200 : options.expect];

  const res = http.request(method, url, body === undefined ? null : body, {
    headers,
    tags: { endpoint: label },
    responseCallback: http.expectedStatuses(...expected),
  });

  check(res, {
    [`${label}: статус ${expected.join('/')}`]: (r) => expected.includes(r.status),
  }, { endpoint: label });

  return res;
}

function expectError(label, res, status, error) {
  const body = bodyJson(res);
  const requestId = header(res, 'X-Request-Id');
  check(res, {
    [`${label}: error=${error}`]: () =>
      body !== null && body.status === status && body.error === error,
    [`${label}: конверт ошибки`]: () =>
      body !== null
      && typeof body.message === 'string'
      && body.message.length > 0
      && typeof body.requestId === 'string'
      && body.requestId === requestId
      && Array.isArray(body.details),
  }, { endpoint: label });
  return body;
}

function expectErrorStatus(label, res, status) {
  const body = bodyJson(res);
  const requestId = header(res, 'X-Request-Id');
  check(res, {
    [`${label}: конверт ошибки ${status}`]: () =>
      body !== null
      && body.status === status
      && typeof body.error === 'string'
      && typeof body.message === 'string'
      && typeof body.requestId === 'string'
      && body.requestId === requestId
      && Array.isArray(body.details),
  }, { endpoint: label });
  return body;
}

function b64urlToString(part) {
  const bytes = new Uint8Array(encoding.b64decode(part, 'rawurl'));
  let result = '';
  for (let i = 0; i < bytes.length; i += 1) {
    result += String.fromCharCode(bytes[i]);
  }
  return result;
}

function decodeJwt(token) {
  if (typeof token !== 'string') {
    return null;
  }
  const parts = token.split('.');
  if (parts.length !== 3) {
    return null;
  }
  try {
    return {
      header: JSON.parse(b64urlToString(parts[0])),
      claims: JSON.parse(b64urlToString(parts[1])),
    };
  } catch (e) {
    return null;
  }
}

function roleNames(body) {
  if (!body || !Array.isArray(body.roles)) {
    return [];
  }
  return body.roles.map((role) => (typeof role === 'string' ? role : role.name));
}

function hasAllRoles(body, required) {
  const names = roleNames(body);
  return required.every((role) => names.includes(role));
}

function checkTokens(label, res, expectedSub, expectedRoles) {
  const body = bodyJson(res);
  check(res, {
    [`${label}: пара токенов`]: () =>
      body !== null
      && typeof body.accessToken === 'string'
      && body.accessToken.length > 20
      && body.tokenType === 'Bearer'
      && typeof body.expiresIn === 'number'
      && body.expiresIn > 0
      && typeof body.refreshToken === 'string'
      && body.refreshToken.length === 43,
    [`${label}: Cache-Control no-store`]: () => header(res, 'Cache-Control') === 'no-store',
  }, { endpoint: label });

  const decoded = body && decodeJwt(body.accessToken);
  check(res, {
    [`${label}: JWT с sub/roles`]: () =>
      decoded !== null
      && decoded.claims !== null
      && typeof decoded.claims.sub === 'string'
      && Array.isArray(decoded.claims.roles)
      && typeof decoded.claims.exp === 'number'
      && typeof decoded.claims.iat === 'number'
      && decoded.claims.exp > decoded.claims.iat,
    [`${label}: JWT sub совпадает`]: () =>
      expectedSub ? decoded !== null && decoded.claims.sub === expectedSub : decoded !== null,
    [`${label}: JWT роли`]: () =>
      !expectedRoles || (decoded !== null && expectedRoles.every((r) => decoded.claims.roles.includes(r))),
  }, { endpoint: label });

  return body;
}

function parseCookie(res) {
  const raw = header(res, 'Set-Cookie');
  if (!raw) {
    return null;
  }
  const first = raw.split('\n')[0];
  const pair = first.split(';')[0].trim();
  const prefix = `${env.cookieName}=`;
  if (!pair.startsWith(prefix)) {
    return null;
  }
  const value = pair.substring(prefix.length);
  return { value, pair: `${env.cookieName}=${value}`, raw: first };
}

function parseErrorDetailsField(body, field) {
  return body && Array.isArray(body.details)
    ? body.details.some((detail) => detail && detail.field === field)
    : false;
}

function createRole(adminToken, label, name) {
  const res = call(label, 'POST', `${BASE}/v1/admin/roles`, {
    token: adminToken,
    body: { name, description: `Роль ${name} для k6` },
    expect: 201,
  });
  const body = bodyJson(res);
  check(res, {
    [`${label}: роль создана`]: () =>
      body !== null
      && UUID_RE.test(body.id)
      && body.name === name
      && typeof body.createdAt === 'string',
  }, { endpoint: label });
  return body;
}

function createUser(adminToken, label, login, password, roles) {
  const res = call(label, 'POST', `${BASE}/v1/admin/users`, {
    token: adminToken,
    body: { login, password, roles: roles || [] },
    expect: 201,
  });
  const body = bodyJson(res);
  check(res, {
    [`${label}: пользователь создан`]: () =>
      body !== null
      && UUID_RE.test(body.id)
      && body.login === login
      && body.kind === 'USER'
      && body.status === 'ACTIVE'
      && Array.isArray(body.roles)
      && typeof body.createdAt === 'string',
  }, { endpoint: label });
  return body;
}

function listKeys(adminToken, label) {
  const res = call(label, 'GET', `${BASE}/v1/admin/keys`, { token: adminToken, expect: 200 });
  const list = bodyJson(res);
  check(res, {
    [`${label}: список ключей без секретов`]: () =>
      Array.isArray(list)
      && list.length > 0
      && list.every((key) => typeof key.kid === 'string'
        && typeof key.algorithm === 'string'
        && typeof key.state === 'string'
        && !('d' in key)
        && !('p' in key)
        && !('q' in key))
      && !/privateKey|publicKey|nonce|secret/i.test(res.body || ''),
  }, { endpoint: label });
  return { res, list: Array.isArray(list) ? list : [] };
}

function cancelPlannedKeys(adminToken) {
  const current = listKeys(adminToken, 'keys_list_cancel');
  const planned = current.list.filter((key) => key.state === 'PLANNED' || key.state === 'PENDING');
  for (let i = 0; i < planned.length; i += 1) {
    const res = call(`key_revoke_planned_${i}`, 'POST',
      `${BASE}/v1/admin/keys/${planned[i].kid}/revoke`,
      { token: adminToken, body: { force: false }, expect: 204 });
    check(res, {
      [`key_revoke_planned_${i}: 204`]: (r) => r.status === 204,
    }, { endpoint: 'key_revoke_planned' });
  }
  return planned;
}

export default function () {
  if (!env.adminPassword) {
    throw new Error('ADMIN_PASSWORD is required');
  }
  const run = randomId();
  const tag = `k6.${run}`;
  const roleUser = `k6-${run}-user`;
  const roleExtra = `k6-${run}-extra`;
  const roleManager = `k6-${run}-mgr`;
  const roleAssignable = `k6-${run}-asg`;
  const roleRules = `k6-${run}-rules`;
  const roleUnsafe = `k6-${run}-unsafe`;

  const userA = `${tag}.u1`;
  const userB = `${tag}.u2`;
  const userC = `${tag}.u3`;
  const userD = `${tag}.u4`;
  const userE = `${tag}.u5`;
  const noUser = `${tag}.nouser`;
  const clientId = `${tag}.cl`;

  // -------------------------------------------------------------------------
  // 0. Health, метрики, JWKS и /rules (прямой keymaster + gateway health)
  // -------------------------------------------------------------------------
  call('gw_health_live', 'GET', `${env.baseUrl}/health/live`, { expect: 200 });
  call('gw_health_ready', 'GET', `${env.baseUrl}/health/ready`, { expect: 200 });

  const kmLive = call('km_health_live', 'GET', `${MGMT}/health/live`, { expect: 200 });
  const kmReady = call('km_health_ready', 'GET', `${MGMT}/health/ready`, { expect: 200 });
  const kmStarted = call('km_health_started', 'GET', `${MGMT}/health/started`, { expect: 200 });
  check(kmLive, { 'km_health_live: UP': () => (bodyJson(kmLive) || {}).status === 'UP' });
  check(kmReady, { 'km_health_ready: UP': () => (bodyJson(kmReady) || {}).status === 'UP' });
  check(kmStarted, { 'km_health_started: UP': () => (bodyJson(kmStarted) || {}).status === 'UP' });

  const metricsRes = call('metrics', 'GET', `${MGMT}/metrics`, { expect: 200 });
  check(metricsRes, {
    'metrics: Prometheus-формат': () => typeof metricsRes.body === 'string'
      && metricsRes.body.includes('# TYPE jvm_threads_live_threads'),
  });

  const requestId = `k6-${run}-jwks`;
  const jwksRes = call('jwks', 'GET', `${KM}/v1/jwks`, {
    headers: { 'X-Request-Id': requestId },
    expect: 200,
  });
  const jwks = bodyJson(jwksRes);
  check(jwksRes, {
    'jwks: есть ключи': () => jwks !== null && Array.isArray(jwks.keys) && jwks.keys.length > 0,
    'jwks: формат ключей': () => jwks !== null && jwks.keys.every((key) =>
      typeof key.kid === 'string' && KID_RE.test(key.kid) && typeof key.kty === 'string'),
    'jwks: нет приватных полей': () => jwks !== null && jwks.keys.every((key) =>
      !('d' in key) && !('p' in key) && !('q' in key) && !('dp' in key) && !('dq' in key)),
    'jwks: Cache-Control no-store': () => header(jwksRes, 'Cache-Control') === 'no-store',
    'jwks: X-Request-Id эхо': () => header(jwksRes, 'X-Request-Id') === requestId,
  });

  const rulesRes = call('rules', 'GET', `${KM}/v1/rules?service=keymaster`, { expect: 200 });
  const rulesDoc = bodyJson(rulesRes);
  const etagBefore = header(rulesRes, 'ETag');
  check(rulesRes, {
    'rules: документ': () => rulesDoc !== null
      && Array.isArray(rulesDoc.public)
      && rulesDoc.rules !== null
      && Array.isArray(rulesDoc.rules.admin)
      && Array.isArray(rulesDoc.rules.account),
    'rules: системные правила': () => rulesDoc !== null
      && rulesDoc.rules.admin.some((r) => r.method === '*' && r.path === '/api/keymaster/v1/admin/**')
      && rulesDoc.rules.account.some((r) => r.method === 'POST' && r.path === '/api/keymaster/v1/auth/password'),
    'rules: ETag': () => typeof etagBefore === 'string' && etagBefore.startsWith('"'),
    'rules: Cache-Control': () => header(rulesRes, 'Cache-Control') === 'private, no-cache',
    'rules: X-Rules-Version': () => /^\d+$/.test(header(rulesRes, 'X-Rules-Version') || ''),
  });

  const notModified = call('rules_304', 'GET', `${KM}/v1/rules?service=keymaster`, {
    headers: { 'If-None-Match': etagBefore || '"none"' },
    expect: 304,
  });
  check(notModified, {
    'rules_304: ETag сохранён': () => header(notModified, 'ETag') === etagBefore,
  });

  // -------------------------------------------------------------------------
  // 1. Вход администратора и негативные проверки логина
  // -------------------------------------------------------------------------
  const adminLoginRes = call('admin_login', 'POST', `${BASE}/v1/auth/login`, {
    body: { login: env.adminLogin, password: env.adminPassword },
    expect: 200,
  });
  const adminTokens = checkTokens('admin_login', adminLoginRes, null, ['admin', 'account']) || {};
  const adminToken = adminTokens.accessToken || '';
  const adminRefresh = adminTokens.refreshToken || '';
  const adminClaims = decodeJwt(adminToken);
  const adminId = adminClaims ? adminClaims.claims.sub : newUuid();

  const metricsAfterLoginRes = call('metrics_after_login', 'GET', `${MGMT}/metrics`, { expect: 200 });
  check(metricsAfterLoginRes, {
    'metrics_after_login: счётчик успешных логинов': () => typeof metricsAfterLoginRes.body === 'string'
      && /keymaster_auth_login_total\{[^}]*result="success"[^}]*\}\s+[1-9]/.test(metricsAfterLoginRes.body),
  });

  const badLoginRes = call('login_invalid_credentials', 'POST', `${BASE}/v1/auth/login`, {
    body: { login: noUser, password: WRONG_PASSWORD },
    expect: 401,
  });
  expectError('login_invalid_credentials', badLoginRes, 401, 'INVALID_CREDENTIALS');

  const badLoginBodyRes = call('login_validation', 'POST', `${BASE}/v1/auth/login`, {
    body: {},
    expect: 400,
  });
  expectErrorStatus('login_validation', badLoginBodyRes, 400);

  // -------------------------------------------------------------------------
  // 2. Роли: создание, дубликат, валидация
  // -------------------------------------------------------------------------
  createRole(adminToken, 'role_create_user', roleUser);
  createRole(adminToken, 'role_create_extra', roleExtra);
  createRole(adminToken, 'role_create_manager', roleManager);
  createRole(adminToken, 'role_create_assignable', roleAssignable);
  createRole(adminToken, 'role_create_rules', roleRules);
  createRole(adminToken, 'role_create_unsafe', roleUnsafe);

  const duplicateRoleRes = call('role_duplicate', 'POST', `${BASE}/v1/admin/roles`, {
    token: adminToken,
    body: { name: roleUser, description: 'duplicate' },
    expect: 409,
  });
  expectError('role_duplicate', duplicateRoleRes, 409, 'ROLE_ALREADY_EXISTS');

  const invalidRoleRes = call('role_validation', 'POST', `${BASE}/v1/admin/roles`, {
    token: adminToken,
    body: { name: 'Bad Role', description: '' },
    expect: 400,
  });
  expectErrorStatus('role_validation', invalidRoleRes, 400);

  // -------------------------------------------------------------------------
  // 3. Пользователи и принципалы: CRUD-подобные операции и статус
  // -------------------------------------------------------------------------
  const createdA = createUser(adminToken, 'user_create', userA, PASSWORD, [roleUser]);
  const userIdA = createdA ? createdA.id : newUuid();
  check(bodyJson(call('user_create_check', 'GET', `${BASE}/v1/admin/principals/${userIdA}`, {
    token: adminToken,
    expect: 200,
  })), {
    'user_create_check: роли account и роль': (body) => body !== null && hasAllRoles(body, ['account', roleUser]),
  });

  const duplicateUserRes = call('user_duplicate', 'POST', `${BASE}/v1/admin/users`, {
    token: adminToken,
    body: { login: userA, password: PASSWORD, roles: [] },
    expect: 409,
  });
  expectError('user_duplicate', duplicateUserRes, 409, 'LOGIN_ALREADY_EXISTS');

  const weakUserRes = call('user_weak_password', 'POST', `${BASE}/v1/admin/users`, {
    token: adminToken,
    body: { login: `${tag}.weak`, password: 'short', roles: [] },
    expect: 400,
  });
  expectError('user_weak_password', weakUserRes, 400, 'PASSWORD_POLICY_VIOLATION');

  const principalsRes = call('principals_list', 'GET', `${BASE}/v1/admin/principals?page=0&size=5`, {
    token: adminToken,
    expect: 200,
  });
  const principals = bodyJson(principalsRes);
  check(principalsRes, {
    'principals_list: страница': () => principals !== null
      && Array.isArray(principals.content)
      && principals.content.length <= 5
      && principals.page === 0
      && principals.size === 5
      && principals.totalElements >= 1
      && principals.totalPages >= 1,
  });

  const badPageRes = call('principals_bad_page', 'GET', `${BASE}/v1/admin/principals?page=-1&size=500`, {
    token: adminToken,
    expect: 400,
  });
  expectErrorStatus('principals_bad_page', badPageRes, 400);

  const getPrincipalRes = call('principal_get', 'GET', `${BASE}/v1/admin/principals/${userIdA}`, {
    token: adminToken,
    expect: 200,
  });
  const principalA = bodyJson(getPrincipalRes);
  check(getPrincipalRes, {
    'principal_get: это созданный пользователь': () => principalA !== null
      && principalA.id === userIdA
      && principalA.login === userA
      && principalA.kind === 'USER'
      && principalA.status === 'ACTIVE'
      && hasAllRoles(principalA, ['account', roleUser]),
  });

  const unknownPrincipalRes = call('principal_unknown', 'GET',
    `${BASE}/v1/admin/principals/${newUuid()}`, { token: adminToken, expect: 404 });
  expectError('principal_unknown', unknownPrincipalRes, 404, 'PRINCIPAL_NOT_FOUND');

  const invalidIdRes = call('principal_invalid_id', 'GET',
    `${BASE}/v1/admin/principals/not-a-uuid`, { token: adminToken, expect: 400 });
  expectErrorStatus('principal_invalid_id', invalidIdRes, 400);

  const assignRes = call('role_assign', 'PUT',
    `${BASE}/v1/admin/principals/${userIdA}/roles/${roleExtra}`,
    { token: adminToken, expect: 204 });
  const assignAgainRes = call('role_assign_idempotent', 'PUT',
    `${BASE}/v1/admin/principals/${userIdA}/roles/${roleExtra}`,
    { token: adminToken, expect: 204 });
  check(assignRes, { 'role_assign: 204': (r) => r.status === 204 });
  check(assignAgainRes, { 'role_assign_idempotent: 204': (r) => r.status === 204 });

  const afterAssign = bodyJson(call('principal_after_assign', 'GET',
    `${BASE}/v1/admin/principals/${userIdA}`, { token: adminToken, expect: 200 }));
  check({ status: 200 }, {
    'principal_after_assign: роль появилась': () => hasAllRoles(afterAssign, [roleExtra]),
  });

  const revokeExtraRes = call('role_revoke', 'DELETE',
    `${BASE}/v1/admin/principals/${userIdA}/roles/${roleExtra}`,
    { token: adminToken, expect: 204 });
  const revokeExtraAgainRes = call('role_revoke_idempotent', 'DELETE',
    `${BASE}/v1/admin/principals/${userIdA}/roles/${roleExtra}`,
    { token: adminToken, expect: 204 });
  check(revokeExtraRes, { 'role_revoke: 204': (r) => r.status === 204 });
  check(revokeExtraAgainRes, { 'role_revoke_idempotent: 204': (r) => r.status === 204 });

  const afterRevoke = bodyJson(call('principal_after_revoke', 'GET',
    `${BASE}/v1/admin/principals/${userIdA}`, { token: adminToken, expect: 200 }));
  check({ status: 200 }, {
    'principal_after_revoke: роль снята': () => afterRevoke !== null && !hasAllRoles(afterRevoke, [roleExtra]),
  });

  const revokeAccountRes = call('role_revoke_account', 'DELETE',
    `${BASE}/v1/admin/principals/${userIdA}/roles/account`,
    { token: adminToken, expect: 409 });
  expectError('role_revoke_account', revokeAccountRes, 409, 'ROLE_NOT_REVOCABLE');

  const revokeUnknownRoleRes = call('role_revoke_unknown', 'DELETE',
    `${BASE}/v1/admin/principals/${userIdA}/roles/k6-missing-${run}`,
    { token: adminToken, expect: 404 });
  expectError('role_revoke_unknown', revokeUnknownRoleRes, 404, 'ROLE_NOT_FOUND');

  // Сессия userA до блокировки: её refresh должен быть отозван при disable.
  const userALoginRes = call('userA_login_before_disable', 'POST', `${BASE}/v1/auth/login`, {
    body: { login: userA, password: PASSWORD },
    expect: 200,
  });
  const userATokens = checkTokens('userA_login_before_disable', userALoginRes, userIdA, ['account', roleUser]) || {};

  const userAdminDeniedRes = call('gw_user_admin_denied', 'GET',
    `${BASE}/v1/admin/principals?page=0&size=1`,
    { token: userATokens.accessToken || '', expect: 403 });
  check(userAdminDeniedRes, {
    'gw_user_admin_denied: 403': (r) => r.status === 403,
  });

  const directForbiddenRes = call('direct_admin_forbidden', 'GET',
    `${KM}/v1/admin/principals?page=0&size=1`,
    {
      headers: {
        'X-User-Id': userIdA,
        'X-User-Roles': `account,${roleUser}`,
      },
      expect: 403,
    });
  expectError('direct_admin_forbidden', directForbiddenRes, 403, 'FORBIDDEN');

  const directNoHeadersRes = call('direct_admin_no_headers', 'GET',
    `${KM}/v1/admin/principals?page=0&size=1`, { expect: 401 });
  expectError('direct_admin_no_headers', directNoHeadersRes, 401, 'UNAUTHORIZED');

  const disableARes = call('user_disable', 'POST',
    `${BASE}/v1/admin/principals/${userIdA}/disable`,
    { token: adminToken, expect: 204 });
  check(disableARes, { 'user_disable: 204': (r) => r.status === 204 });

  const disabledA = bodyJson(call('user_disabled_status', 'GET',
    `${BASE}/v1/admin/principals/${userIdA}`, { token: adminToken, expect: 200 }));
  check({ status: 200 }, {
    'user_disabled_status: DISABLED': () => disabledA !== null && disabledA.status === 'DISABLED',
  });

  const refreshDisabledRes = call('refresh_after_disable', 'POST', `${BASE}/v1/auth/refresh`, {
    body: { refreshToken: userATokens.refreshToken || 'A'.repeat(43) },
    expect: 401,
  });
  expectError('refresh_after_disable', refreshDisabledRes, 401, 'INVALID_REFRESH_TOKEN');

  const loginDisabledRes = call('login_disabled', 'POST', `${BASE}/v1/auth/login`, {
    body: { login: userA, password: PASSWORD },
    expect: 401,
  });
  expectError('login_disabled', loginDisabledRes, 401, 'INVALID_CREDENTIALS');

  const enableARes = call('user_enable', 'POST',
    `${BASE}/v1/admin/principals/${userIdA}/enable`,
    { token: adminToken, expect: 204 });
  check(enableARes, { 'user_enable: 204': (r) => r.status === 204 });

  const enabledA = bodyJson(call('user_enabled_status', 'GET',
    `${BASE}/v1/admin/principals/${userIdA}`, { token: adminToken, expect: 200 }));
  check({ status: 200 }, {
    'user_enabled_status: ACTIVE': () => enabledA !== null && enabledA.status === 'ACTIVE',
  });

  const loginEnabledRes = call('login_after_enable', 'POST', `${BASE}/v1/auth/login`, {
    body: { login: userA, password: PASSWORD },
    expect: 200,
  });
  checkTokens('login_after_enable', loginEnabledRes, userIdA, ['account', roleUser]);

  // -------------------------------------------------------------------------
  // 4. Сброс пароля администратором (userE)
  // -------------------------------------------------------------------------
  const createdE = createUser(adminToken, 'userE_create', userE, PASSWORD, []);
  const userIdE = createdE ? createdE.id : newUuid();

  const userELoginRes = call('userE_login_initial', 'POST', `${BASE}/v1/auth/login`, {
    body: { login: userE, password: PASSWORD },
    expect: 200,
  });
  const userETokens = checkTokens('userE_login_initial', userELoginRes, userIdE, ['account']) || {};

  const weakResetRes = call('admin_reset_password_weak', 'PUT',
    `${BASE}/v1/admin/users/${userIdE}/password`,
    { token: adminToken, body: { newPassword: 'short' }, expect: 400 });
  expectError('admin_reset_password_weak', weakResetRes, 400, 'PASSWORD_POLICY_VIOLATION');

  const resetPasswordRes = call('admin_reset_password', 'PUT',
    `${BASE}/v1/admin/users/${userIdE}/password`,
    { token: adminToken, body: { newPassword: NEW_PASSWORD }, expect: 204 });
  check(resetPasswordRes, { 'admin_reset_password: 204': (r) => r.status === 204 });

  const refreshAfterAdminReset = call('refresh_after_admin_reset', 'POST', `${BASE}/v1/auth/refresh`, {
    body: { refreshToken: userETokens.refreshToken || 'A'.repeat(43) },
    expect: 401,
  });
  expectError('refresh_after_admin_reset', refreshAfterAdminReset, 401, 'INVALID_REFRESH_TOKEN');

  const loginOldPasswordE = call('login_old_password_after_admin_reset', 'POST', `${BASE}/v1/auth/login`, {
    body: { login: userE, password: PASSWORD },
    expect: 401,
  });
  expectError('login_old_password_after_admin_reset', loginOldPasswordE, 401, 'INVALID_CREDENTIALS');

  const loginNewPasswordE = call('login_new_password_after_admin_reset', 'POST', `${BASE}/v1/auth/login`, {
    body: { login: userE, password: NEW_PASSWORD },
    expect: 200,
  });
  checkTokens('login_new_password_after_admin_reset', loginNewPasswordE, userIdE, ['account']);

  const resetUnknownUserRes = call('admin_reset_password_unknown', 'PUT',
    `${BASE}/v1/admin/users/${newUuid()}/password`,
    { token: adminToken, body: { newPassword: NEW_PASSWORD }, expect: 404 });
  expectError('admin_reset_password_unknown', resetUnknownUserRes, 404, 'USER_NOT_FOUND');

  const resetInvalidIdRes = call('admin_reset_password_invalid_id', 'PUT',
    `${BASE}/v1/admin/users/not-a-uuid/password`,
    { token: adminToken, body: { newPassword: NEW_PASSWORD }, expect: 400 });
  expectErrorStatus('admin_reset_password_invalid_id', resetInvalidIdRes, 400);

  // -------------------------------------------------------------------------
  // 5. Refresh-ротация, reuse detection, logout и logout/all (userB)
  // -------------------------------------------------------------------------
  const createdB = createUser(adminToken, 'userB_create', userB, PASSWORD, []);
  const userIdB = createdB ? createdB.id : newUuid();

  const loginB1 = call('userB_login_refresh', 'POST', `${BASE}/v1/auth/login`, {
    body: { login: userB, password: PASSWORD },
    expect: 200,
  });
  const tokensB1 = checkTokens('userB_login_refresh', loginB1, userIdB, ['account']) || {};

  const refreshB1Res = call('refresh_rotate', 'POST', `${BASE}/v1/auth/refresh`, {
    body: { refreshToken: tokensB1.refreshToken || 'A'.repeat(43) },
    expect: 200,
  });
  const tokensB2 = checkTokens('refresh_rotate', refreshB1Res, userIdB, ['account']) || {};
  check(refreshB1Res, {
    'refresh_rotate: новый refresh': () => tokensB2.refreshToken !== tokensB1.refreshToken,
  });

  const reuseOldRes = call('refresh_reuse_old', 'POST', `${BASE}/v1/auth/refresh`, {
    body: { refreshToken: tokensB1.refreshToken || 'A'.repeat(43) },
    expect: 401,
  });
  expectError('refresh_reuse_old', reuseOldRes, 401, 'INVALID_REFRESH_TOKEN');

  const reuseFamilyRes = call('refresh_reuse_family', 'POST', `${BASE}/v1/auth/refresh`, {
    body: { refreshToken: tokensB2.refreshToken || 'A'.repeat(43) },
    expect: 401,
  });
  expectError('refresh_reuse_family', reuseFamilyRes, 401, 'INVALID_REFRESH_TOKEN');

  const malformedRefreshRes = call('refresh_malformed', 'POST', `${BASE}/v1/auth/refresh`, {
    body: { refreshToken: 'too-short' },
    expect: 401,
  });
  expectError('refresh_malformed', malformedRefreshRes, 401, 'INVALID_REFRESH_TOKEN');

  const unknownRefreshRes = call('refresh_unknown', 'POST', `${BASE}/v1/auth/refresh`, {
    body: { refreshToken: 'A'.repeat(43) },
    expect: 401,
  });
  expectError('refresh_unknown', unknownRefreshRes, 401, 'INVALID_REFRESH_TOKEN');

  const loginB2 = call('userB_login_logout', 'POST', `${BASE}/v1/auth/login`, {
    body: { login: userB, password: PASSWORD },
    expect: 200,
  });
  const tokensB3 = checkTokens('userB_login_logout', loginB2, userIdB, ['account']) || {};

  const logoutBRes = call('logout', 'POST', `${BASE}/v1/auth/logout`, {
    body: { refreshToken: tokensB3.refreshToken || 'A'.repeat(43) },
    expect: 204,
  });
  check(logoutBRes, { 'logout: 204': (r) => r.status === 204 });

  const refreshAfterLogout = call('refresh_after_logout', 'POST', `${BASE}/v1/auth/refresh`, {
    body: { refreshToken: tokensB3.refreshToken || 'A'.repeat(43) },
    expect: 401,
  });
  expectError('refresh_after_logout', refreshAfterLogout, 401, 'INVALID_REFRESH_TOKEN');

  const loginB3 = call('userB_login_logout_all_1', 'POST', `${BASE}/v1/auth/login`, {
    body: { login: userB, password: PASSWORD },
    expect: 200,
  });
  const loginB4 = call('userB_login_logout_all_2', 'POST', `${BASE}/v1/auth/login`, {
    body: { login: userB, password: PASSWORD },
    expect: 200,
  });
  const tokensB4 = checkTokens('userB_login_logout_all_1', loginB3, userIdB, ['account']) || {};
  const tokensB5 = checkTokens('userB_login_logout_all_2', loginB4, userIdB, ['account']) || {};

  const logoutAllRes = call('logout_all', 'POST', `${BASE}/v1/auth/logout/all`, {
    body: { refreshToken: tokensB4.refreshToken || 'A'.repeat(43) },
    expect: 204,
  });
  check(logoutAllRes, { 'logout_all: 204': (r) => r.status === 204 });

  const refreshAfterLogoutAll1 = call('refresh_after_logout_all_1', 'POST', `${BASE}/v1/auth/refresh`, {
    body: { refreshToken: tokensB4.refreshToken || 'A'.repeat(43) },
    expect: 401,
  });
  const refreshAfterLogoutAll2 = call('refresh_after_logout_all_2', 'POST', `${BASE}/v1/auth/refresh`, {
    body: { refreshToken: tokensB5.refreshToken || 'A'.repeat(43) },
    expect: 401,
  });
  expectError('refresh_after_logout_all_1', refreshAfterLogoutAll1, 401, 'INVALID_REFRESH_TOKEN');
  expectError('refresh_after_logout_all_2', refreshAfterLogoutAll2, 401, 'INVALID_REFRESH_TOKEN');

  const refreshWithoutBody = call('refresh_validation', 'POST', `${BASE}/v1/auth/refresh`, {
    body: {},
    expect: [200, 401],
  });
  check(refreshWithoutBody, {
    'refresh_validation: не 200': (r) => r.status !== 200,
  });

  // -------------------------------------------------------------------------
  // 6. Web-сессии на HttpOnly cookie (userC)
  // -------------------------------------------------------------------------
  const createdC = createUser(adminToken, 'userC_create', userC, PASSWORD, []);
  const userIdC = createdC ? createdC.id : newUuid();

  const webLogin1 = call('web_login', 'POST', `${BASE}/v1/auth/web/login`, {
    body: { login: userC, password: PASSWORD },
    expect: 200,
  });
  const webBody1 = bodyJson(webLogin1);
  const cookie1 = parseCookie(webLogin1);
  check(webLogin1, {
    'web_login: access-токен без refresh в теле': () => webBody1 !== null
      && typeof webBody1.accessToken === 'string'
      && webBody1.tokenType === 'Bearer'
      && webBody1.expiresIn > 0
      && !('refreshToken' in webBody1),
    'web_login: cookie выставлена': () => cookie1 !== null
      && cookie1.value.length === 43
      && /httponly/i.test(cookie1.raw || ''),
    'web_login: JWT sub': () => {
      const decoded = webBody1 && decodeJwt(webBody1.accessToken);
      return decoded !== null && decoded.claims.sub === userIdC;
    },
  });

  const webRefreshRes = call('web_refresh', 'POST', `${BASE}/v1/auth/web/refresh`, {
    headers: { Cookie: cookie1 ? cookie1.pair : '' },
    expect: 200,
  });
  const webRefreshBody = bodyJson(webRefreshRes);
  const cookie2 = parseCookie(webRefreshRes);
  check(webRefreshRes, {
    'web_refresh: новый access и cookie': () => webRefreshBody !== null
      && typeof webRefreshBody.accessToken === 'string'
      && !('refreshToken' in webRefreshBody)
      && cookie2 !== null
      && cookie2.value !== (cookie1 ? cookie1.value : ''),
  });

  const webRefreshOldCookie = call('web_refresh_old_cookie', 'POST', `${BASE}/v1/auth/web/refresh`, {
    headers: { Cookie: cookie1 ? cookie1.pair : '' },
    expect: 401,
  });
  expectError('web_refresh_old_cookie', webRefreshOldCookie, 401, 'INVALID_REFRESH_TOKEN');

  const webRefreshNoCookie = call('web_refresh_no_cookie', 'POST', `${BASE}/v1/auth/web/refresh`, {
    expect: 401,
  });
  expectError('web_refresh_no_cookie', webRefreshNoCookie, 401, 'INVALID_REFRESH_TOKEN');

  const webLogin2 = call('web_login_logout', 'POST', `${BASE}/v1/auth/web/login`, {
    body: { login: userC, password: PASSWORD },
    expect: 200,
  });
  const cookie3 = parseCookie(webLogin2);
  check(webLogin2, { 'web_login_logout: cookie': () => cookie3 !== null });

  const webLogoutRes = call('web_logout', 'POST', `${BASE}/v1/auth/web/logout`, {
    headers: { Cookie: cookie3 ? cookie3.pair : '' },
    expect: 204,
  });
  check(webLogoutRes, {
    'web_logout: cookie очищена': () => /max-age=0/i.test(header(webLogoutRes, 'Set-Cookie') || ''),
  });
  const webRefreshAfterLogout = call('web_refresh_after_logout', 'POST', `${BASE}/v1/auth/web/refresh`, {
    headers: { Cookie: cookie3 ? cookie3.pair : '' },
    expect: 401,
  });
  expectError('web_refresh_after_logout', webRefreshAfterLogout, 401, 'INVALID_REFRESH_TOKEN');

  const webLogin3 = call('web_login_logout_all_1', 'POST', `${BASE}/v1/auth/web/login`, {
    body: { login: userC, password: PASSWORD },
    expect: 200,
  });
  const webLogin4 = call('web_login_logout_all_2', 'POST', `${BASE}/v1/auth/web/login`, {
    body: { login: userC, password: PASSWORD },
    expect: 200,
  });
  const cookie4 = parseCookie(webLogin3);
  const cookie5 = parseCookie(webLogin4);
  check(webLogin3, { 'web_login_logout_all_1: cookie': () => cookie4 !== null });
  check(webLogin4, { 'web_login_logout_all_2: cookie': () => cookie5 !== null });

  const webLogoutAllRes = call('web_logout_all', 'POST', `${BASE}/v1/auth/web/logout/all`, {
    headers: { Cookie: cookie4 ? cookie4.pair : '' },
    expect: 204,
  });
  check(webLogoutAllRes, {
    'web_logout_all: cookie очищена': () => /max-age=0/i.test(header(webLogoutAllRes, 'Set-Cookie') || ''),
  });

  const webRefreshAfterLogoutAll1 = call('web_refresh_after_logout_all_1', 'POST',
    `${BASE}/v1/auth/web/refresh`, { headers: { Cookie: cookie4 ? cookie4.pair : '' }, expect: 401 });
  const webRefreshAfterLogoutAll2 = call('web_refresh_after_logout_all_2', 'POST',
    `${BASE}/v1/auth/web/refresh`, { headers: { Cookie: cookie5 ? cookie5.pair : '' }, expect: 401 });
  expectError('web_refresh_after_logout_all_1', webRefreshAfterLogoutAll1, 401, 'INVALID_REFRESH_TOKEN');
  expectError('web_refresh_after_logout_all_2', webRefreshAfterLogoutAll2, 401, 'INVALID_REFRESH_TOKEN');

  // -------------------------------------------------------------------------
  // 7. Смена собственного пароля (userD)
  // -------------------------------------------------------------------------
  const createdD = createUser(adminToken, 'userD_create', userD, PASSWORD, []);
  const userIdD = createdD ? createdD.id : newUuid();

  const userDLoginRes = call('userD_login', 'POST', `${BASE}/v1/auth/login`, {
    body: { login: userD, password: PASSWORD },
    expect: 200,
  });
  const userDTokens = checkTokens('userD_login', userDLoginRes, userIdD, ['account']) || {};

  const wrongCurrentRes = call('password_wrong_current', 'POST', `${BASE}/v1/auth/password`, {
    token: userDTokens.accessToken || '',
    body: { currentPassword: WRONG_PASSWORD, newPassword: NEW_PASSWORD },
    expect: 401,
  });
  expectError('password_wrong_current', wrongCurrentRes, 401, 'INVALID_CREDENTIALS');

  const passwordWeakRes = call('password_weak_new', 'POST', `${BASE}/v1/auth/password`, {
    token: userDTokens.accessToken || '',
    body: { currentPassword: PASSWORD, newPassword: 'short' },
    expect: 400,
  });
  expectError('password_weak_new', passwordWeakRes, 400, 'PASSWORD_POLICY_VIOLATION');

  const passwordChangeRes = call('password_change', 'POST', `${BASE}/v1/auth/password`, {
    token: userDTokens.accessToken || '',
    body: { currentPassword: PASSWORD, newPassword: NEW_PASSWORD },
    expect: 204,
  });
  check(passwordChangeRes, { 'password_change: 204': (r) => r.status === 204 });

  const refreshAfterPasswordChange = call('refresh_after_password_change', 'POST', `${BASE}/v1/auth/refresh`, {
    body: { refreshToken: userDTokens.refreshToken || 'A'.repeat(43) },
    expect: 401,
  });
  expectError('refresh_after_password_change', refreshAfterPasswordChange, 401, 'INVALID_REFRESH_TOKEN');

  const loginOldPasswordD = call('login_old_password_D', 'POST', `${BASE}/v1/auth/login`, {
    body: { login: userD, password: PASSWORD },
    expect: 401,
  });
  expectError('login_old_password_D', loginOldPasswordD, 401, 'INVALID_CREDENTIALS');

  const loginNewPasswordD = call('login_new_password_D', 'POST', `${BASE}/v1/auth/login`, {
    body: { login: userD, password: NEW_PASSWORD },
    expect: 200,
  });
  checkTokens('login_new_password_D', loginNewPasswordD, userIdD, ['account']);

  const passwordNoAuth = call('password_no_auth', 'POST', `${BASE}/v1/auth/password`, {
    body: { currentPassword: NEW_PASSWORD, newPassword: PASSWORD },
    expect: 401,
  });
  check(passwordNoAuth, { 'password_no_auth: 401': (r) => r.status === 401 });

  // -------------------------------------------------------------------------
  // 8. API-клиенты, client credentials и ротация секрета
  // -------------------------------------------------------------------------
  const clientCreateRes = call('client_create', 'POST', `${BASE}/v1/admin/clients`, {
    token: adminToken,
    body: { clientId, roles: [roleUser] },
    expect: 201,
  });
  const client = bodyJson(clientCreateRes);
  const clientUuid = client ? client.id : newUuid();
  const clientSecret1 = client ? client.clientSecret : '';
  check(clientCreateRes, {
    'client_create: ответ': () => client !== null
      && UUID_RE.test(client.id)
      && client.clientId === clientId
      && client.kind === 'CLIENT'
      && client.status === 'ACTIVE'
      && hasAllRoles(client, [roleUser])
      && typeof client.clientSecret === 'string'
      && client.clientSecret.length === 43
      && typeof client.createdAt === 'string',
    'client_create: no-store и Location': () =>
      header(clientCreateRes, 'Cache-Control') === 'no-store'
      && (header(clientCreateRes, 'Location') || '').includes(`/v1/admin/principals/${clientUuid}`),
  });

  const duplicateClientRes = call('client_duplicate', 'POST', `${BASE}/v1/admin/clients`, {
    token: adminToken,
    body: { clientId, roles: [] },
    expect: 409,
  });
  expectError('client_duplicate', duplicateClientRes, 409, 'PRINCIPAL_ALREADY_EXISTS');

  const forbiddenRoleClientRes = call('client_forbidden_role', 'POST', `${BASE}/v1/admin/clients`, {
    token: adminToken,
    body: { clientId: `${tag}.bad`, roles: ['admin'] },
    expect: 400,
  });
  expectError('client_forbidden_role', forbiddenRoleClientRes, 400, 'ROLE_FORBIDDEN');

  const unknownRoleClientRes = call('client_unknown_role', 'POST', `${BASE}/v1/admin/clients`, {
    token: adminToken,
    body: { clientId: `${tag}.bad2`, roles: [`k6-missing-${run}`] },
    expect: 400,
  });
  expectError('client_unknown_role', unknownRoleClientRes, 400, 'UNKNOWN_ROLE');

  const invalidClientRes = call('client_validation', 'POST', `${BASE}/v1/admin/clients`, {
    token: adminToken,
    body: { clientId: 'Bad', roles: [] },
    expect: 400,
  });
  expectErrorStatus('client_validation', invalidClientRes, 400);

  const basic1 = `Basic ${encoding.b64encode(`${clientId}:${clientSecret1}`, 'std')}`;
  const tokenRes = call('token_issue', 'POST', `${BASE}/v1/auth/token`, {
    headers: { Authorization: basic1 },
    form: 'grant_type=client_credentials',
    expect: 200,
  });
  const tokenBody = bodyJson(tokenRes);
  const clientJwt = tokenBody ? decodeJwt(tokenBody.access_token) : null;
  check(tokenRes, {
    'token_issue: OAuth2-ответ': () => tokenBody !== null
      && typeof tokenBody.access_token === 'string'
      && tokenBody.token_type === 'Bearer'
      && typeof tokenBody.expires_in === 'number'
      && tokenBody.expires_in > 0
      && !('refresh_token' in tokenBody),
    'token_issue: sub и роли клиента': () => clientJwt !== null
      && clientJwt.claims.sub === clientUuid
      && Array.isArray(clientJwt.claims.roles)
      && clientJwt.claims.roles.includes(roleUser)
      && !clientJwt.claims.roles.includes('account'),
    'token_issue: no-store и Pragma': () =>
      header(tokenRes, 'Cache-Control') === 'no-store'
      && header(tokenRes, 'Pragma') === 'no-cache',
  });

  const badSecretBasic = `Basic ${encoding.b64encode(`${clientId}:${'A'.repeat(43)}`, 'std')}`;
  const tokenBadSecretRes = call('token_bad_secret', 'POST', `${BASE}/v1/auth/token`, {
    headers: { Authorization: badSecretBasic },
    form: 'grant_type=client_credentials',
    expect: 401,
  });
  const tokenBadSecretBody = bodyJson(tokenBadSecretRes);
  check(tokenBadSecretRes, {
    'token_bad_secret: invalid_client': () => tokenBadSecretBody !== null
      && tokenBadSecretBody.error === 'invalid_client'
      && typeof tokenBadSecretBody.error_description === 'string'
      && (header(tokenBadSecretRes, 'WWW-Authenticate') || '').toLowerCase().startsWith('basic')
      && header(tokenBadSecretRes, 'Cache-Control') === 'no-store',
  });

  const tokenNoAuthRes = call('token_no_auth', 'POST', `${BASE}/v1/auth/token`, {
    form: 'grant_type=client_credentials',
    expect: 401,
  });
  check(tokenNoAuthRes, {
    'token_no_auth: invalid_client': () => (bodyJson(tokenNoAuthRes) || {}).error === 'invalid_client',
  });

  const tokenBadGrantRes = call('token_bad_grant', 'POST', `${BASE}/v1/auth/token`, {
    headers: { Authorization: basic1 },
    form: 'grant_type=password',
    expect: 400,
  });
  check(tokenBadGrantRes, {
    'token_bad_grant: unsupported_grant_type': () => (bodyJson(tokenBadGrantRes) || {}).error === 'unsupported_grant_type',
  });

  const tokenMissingGrantRes = call('token_missing_grant', 'POST', `${BASE}/v1/auth/token`, {
    headers: { Authorization: basic1 },
    form: '',
    expect: 400,
  });
  check(tokenMissingGrantRes, {
    'token_missing_grant: invalid_request': () => (bodyJson(tokenMissingGrantRes) || {}).error === 'invalid_request',
  });

  const rotateSecretRes = call('client_rotate_secret', 'POST',
    `${BASE}/v1/admin/clients/${clientUuid}/secret`,
    { token: adminToken, expect: 200 });
  const rotatedSecretBody = bodyJson(rotateSecretRes);
  const clientSecret2 = rotatedSecretBody ? rotatedSecretBody.clientSecret : '';
  check(rotateSecretRes, {
    'client_rotate_secret: новый секрет': () => rotatedSecretBody !== null
      && rotatedSecretBody.id === clientUuid
      && rotatedSecretBody.clientId === clientId
      && typeof clientSecret2 === 'string'
      && clientSecret2.length === 43
      && clientSecret2 !== clientSecret1
      && header(rotateSecretRes, 'Cache-Control') === 'no-store',
  });

  const tokenOldSecretRes = call('token_old_secret', 'POST', `${BASE}/v1/auth/token`, {
    headers: { Authorization: basic1 },
    form: 'grant_type=client_credentials',
    expect: 401,
  });
  check(tokenOldSecretRes, {
    'token_old_secret: invalid_client': () => (bodyJson(tokenOldSecretRes) || {}).error === 'invalid_client',
  });

  const basic2 = `Basic ${encoding.b64encode(`${clientId}:${clientSecret2}`, 'std')}`;
  const tokenNewSecretRes = call('token_new_secret', 'POST', `${BASE}/v1/auth/token`, {
    headers: { Authorization: basic2 },
    form: 'grant_type=client_credentials',
    expect: 200,
  });
  check(tokenNewSecretRes, {
    'token_new_secret: 200': (r) => r.status === 200 && (bodyJson(r) || {}).access_token !== undefined,
  });

  const clientAssignAdminRes = call('client_assign_admin_role', 'PUT',
    `${BASE}/v1/admin/principals/${clientUuid}/roles/admin`,
    { token: adminToken, expect: 400 });
  expectError('client_assign_admin_role', clientAssignAdminRes, 400, 'ROLE_FORBIDDEN');

  const clientDisableRes = call('client_disable', 'POST',
    `${BASE}/v1/admin/principals/${clientUuid}/disable`,
    { token: adminToken, expect: 204 });
  check(clientDisableRes, { 'client_disable: 204': (r) => r.status === 204 });

  const clientDisabled = bodyJson(call('client_disabled_status', 'GET',
    `${BASE}/v1/admin/principals/${clientUuid}`, { token: adminToken, expect: 200 }));
  check({ status: 200 }, {
    'client_disabled_status: DISABLED': () => clientDisabled !== null
      && clientDisabled.status === 'DISABLED'
      && clientDisabled.kind === 'CLIENT',
  });

  const tokenDisabledClientRes = call('token_disabled_client', 'POST', `${BASE}/v1/auth/token`, {
    headers: { Authorization: basic2 },
    form: 'grant_type=client_credentials',
    expect: 401,
  });
  check(tokenDisabledClientRes, {
    'token_disabled_client: invalid_client': () => (bodyJson(tokenDisabledClientRes) || {}).error === 'invalid_client',
  });

  const clientEnableRes = call('client_enable', 'POST',
    `${BASE}/v1/admin/principals/${clientUuid}/enable`,
    { token: adminToken, expect: 204 });
  check(clientEnableRes, { 'client_enable: 204': (r) => r.status === 204 });

  const tokenReenabledClientRes = call('token_reenabled_client', 'POST', `${BASE}/v1/auth/token`, {
    headers: { Authorization: basic2 },
    form: 'grant_type=client_credentials',
    expect: 200,
  });
  check(tokenReenabledClientRes, {
    'token_reenabled_client: 200': (r) => r.status === 200,
  });

  const rotateUnknownClientRes = call('client_rotate_unknown', 'POST',
    `${BASE}/v1/admin/clients/${newUuid()}/secret`,
    { token: adminToken, expect: 404 });
  expectError('client_rotate_unknown', rotateUnknownClientRes, 404, 'CLIENT_NOT_FOUND');

  const rotateUserAsClientRes = call('client_rotate_user_principal', 'POST',
    `${BASE}/v1/admin/clients/${userIdA}/secret`,
    { token: adminToken, expect: 404 });
  expectError('client_rotate_user_principal', rotateUserAsClientRes, 404, 'CLIENT_NOT_FOUND');

  const rotateInvalidIdRes = call('client_rotate_invalid_id', 'POST',
    `${BASE}/v1/admin/clients/not-a-uuid/secret`,
    { token: adminToken, expect: 400 });
  expectErrorStatus('client_rotate_invalid_id', rotateInvalidIdRes, 400);

  const resetPasswordOnClientRes = call('admin_reset_password_on_client', 'PUT',
    `${BASE}/v1/admin/users/${clientUuid}/password`,
    { token: adminToken, body: { newPassword: NEW_PASSWORD }, expect: 404 });
  expectError('admin_reset_password_on_client', resetPasswordOnClientRes, 404, 'USER_NOT_FOUND');

  // -------------------------------------------------------------------------
  // 9. Делегации ролей и создание пользователей регистратором
  // -------------------------------------------------------------------------
  const delegationsListRes = call('delegations_list', 'GET',
    `${BASE}/v1/admin/roles/${roleManager}/delegations`,
    { token: adminToken, expect: 200 });
  check(delegationsListRes, {
    'delegations_list: пустой массив': () => {
      const list = bodyJson(delegationsListRes);
      return Array.isArray(list) && list.length === 0;
    },
  });

  const delegationsProtectedRes = call('delegations_protected_role', 'GET',
    `${BASE}/v1/admin/roles/admin/delegations`, { token: adminToken, expect: 409 });
  expectError('delegations_protected_role', delegationsProtectedRes, 409, 'ROLE_PROTECTED');

  const delegationsUnknownRoleRes = call('delegations_unknown_role', 'GET',
    `${BASE}/v1/admin/roles/k6-missing-${run}/delegations`, { token: adminToken, expect: 404 });
  expectError('delegations_unknown_role', delegationsUnknownRoleRes, 404, 'ROLE_NOT_FOUND');

  const delegationSelfRes = call('delegation_self', 'PUT',
    `${BASE}/v1/admin/roles/${roleManager}/delegations/${roleManager}`,
    { token: adminToken, expect: 409 });
  expectError('delegation_self', delegationSelfRes, 409, 'DELEGATION_CHAIN');

  const delegationAddRes = call('delegation_add', 'PUT',
    `${BASE}/v1/admin/roles/${roleManager}/delegations/${roleAssignable}`,
    { token: adminToken, expect: 204 });
  const delegationAddAgainRes = call('delegation_add_idempotent', 'PUT',
    `${BASE}/v1/admin/roles/${roleManager}/delegations/${roleAssignable}`,
    { token: adminToken, expect: 204 });
  check(delegationAddRes, { 'delegation_add: 204': (r) => r.status === 204 });
  check(delegationAddAgainRes, { 'delegation_add_idempotent: 204': (r) => r.status === 204 });

  const delegationsAfterAddRes = call('delegations_after_add', 'GET',
    `${BASE}/v1/admin/roles/${roleManager}/delegations`,
    { token: adminToken, expect: 200 });
  check(delegationsAfterAddRes, {
    'delegations_after_add: содержит роль': () => {
      const list = bodyJson(delegationsAfterAddRes);
      return Array.isArray(list) && list.some((role) => role.name === roleAssignable);
    },
  });

  const delegationChainRes = call('delegation_chain', 'PUT',
    `${BASE}/v1/admin/roles/${roleAssignable}/delegations/${roleManager}`,
    { token: adminToken, expect: 409 });
  expectError('delegation_chain', delegationChainRes, 409, 'DELEGATION_CHAIN');

  const delegationToProtectedRes = call('delegation_to_protected', 'PUT',
    `${BASE}/v1/admin/roles/${roleManager}/delegations/admin`,
    { token: adminToken, expect: 409 });
  expectError('delegation_to_protected', delegationToProtectedRes, 409, 'ROLE_PROTECTED');

  const delegationUnknownRes = call('delegation_unknown_role', 'PUT',
    `${BASE}/v1/admin/roles/k6-missing-${run}/delegations/${roleAssignable}`,
    { token: adminToken, expect: 404 });
  expectError('delegation_unknown_role', delegationUnknownRes, 404, 'ROLE_NOT_FOUND');

  // Роль с правилом на админ-путь нельзя делегировать.
  const unsafeRuleRes = call('unsafe_role_add_admin_rule', 'POST',
    `${BASE}/v1/admin/roles/${roleUnsafe}/rules`,
    {
      token: adminToken,
      body: { method: 'GET', path: '/api/keymaster/v1/admin/principals' },
      expect: 201,
    });
  const unsafeRuleBody = bodyJson(unsafeRuleRes);
  check(unsafeRuleRes, {
    'unsafe_role_add_admin_rule: 201': () => unsafeRuleBody !== null && unsafeRuleBody.system === false,
  });
  const delegationUnsafeRes = call('delegation_unsafe', 'PUT',
    `${BASE}/v1/admin/roles/${roleManager}/delegations/${roleUnsafe}`,
    { token: adminToken, expect: 409 });
  expectError('delegation_unsafe', delegationUnsafeRes, 409, 'DELEGATION_UNSAFE');
  if (unsafeRuleBody && unsafeRuleBody.id) {
    const deleteUnsafeRuleRes = call('unsafe_role_delete_admin_rule', 'DELETE',
      `${BASE}/v1/admin/roles/${roleUnsafe}/rules/${unsafeRuleBody.id}`,
      { token: adminToken, expect: 204 });
    check(deleteUnsafeRuleRes, { 'unsafe_role_delete_admin_rule: 204': (r) => r.status === 204 });
  }

  // Прямой вызов keymaster с заголовками гейтвея: регистратор без admin.
  const actorId = newUuid();
  const delegatedCreateRes = call('delegated_user_create', 'POST', `${KM}/v1/admin/users`, {
    headers: { 'X-User-Id': actorId, 'X-User-Roles': roleManager },
    body: { login: `${tag}.du`, password: PASSWORD, roles: [roleAssignable] },
    expect: 201,
  });
  const delegatedUser = bodyJson(delegatedCreateRes);
  check(delegatedCreateRes, {
    'delegated_user_create: роли назначены': () =>
      delegatedUser !== null && hasAllRoles(delegatedUser, ['account', roleAssignable]),
  });

  const notDelegatedRes = call('delegated_user_not_delegated', 'POST', `${KM}/v1/admin/users`, {
    headers: { 'X-User-Id': actorId, 'X-User-Roles': roleManager },
    body: { login: `${tag}.du2`, password: PASSWORD, roles: [roleUser] },
    expect: 403,
  });
  const notDelegatedBody = expectError('delegated_user_not_delegated', notDelegatedRes, 403, 'ROLE_NOT_DELEGATED');
  check(notDelegatedRes, {
    'delegated_user_not_delegated: детали ролей': () => parseErrorDetailsField(notDelegatedBody, 'roles'),
  });

  const registrarAdminDeniedRes = call('registrar_admin_forbidden', 'GET',
    `${KM}/v1/admin/principals?page=0&size=1`,
    { headers: { 'X-User-Id': actorId, 'X-User-Roles': roleManager }, expect: 403 });
  expectError('registrar_admin_forbidden', registrarAdminDeniedRes, 403, 'FORBIDDEN');

  const delegationRemoveRes = call('delegation_remove', 'DELETE',
    `${BASE}/v1/admin/roles/${roleManager}/delegations/${roleAssignable}`,
    { token: adminToken, expect: 204 });
  const delegationRemoveAgainRes = call('delegation_remove_idempotent', 'DELETE',
    `${BASE}/v1/admin/roles/${roleManager}/delegations/${roleAssignable}`,
    { token: adminToken, expect: 204 });
  check(delegationRemoveRes, { 'delegation_remove: 204': (r) => r.status === 204 });
  check(delegationRemoveAgainRes, { 'delegation_remove_idempotent: 204': (r) => r.status === 204 });

  const delegationsAfterRemoveRes = call('delegations_after_remove', 'GET',
    `${BASE}/v1/admin/roles/${roleManager}/delegations`,
    { token: adminToken, expect: 200 });
  check(delegationsAfterRemoveRes, {
    'delegations_after_remove: роль удалена': () => {
      const list = bodyJson(delegationsAfterRemoveRes);
      return Array.isArray(list) && !list.some((role) => role.name === roleAssignable);
    },
  });

  const delegatedAfterRemoveRes = call('delegated_user_after_remove', 'POST', `${KM}/v1/admin/users`, {
    headers: { 'X-User-Id': actorId, 'X-User-Roles': roleManager },
    body: { login: `${tag}.du3`, password: PASSWORD, roles: [roleAssignable] },
    expect: 403,
  });
  expectError('delegated_user_after_remove', delegatedAfterRemoveRes, 403, 'FORBIDDEN');

  // -------------------------------------------------------------------------
  // 10. Правила ролей и публичные правила
  // -------------------------------------------------------------------------
  const roleRulesListRes = call('role_rules_list', 'GET',
    `${BASE}/v1/admin/roles/${roleRules}/rules`, { token: adminToken, expect: 200 });
  check(roleRulesListRes, {
    'role_rules_list: пустая страница': () => {
      const page = bodyJson(roleRulesListRes);
      return page !== null && Array.isArray(page.content) && page.content.length === 0
        && page.page === 0 && page.totalElements === 0;
    },
  });

  const unknownRoleRulesRes = call('role_rules_unknown_role', 'GET',
    `${BASE}/v1/admin/roles/k6-missing-${run}/rules`, { token: adminToken, expect: 404 });
  expectError('role_rules_unknown_role', unknownRoleRulesRes, 404, 'ROLE_NOT_FOUND');

  const publicPath = `/api/keymaster/v1/public/k6-${run}`;
  const roleRulePath = `/api/keymaster/v1/projects/k6-${run}/**`;
  const addRoleRuleRes = call('role_rule_add', 'POST',
    `${BASE}/v1/admin/roles/${roleRules}/rules`,
    {
      token: adminToken,
      body: { service: 'keymaster', method: 'GET', path: roleRulePath },
      expect: 201,
    });
  const roleRule = bodyJson(addRoleRuleRes);
  check(addRoleRuleRes, {
    'role_rule_add: ответ': () => roleRule !== null
      && UUID_RE.test(roleRule.id)
      && roleRule.service === 'keymaster'
      && roleRule.method === 'GET'
      && roleRule.path === roleRulePath
      && roleRule.system === false,
  });

  const duplicateRoleRuleRes = call('role_rule_duplicate', 'POST',
    `${BASE}/v1/admin/roles/${roleRules}/rules`,
    {
      token: adminToken,
      body: { service: 'keymaster', method: 'get', path: roleRulePath },
      expect: 409,
    });
  expectError('role_rule_duplicate', duplicateRoleRuleRes, 409, 'RULE_ALREADY_EXISTS');

  const invalidRoleRuleMethodRes = call('role_rule_invalid_method', 'POST',
    `${BASE}/v1/admin/roles/${roleRules}/rules`,
    {
      token: adminToken,
      body: { service: 'keymaster', method: 'TRACE', path: '/api/keymaster/v1/projects/x' },
      expect: 400,
    });
  const invalidRoleRuleBody = expectError('role_rule_invalid_method', invalidRoleRuleMethodRes, 400, 'INVALID_RULE');
  check(invalidRoleRuleMethodRes, {
    'role_rule_invalid_method: детали method': () => parseErrorDetailsField(invalidRoleRuleBody, 'method'),
  });

  const invalidRoleRulePathRes = call('role_rule_invalid_path', 'POST',
    `${BASE}/v1/admin/roles/${roleRules}/rules`,
    {
      token: adminToken,
      body: { service: 'keymaster', method: 'GET', path: 'no-leading-slash' },
      expect: 400,
    });
  const invalidRoleRulePathBody = expectError('role_rule_invalid_path', invalidRoleRulePathRes, 400, 'INVALID_RULE');
  check(invalidRoleRulePathRes, {
    'role_rule_invalid_path: детали path': () => parseErrorDetailsField(invalidRoleRulePathBody, 'path'),
  });

  const roleRulesAfterAddRes = call('role_rules_after_add', 'GET',
    `${BASE}/v1/admin/roles/${roleRules}/rules`, { token: adminToken, expect: 200 });
  check(roleRulesAfterAddRes, {
    'role_rules_after_add: правило в списке': () => {
      const page = bodyJson(roleRulesAfterAddRes);
      return page !== null && Array.isArray(page.content)
        && page.content.some((rule) => roleRule !== null && rule.id === roleRule.id);
    },
  });

  const adminRoleRulesRes = call('admin_role_rules_list', 'GET',
    `${BASE}/v1/admin/roles/admin/rules`, { token: adminToken, expect: 200 });
  const adminRoleRulesPage = bodyJson(adminRoleRulesRes);
  const adminRoleRules = adminRoleRulesPage !== null && Array.isArray(adminRoleRulesPage.content)
    ? adminRoleRulesPage.content
    : null;
  const adminSystemRuleId = Array.isArray(adminRoleRules) && adminRoleRules.length > 0
    ? adminRoleRules[0].id
    : newUuid();
  check(adminRoleRulesRes, {
    'admin_role_rules_list: системное правило': () =>
      Array.isArray(adminRoleRules) && adminRoleRules.some((rule) => rule.system === true),
  });

  const addRuleToAdminRoleRes = call('role_rule_protected_role', 'POST',
    `${BASE}/v1/admin/roles/admin/rules`,
    {
      token: adminToken,
      body: { service: 'keymaster', method: 'GET', path: '/api/keymaster/v1/admin/users' },
      expect: 409,
    });
  expectError('role_rule_protected_role', addRuleToAdminRoleRes, 409, 'ROLE_PROTECTED');

  const deleteAdminSystemRuleRes = call('role_rule_protected_delete', 'DELETE',
    `${BASE}/v1/admin/roles/admin/rules/${adminSystemRuleId}`,
    { token: adminToken, expect: 409 });
  expectError('role_rule_protected_delete', deleteAdminSystemRuleRes, 409, 'ROLE_PROTECTED');

  const deleteRoleRuleRes = call('role_rule_delete', 'DELETE',
    `${BASE}/v1/admin/roles/${roleRules}/rules/${roleRule ? roleRule.id : newUuid()}`,
    { token: adminToken, expect: 204 });
  check(deleteRoleRuleRes, { 'role_rule_delete: 204': (r) => r.status === 204 });

  const deleteRoleRuleAgainRes = call('role_rule_delete_unknown', 'DELETE',
    `${BASE}/v1/admin/roles/${roleRules}/rules/${roleRule ? roleRule.id : newUuid()}`,
    { token: adminToken, expect: 404 });
  expectError('role_rule_delete_unknown', deleteRoleRuleAgainRes, 404, 'RULE_NOT_FOUND');

  const publicRulesRes = call('public_rules_list', 'GET', `${BASE}/v1/admin/rules/public`, {
    token: adminToken,
    expect: 200,
  });
  const publicRulesPage = bodyJson(publicRulesRes);
  const publicRules = publicRulesPage !== null && Array.isArray(publicRulesPage.content)
    ? publicRulesPage.content
    : null;
  const loginRule = Array.isArray(publicRules)
    ? publicRules.find((rule) => rule.path === '/api/keymaster/v1/auth/login')
    : null;
  check(publicRulesRes, {
    'public_rules_list: системное правило входа': () => Array.isArray(publicRules)
      && publicRules.some((rule) => rule.service === 'keymaster'
        && rule.method === 'POST' && rule.path === '/api/keymaster/v1/auth/login' && rule.system === true),
  });

  const addPublicRuleRes = call('public_rule_add', 'POST', `${BASE}/v1/admin/rules/public`, {
    token: adminToken,
    body: { service: 'keymaster', method: 'GET', path: publicPath },
    expect: 201,
  });
  const publicRule = bodyJson(addPublicRuleRes);
  check(addPublicRuleRes, {
    'public_rule_add: ответ': () => publicRule !== null
      && UUID_RE.test(publicRule.id)
      && publicRule.service === 'keymaster'
      && publicRule.method === 'GET'
      && publicRule.path === publicPath
      && publicRule.system === false,
  });

  const duplicatePublicRuleRes = call('public_rule_duplicate', 'POST', `${BASE}/v1/admin/rules/public`, {
    token: adminToken,
    body: { service: 'keymaster', method: 'GET', path: publicPath },
    expect: 409,
  });
  expectError('public_rule_duplicate', duplicatePublicRuleRes, 409, 'RULE_ALREADY_EXISTS');

  const protectedPublicAdminRes = call('public_rule_protected_admin', 'POST', `${BASE}/v1/admin/rules/public`, {
    token: adminToken,
    body: { service: 'keymaster', method: '*', path: '/api/keymaster/v1/admin/**' },
    expect: 409,
  });
  expectError('public_rule_protected_admin', protectedPublicAdminRes, 409, 'RULE_PROTECTED');

  const invalidPublicRuleRes = call('public_rule_invalid', 'POST', `${BASE}/v1/admin/rules/public`, {
    token: adminToken,
    body: { service: 'keymaster', method: 'TRACE', path: 'bad-path' },
    expect: 400,
  });
  expectError('public_rule_invalid', invalidPublicRuleRes, 400, 'INVALID_RULE');

  const publicRulesAfterAddRes = call('public_rules_after_add', 'GET', `${BASE}/v1/admin/rules/public`, {
    token: adminToken,
    expect: 200,
  });
  check(publicRulesAfterAddRes, {
    'public_rules_after_add: новое правило в списке': () => {
      const page = bodyJson(publicRulesAfterAddRes);
      return page !== null && Array.isArray(page.content)
        && page.content.some((rule) => publicRule !== null && rule.id === publicRule.id);
    },
  });

  const rulesAfterAddRes = call('rules_etag_changed', 'GET', `${KM}/v1/rules?service=keymaster`, { expect: 200 });
  const rulesDocAfterAdd = bodyJson(rulesAfterAddRes);
  const etagAfterAdd = header(rulesAfterAddRes, 'ETag');
  check(rulesAfterAddRes, {
    'rules_etag_changed: ETag изменился': () => etagAfterAdd !== etagBefore,
    'rules_etag_changed: новое публичное правило в документе': () => rulesDocAfterAdd !== null
      && Array.isArray(rulesDocAfterAdd.public)
      && rulesDocAfterAdd.public.some((rule) => rule.method === 'GET' && rule.path === publicPath),
  });

  const deletePublicRuleRes = call('public_rule_delete', 'DELETE',
    `${BASE}/v1/admin/rules/public/${publicRule ? publicRule.id : newUuid()}`,
    { token: adminToken, expect: 204 });
  check(deletePublicRuleRes, { 'public_rule_delete: 204': (r) => r.status === 204 });

  const deletePublicRuleAgainRes = call('public_rule_delete_unknown', 'DELETE',
    `${BASE}/v1/admin/rules/public/${publicRule ? publicRule.id : newUuid()}`,
    { token: adminToken, expect: 404 });
  expectError('public_rule_delete_unknown', deletePublicRuleAgainRes, 404, 'RULE_NOT_FOUND');

  const deleteSystemPublicRuleRes = call('public_rule_system_protected', 'DELETE',
    `${BASE}/v1/admin/rules/public/${loginRule ? loginRule.id : newUuid()}`,
    { token: adminToken, expect: 409 });
  expectError('public_rule_system_protected', deleteSystemPublicRuleRes, 409, 'RULE_PROTECTED');

  const rulesAfterCleanupRes = call('rules_etag_restored', 'GET', `${KM}/v1/rules?service=keymaster`, { expect: 200 });
  check(rulesAfterCleanupRes, {
    'rules_etag_restored: ETag вернулся к исходному': () => header(rulesAfterCleanupRes, 'ETag') === etagBefore,
  });

  // -------------------------------------------------------------------------
  // 11. Signing-ключи: список, преемник, отзыв запланированного ключа
  // -------------------------------------------------------------------------
  const initialKeys = listKeys(adminToken, 'keys_list');
  const activeKey = initialKeys.list.find((key) => key.state === 'ACTIVE');
  const activeKid = activeKey ? activeKey.kid : 'A'.repeat(43);
  check(initialKeys.res, {
    'keys_list: есть активный ключ': () => activeKey !== undefined
      && KID_RE.test(activeKey.kid)
      && typeof activeKey.algorithm === 'string'
      && typeof activeKey.createdAt === 'string',
  });

  // После неудачного прошлого прогона мог остаться запланированный преемник.
  cancelPlannedKeys(adminToken);
  const keysBeforeInvalid = listKeys(adminToken, 'keys_list_before_invalid');

  const soon = new Date(Date.now() + 5 * 60 * 1000).toISOString();
  const invalidScheduleRes = call('key_create_invalid_schedule', 'POST', `${BASE}/v1/admin/keys`, {
    token: adminToken,
    body: { activateAt: soon },
    expect: 400,
  });
  expectError('key_create_invalid_schedule', invalidScheduleRes, 400, 'KEY_INVALID_SCHEDULE');

  const invalidKeyAlgorithmRes = call('key_create_invalid_algorithm', 'POST', `${BASE}/v1/admin/keys`, {
    token: adminToken,
    body: { algorithm: 'NOT_AN_ALGORITHM' },
    expect: 400,
  });
  check(invalidKeyAlgorithmRes, {
    'key_create_invalid_algorithm: 400': (r) => r.status === 400,
  });

  const allowedAlgorithms = env.signingAllowedAlgorithms
    .split(',')
    .map((value) => value.trim())
    .filter((value) => value.length > 0);
  const disallowedAlgorithm = allowedAlgorithms.length > 0
    ? ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512']
      .find((algorithm) => !allowedAlgorithms.includes(algorithm))
    : null;
  if (disallowedAlgorithm) {
    const disallowedAlgorithmRes = call('key_create_disallowed_algorithm', 'POST', `${BASE}/v1/admin/keys`, {
      token: adminToken,
      body: { algorithm: disallowedAlgorithm },
      expect: 400,
    });
    expectError('key_create_disallowed_algorithm', disallowedAlgorithmRes, 400, 'KEY_ALGORITHM_NOT_ALLOWED');
  }

  const keysAfterInvalid = listKeys(adminToken, 'keys_list_after_invalid');
  check(keysAfterInvalid.res, {
    'keys_list_after_invalid: число ключей не изменилось': () =>
      keysAfterInvalid.list.length === keysBeforeInvalid.list.length,
  });

  const createdKeyRes = call('key_create_successor', 'POST', `${BASE}/v1/admin/keys`, {
    token: adminToken,
    body: {},
    expect: 201,
  });
  const createdKey = bodyJson(createdKeyRes);
  check(createdKeyRes, {
    'key_create_successor: 201 PLANNED': () => createdKey !== null
      && KID_RE.test(createdKey.kid)
      && typeof createdKey.algorithm === 'string'
      && createdKey.state === 'PLANNED',
  });
  const plannedKid = createdKey ? createdKey.kid : 'B'.repeat(43);

  const duplicateKeyRes = call('key_create_successor_duplicate', 'POST', `${BASE}/v1/admin/keys`, {
    token: adminToken,
    body: {},
    expect: 409,
  });
  expectError('key_create_successor_duplicate', duplicateKeyRes, 409, 'KEY_SUCCESSOR_EXISTS');

  const activeRevokeRes = call('key_revoke_active_without_ready', 'POST',
    `${BASE}/v1/admin/keys/${activeKid}/revoke`,
    { token: adminToken, body: {}, expect: 409 });
  expectError('key_revoke_active_without_ready', activeRevokeRes, 409, 'KEY_NO_READY_SUCCESSOR');

  const afterActiveRevokeAttempt = listKeys(adminToken, 'keys_list_after_revoke_attempt');
  check(afterActiveRevokeAttempt.res, {
    'keys_list_after_revoke_attempt: активный остался активным': () => {
      const current = afterActiveRevokeAttempt.list.find((key) => key.kid === activeKid);
      return current !== undefined && current.state === 'ACTIVE';
    },
    'keys_list_after_revoke_attempt: преемник запланирован': () => {
      const current = afterActiveRevokeAttempt.list.find((key) => key.kid === plannedKid);
      return current !== undefined && current.state === 'PLANNED';
    },
  });

  const revokePlannedRes = call('key_revoke_planned', 'POST',
    `${BASE}/v1/admin/keys/${plannedKid}/revoke`,
    { token: adminToken, body: { force: false }, expect: 204 });
  check(revokePlannedRes, { 'key_revoke_planned: 204': (r) => r.status === 204 });

  const keysAfterRevoke = listKeys(adminToken, 'keys_list_after_revoke');
  check(keysAfterRevoke.res, {
    'keys_list_after_revoke: преемник отозван': () => {
      const current = keysAfterRevoke.list.find((key) => key.kid === plannedKid);
      return current !== undefined && current.state === 'REVOKED';
    },
    'keys_list_after_revoke: активный ключ на месте': () => {
      const current = keysAfterRevoke.list.find((key) => key.kid === activeKid);
      return current !== undefined && current.state === 'ACTIVE';
    },
  });

  const revokeUnknownKeyRes = call('key_revoke_unknown', 'POST',
    `${BASE}/v1/admin/keys/${'C'.repeat(43)}/revoke`,
    { token: adminToken, body: {}, expect: 404 });
  expectError('key_revoke_unknown', revokeUnknownKeyRes, 404, 'KEY_NOT_FOUND');

  const revokeInvalidKidRes = call('key_revoke_invalid_kid', 'POST',
    `${BASE}/v1/admin/keys/not-a-kid/revoke`,
    { token: adminToken, body: {}, expect: 400 });
  expectErrorStatus('key_revoke_invalid_kid', revokeInvalidKidRes, 400);

  // -------------------------------------------------------------------------
  // 12. Завершение сессии администратора
  // -------------------------------------------------------------------------
  const adminLogoutRes = call('admin_logout', 'POST', `${BASE}/v1/auth/logout`, {
    body: { refreshToken: adminRefresh || 'A'.repeat(43) },
    expect: 204,
  });
  check(adminLogoutRes, { 'admin_logout: 204': (r) => r.status === 204 });

  const adminRefreshAfterLogout = call('admin_refresh_after_logout', 'POST', `${BASE}/v1/auth/refresh`, {
    body: { refreshToken: adminRefresh || 'A'.repeat(43) },
    expect: 401,
  });
  expectError('admin_refresh_after_logout', adminRefreshAfterLogout, 401, 'INVALID_REFRESH_TOKEN');
}
