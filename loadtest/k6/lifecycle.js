// Многоакторный нагрузочный сценарий «жизненный цикл проекта».
//
// Одна итерация VU = один проект:
//   1. Первый админ входит, меняет свой пароль, перелогинивается, создаёт
//      второго админа и API-клиента.
//   2. Создаёт роли <project>.registrar (менеджер) и <project>.user
//      (делегируемая), назначает registrar клиенту, выдаёт роли правило на
//      POST /api/keymaster/v1/admin/users и делегирует registrar -> user.
//   3. Клиент получает токен по client_credentials и через gateway регистрирует
//      нескольких пользователей с ролью user. Первый запрос ждёт, пока gateway
//      подтянет новое правило (в loadtest-override RULES_REFRESH_SECS=1).
//   4. Первый админ обновляет токен и выходит.
//   5. Второй админ входит, создаёт правила роли user и публичные правила для
//      случайных сервисов/путей, проверяет список правил и документ /v1/rules
//      (ETag/304).
//   6. С вероятностью SECRET_ROTATE_RATE админ ротирует секрет клиента, старый
//      секрет проверяется на 401, новый — на 200, клиент регистрирует ещё одного
//      пользователя. С вероятностями USER_TOGGLE_RATE и FAILED_LOGIN_RATE
//      выполняются disable/enable пользователя и неудачный вход.
//   7. С вероятностью CLEANUP_RATE созданные правила удаляются, чтобы не упереться
//      в RULES_MAX_TOTAL_RULES; второй админ выходит.
//
// Запуск через compose (нужен override: лимиты и RULES_REFRESH_SECS=1):
//   docker compose -f docker-compose.yml -f docker-compose.loadtest.yml \
//     --profile loadtest run --rm k6 run /scripts/lifecycle.js
//   VUS=20 DURATION=3m RAMP=30s docker compose -f docker-compose.yml \
//     -f docker-compose.loadtest.yml --profile loadtest run --rm k6 run /scripts/lifecycle.js
import http from 'k6/http';
import { check, sleep } from 'k6';
import encoding from 'k6/encoding';
import { Counter, Rate, Trend } from 'k6/metrics';

const trimSlash = (url) => url.replace(/\/+$/, '');

const env = {
  baseUrl: trimSlash(__ENV.BASE_URL || 'http://localhost:8080'),
  keymasterUrl: trimSlash(__ENV.KEYMASTER_URL || 'http://localhost:8082'),
  adminLogin: __ENV.ADMIN_LOGIN || 'admin',
  adminPassword: __ENV.ADMIN_PASSWORD || '',

  vus: Number(__ENV.VUS || 10),
  duration: __ENV.DURATION || '2m',
  ramp: __ENV.RAMP || '20s',

  registerUsers: Number(__ENV.REGISTER_USERS || 3),
  randomRoleRules: Number(__ENV.RANDOM_ROLE_RULES || 3),
  randomPublicRules: Number(__ENV.RANDOM_PUBLIC_RULES || 2),

  secretRotateRate: Number(__ENV.SECRET_ROTATE_RATE || 0.30),
  userToggleRate: Number(__ENV.USER_TOGGLE_RATE || 0.15),
  failedLoginRate: Number(__ENV.FAILED_LOGIN_RATE || 0.10),
  cleanupRate: Number(__ENV.CLEANUP_RATE || 1),

  rulePropagationTimeout: Number(__ENV.RULE_PROPAGATION_TIMEOUT || 20),
  rulePropagationPoll: Number(__ENV.RULE_PROPAGATION_POLL || 0.25),
};

const BASE = `${env.baseUrl}/api/keymaster`;
const KM = `${env.keymasterUrl}/api/keymaster`;

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SECRET_LENGTH = 43;
const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];

const businessErrors = new Rate('lc_business_errors');
const cycles = new Counter('lc_cycles');
const usersCreated = new Counter('lc_users_created');
const rulesCreated = new Counter('lc_rules_created');
const rulesDeleted = new Counter('lc_rules_deleted');
const secretRotations = new Counter('lc_secret_rotations');
const propagationPolls = new Counter('lc_rule_propagation_polls');
const cycleDuration = new Trend('lc_cycle_duration', true);

export const options = {
  scenarios: {
    project_lifecycle: {
      executor: 'ramping-vus',
      startVUs: 0,
      stages: [
        { duration: env.ramp, target: env.vus },
        { duration: env.duration, target: env.vus },
        { duration: env.ramp, target: 0 },
      ],
      gracefulRampDown: '20s',
      exec: 'lifecycle',
    },
  },
  thresholds: {
    checks: ['rate>0.99'],
    http_req_failed: ['rate<0.01'],
    lc_business_errors: ['rate<0.01'],
    http_req_duration: ['p(95)<3000', 'p(99)<6000'],
    'http_req_duration{endpoint:first_admin_login}': ['p(95)<2000'],
    'http_req_duration{endpoint:client_user_register}': ['p(95)<2500'],
  },
  summaryTrendStats: ['avg', 'min', 'med', 'p(90)', 'p(95)', 'p(99)', 'max'],
};

// Состояние конкретного VU: его первый админ и счётчик проектов.
let runtime = null;
let currentPassword = null;
let localIter = 0;

function randomId(length = 6) {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789';
  let value = '';
  for (let i = 0; i < length; i += 1) {
    value += alphabet[Math.floor(Math.random() * alphabet.length)];
  }
  return value;
}

function pick(list) {
  return list[Math.floor(Math.random() * list.length)];
}

function generatedPassword(prefix) {
  return [prefix, randomId(24), 'Aa1'].join('-');
}

function initialPassword(run, vu) {
  return ['Lt', run, vu, 'Aa1'].join('-');
}

function apiUrl(path) {
  return path.startsWith('http') ? path : `${BASE}${path}`;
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

function decodeJwt(token) {
  if (typeof token !== 'string') {
    return null;
  }
  const parts = token.split('.');
  if (parts.length !== 3) {
    return null;
  }
  function decodePart(part) {
    const bytes = new Uint8Array(encoding.b64decode(part, 'rawurl'));
    let result = '';
    for (let i = 0; i < bytes.length; i += 1) {
      result += String.fromCharCode(bytes[i]);
    }
    return JSON.parse(result);
  }
  try {
    return { header: decodePart(parts[0]), claims: decodePart(parts[1]) };
  } catch (e) {
    return null;
  }
}

function roleNames(principal) {
  if (!principal || !Array.isArray(principal.roles)) {
    return [];
  }
  return principal.roles.map((role) => (typeof role === 'string' ? role : role.name));
}

function hasRoles(principal, required) {
  const names = roleNames(principal);
  return required.every((role) => names.includes(role));
}

function responseJson(res) {
  try {
    return res.json();
  } catch (e) {
    return null;
  }
}

function rawRequest(label, method, path, opts = {}) {
  const headers = Object.assign({}, opts.headers || {});
  let body = opts.body;
  const expected = Array.isArray(opts.expect)
    ? opts.expect
    : [opts.expect === undefined ? 200 : opts.expect];

  if (opts.form !== undefined) {
    headers['Content-Type'] = 'application/x-www-form-urlencoded';
    body = opts.form;
  } else if (body !== undefined && body !== null) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(body);
  }
  if (opts.token) {
    headers.Authorization = `Bearer ${opts.token}`;
  }

  const res = http.request(method, apiUrl(path), body === undefined ? null : body, {
    headers,
    tags: { endpoint: label },
    responseCallback: http.expectedStatuses(...expected),
  });
  return { res, body: responseJson(res), expected };
}

// Запрос с проверкой статуса и, опционально, тела. Каждая операция добавляет
// ровно один sample в lc_business_errors.
function call(label, method, path, opts = {}, validate) {
  const result = rawRequest(label, method, path, opts);
  const statusOk = result.expected.includes(result.res.status);
  const bodyOk = validate ? Boolean(validate(result.res, result.body)) : true;
  const ok = statusOk && bodyOk;
  businessErrors.add(!ok);

  const assertions = {
    [`${label}: статус ${result.expected.join('/')}`]: () => statusOk,
  };
  if (validate) {
    assertions[`${label}: корректный ответ`] = () => bodyOk;
  }
  check(result.res, assertions, { endpoint: label });
  return { res: result.res, body: result.body, ok };
}

function validTokenPair(requiredRoles) {
  return (res, body) => {
    const decoded = decodeJwt(body && body.accessToken);
    const claims = decoded ? decoded.claims : null;
    return body !== null
      && typeof body.accessToken === 'string'
      && body.accessToken.length > 20
      && body.tokenType === 'Bearer'
      && typeof body.expiresIn === 'number'
      && body.expiresIn > 0
      && typeof body.refreshToken === 'string'
      && body.refreshToken.length === SECRET_LENGTH
      && claims !== null
      && typeof claims.sub === 'string'
      && UUID_RE.test(claims.sub)
      && Array.isArray(claims.roles)
      && requiredRoles.every((role) => claims.roles.includes(role))
      && header(res, 'Cache-Control') === 'no-store';
  };
}

function login(label, loginValue, password, requiredRoles) {
  const result = call(label, 'POST', '/v1/auth/login', {
    body: { login: loginValue, password },
    expect: 200,
  }, validTokenPair(requiredRoles));
  return result.ok ? result.body : null;
}

function refreshTokens(label, refreshToken) {
  const result = call(label, 'POST', '/v1/auth/refresh', {
    body: { refreshToken },
    expect: 200,
  }, (res, body) => {
    const ok = validTokenPair(['account'])(res, body);
    return ok && body.refreshToken !== refreshToken;
  });
  return result.ok ? result.body : null;
}

function logout(label, refreshToken) {
  return call(label, 'POST', '/v1/auth/logout', {
    body: { refreshToken },
    expect: 204,
  }).ok;
}

function changeOwnPassword(label, token, oldPassword, newPassword) {
  return call(label, 'POST', '/v1/auth/password', {
    token,
    body: { currentPassword: oldPassword, newPassword },
    expect: 204,
  }).ok;
}

function createRole(label, token, name) {
  const result = call(label, 'POST', '/v1/admin/roles', {
    token,
    body: { name, description: `Роль ${name} для нагрузочного теста` },
    expect: 201,
  }, (res, body) => body !== null
    && UUID_RE.test(body.id)
    && body.name === name
    && typeof body.createdAt === 'string');
  return result.ok ? result.body : null;
}

function createUser(label, token, loginValue, password, roles, expect = 201) {
  const result = call(label, 'POST', '/v1/admin/users', {
    token,
    body: { login: loginValue, password, roles },
    expect,
  }, (res, body) => expect !== 201 || (
    body !== null
    && UUID_RE.test(body.id)
    && body.login === loginValue
    && body.kind === 'USER'
    && body.status === 'ACTIVE'
    && hasRoles(body, ['account'].concat(roles))
    && typeof body.createdAt === 'string'
  ));
  if (result.ok && expect === 201) {
    usersCreated.add(1);
    return result.body;
  }
  return null;
}

function assignRole(label, token, principalId, role) {
  return call(label, 'PUT',
    `/v1/admin/principals/${principalId}/roles/${encodeURIComponent(role)}`, {
      token,
      expect: 204,
    }).ok;
}

function createClient(label, token, clientId) {
  const result = call(label, 'POST', '/v1/admin/clients', {
    token,
    body: { clientId, roles: [] },
    expect: 201,
  }, (res, body) => body !== null
    && UUID_RE.test(body.id)
    && body.clientId === clientId
    && body.kind === 'CLIENT'
    && body.status === 'ACTIVE'
    && typeof body.clientSecret === 'string'
    && body.clientSecret.length === SECRET_LENGTH
    && header(res, 'Cache-Control') === 'no-store');
  return result.ok ? result.body : null;
}

function addDelegation(label, token, manager, assignable) {
  return call(label, 'PUT',
    `/v1/admin/roles/${encodeURIComponent(manager)}/delegations/${encodeURIComponent(assignable)}`, {
      token,
      expect: 204,
    }).ok;
}

function addRoleRule(label, token, role, service, method, path) {
  const result = call(label, 'POST',
    `/v1/admin/roles/${encodeURIComponent(role)}/rules`, {
      token,
      body: { service, method, path },
      expect: 201,
    }, (res, body) => body !== null
      && UUID_RE.test(body.id)
      && body.service === service
      && body.method === method
      && body.path === path
      && body.system === false);
  if (result.ok) {
    rulesCreated.add(1);
    return result.body;
  }
  return null;
}

function addPublicRule(label, token, service, method, path) {
  const result = call(label, 'POST', '/v1/admin/rules/public', {
    token,
    body: { service, method, path },
    expect: 201,
  }, (res, body) => body !== null
    && UUID_RE.test(body.id)
    && body.service === service
    && body.method === method
    && body.path === path
    && body.system === false);
  if (result.ok) {
    rulesCreated.add(1);
    return result.body;
  }
  return null;
}

function deleteRoleRule(label, token, role, ruleId) {
  const ok = call(label, 'DELETE',
    `/v1/admin/roles/${encodeURIComponent(role)}/rules/${ruleId}`, {
      token,
      expect: 204,
    }).ok;
  if (ok) {
    rulesDeleted.add(1);
  }
  return ok;
}

function deletePublicRule(label, token, ruleId) {
  const ok = call(label, 'DELETE', `/v1/admin/rules/public/${ruleId}`, {
    token,
    expect: 204,
  }).ok;
  if (ok) {
    rulesDeleted.add(1);
  }
  return ok;
}

function basicHeader(clientId, clientSecret) {
  return `Basic ${encoding.b64encode(`${clientId}:${clientSecret}`, 'std')}`;
}

function clientToken(label, clientId, clientSecret, requiredRoles) {
  const result = call(label, 'POST', '/v1/auth/token', {
    headers: { Authorization: basicHeader(clientId, clientSecret) },
    form: 'grant_type=client_credentials',
    expect: 200,
  }, (res, body) => {
    const decoded = decodeJwt(body && body.access_token);
    const claims = decoded ? decoded.claims : null;
    return body !== null
      && typeof body.access_token === 'string'
      && body.access_token.length > 20
      && body.token_type === 'Bearer'
      && typeof body.expires_in === 'number'
      && body.expires_in > 0
      && !('refresh_token' in body)
      && claims !== null
      && UUID_RE.test(claims.sub)
      && Array.isArray(claims.roles)
      && requiredRoles.every((role) => claims.roles.includes(role))
      && header(res, 'Cache-Control') === 'no-store'
      && header(res, 'Pragma') === 'no-cache';
  });
  return result.ok ? result.body.access_token : null;
}

function invalidClientToken(label, clientId, clientSecret) {
  return call(label, 'POST', '/v1/auth/token', {
    headers: { Authorization: basicHeader(clientId, clientSecret) },
    form: 'grant_type=client_credentials',
    expect: 401,
  }, (res, body) => body !== null
    && body.error === 'invalid_client'
    && header(res, 'Cache-Control') === 'no-store').ok;
}

function rotateClientSecret(label, adminToken, principalId, clientId) {
  const result = call(label, 'POST', `/v1/admin/clients/${principalId}/secret`, {
    token: adminToken,
    expect: 200,
  }, (res, body) => body !== null
    && body.id === principalId
    && body.clientId === clientId
    && typeof body.clientSecret === 'string'
    && body.clientSecret.length === SECRET_LENGTH
    && header(res, 'Cache-Control') === 'no-store');
  if (result.ok) {
    secretRotations.add(1);
    return result.body.clientSecret;
  }
  return null;
}

// Регистрация пользователя клиентом через gateway. Сразу после создания
// правила gateway может отдавать 403, пока не обновит снимок правил, поэтому
// 403 ожидаем и повторяем до RULE_PROPAGATION_TIMEOUT.
function registerUserViaClient(label, token, loginValue, password, role) {
  const deadline = Date.now() + env.rulePropagationTimeout * 1000;
  let attempts = 0;
  let last = null;

  while (true) {
    attempts += 1;
    last = rawRequest(label, 'POST', '/v1/admin/users', {
      token,
      body: { login: loginValue, password, roles: [role] },
      expect: [201, 403],
    });
    if (last.res.status === 201 || last.res.status !== 403) {
      break;
    }
    if (Date.now() + env.rulePropagationPoll * 1000 > deadline) {
      break;
    }
    sleep(env.rulePropagationPoll);
  }

  if (attempts > 1) {
    propagationPolls.add(attempts - 1);
  }

  const ok = last.res.status === 201
    && last.body !== null
    && UUID_RE.test(last.body.id)
    && last.body.login === loginValue
    && last.body.kind === 'USER'
    && last.body.status === 'ACTIVE'
    && hasRoles(last.body, ['account', role])
    && typeof last.body.createdAt === 'string';

  businessErrors.add(!ok);
  check(last.res, {
    [`${label}: 201 после ожидания правила (попыток: ${attempts})`]: () => ok,
  }, { endpoint: label });

  if (ok) {
    usersCreated.add(1);
    return last.body;
  }
  return null;
}

function serviceName(project, kind, index) {
  return `svc-${project}-${kind}${index}`;
}

function rulePath(service, kind, index) {
  return `/api/${service}/${kind}/${index}-${randomId(6)}`;
}

export function setup() {
  if (!env.adminPassword) {
    throw new Error('setup: ADMIN_PASSWORD is required');
  }
  const run = randomId(5);
  const admin = login('setup_bootstrap_login', env.adminLogin, env.adminPassword, ['admin', 'account']);
  if (!admin) {
    throw new Error('setup: не удалось войти bootstrap-админом — проверьте ADMIN_LOGIN/ADMIN_PASSWORD');
  }

  // По одному «первому админу» на VU: в каждой итерации он меняет пароль,
  // поэтому параллельные VU не должны делить одну учётную запись.
  for (let vu = 1; vu <= env.vus; vu += 1) {
    const loginValue = `lta.${run}.${vu}`;
    const password = initialPassword(run, vu);
    createUser(`setup_create_admin_${vu}`, admin.accessToken, loginValue, password, ['admin']);
  }

  logout('setup_bootstrap_logout', admin.refreshToken);
  return { run, adminPrefix: `lta.${run}` };
}

export function lifecycle(data) {
  const cycleStarted = Date.now();
  cycles.add(1);

  if (!runtime) {
    runtime = data;
    currentPassword = initialPassword(data.run, __VU);
  }

  localIter += 1;
  const vu = __VU;
  // project = имя проекта в паттерне <project>.<role>; без точек.
  const project = `plc${runtime.run}${vu}i${localIter}`;
  const roleManager = `${project}.registrar`;
  const roleUser = `${project}.user`;
  const clientId = `${project}.client`;
  const adminLogin = `${project}.adm`;
  const admin2Password = generatedPassword('Adm');
  const userPassword = generatedPassword('Usr');
  const firstAdminLogin = `${runtime.adminPrefix}.${vu}`;
  const nextFirstAdminPassword = generatedPassword('Pw');

  // 1. Первый админ входит, меняет пароль и перелогинивается.
  const firstLogin = login('first_admin_login', firstAdminLogin, currentPassword, ['admin', 'account']);
  if (!firstLogin) {
    cycleDuration.add(Date.now() - cycleStarted);
    return;
  }
  let firstToken = firstLogin.accessToken;
  let firstRefresh = firstLogin.refreshToken;

  if (!changeOwnPassword('first_admin_change_password', firstToken,
    currentPassword, nextFirstAdminPassword)) {
    logout('first_admin_logout_failed_password', firstRefresh);
    cycleDuration.add(Date.now() - cycleStarted);
    return;
  }
  currentPassword = nextFirstAdminPassword;

  const firstRelogin = login('first_admin_relogin', firstAdminLogin, currentPassword, ['admin', 'account']);
  if (!firstRelogin) {
    cycleDuration.add(Date.now() - cycleStarted);
    return;
  }
  firstToken = firstRelogin.accessToken;
  firstRefresh = firstRelogin.refreshToken;

  // 2. Роли, клиент, назначение роли, правило на создание пользователя, делегация.
  const managerRole = createRole('create_role_registrar', firstToken, roleManager);
  const userRole = createRole('create_role_user', firstToken, roleUser);

  const client = createClient('create_client', firstToken, clientId);
  if (!client || !managerRole || !userRole) {
    logout('first_admin_logout_setup_failed', firstRefresh);
    cycleDuration.add(Date.now() - cycleStarted);
    return;
  }

  assignRole('assign_registrar_role_to_client', firstToken, client.id, roleManager);

  const managerRule = addRoleRule('add_registrar_create_user_rule', firstToken, roleManager,
    'keymaster', 'POST', '/api/keymaster/v1/admin/users');

  addDelegation('add_delegation_registrar_to_user', firstToken, roleManager, roleUser);

  const secondAdmin = createUser('create_second_admin', firstToken, adminLogin, admin2Password, ['admin']);

  // 3. Клиент получает токен и регистрирует нескольких пользователей через gateway.
  let clientAccessToken = clientToken('client_token_initial', clientId, client.clientSecret, [roleManager]);
  const registeredUsers = [];
  if (clientAccessToken) {
    for (let i = 1; i <= env.registerUsers; i += 1) {
      const loginValue = `${project}.u${i}`;
      const created = registerUserViaClient('client_user_register', clientAccessToken,
        loginValue, userPassword, roleUser);
      if (created) {
        registeredUsers.push({ id: created.id, login: loginValue, password: userPassword });
      }
    }
  }

  // 4. Первый админ обновляет токен и выходит.
  const refreshed = refreshTokens('first_admin_refresh', firstRefresh);
  if (refreshed) {
    firstRefresh = refreshed.refreshToken;
  }
  logout('first_admin_logout', firstRefresh);

  // 5. Второй админ входит, создаёт правила роли и публичные правила.
  if (!secondAdmin) {
    cycleDuration.add(Date.now() - cycleStarted);
    return;
  }
  const secondLogin = login('second_admin_login', adminLogin, admin2Password, ['admin', 'account']);
  if (!secondLogin) {
    cycleDuration.add(Date.now() - cycleStarted);
    return;
  }
  const secondToken = secondLogin.accessToken;

  const roleRules = [];
  for (let i = 0; i < env.randomRoleRules; i += 1) {
    const service = serviceName(project, 'r', i);
    const method = pick(METHODS);
    const path = rulePath(service, 'items', i);
    const rule = addRoleRule('second_admin_add_role_rule', secondToken,
      roleUser, service, method, path);
    if (rule) {
      roleRules.push({ id: rule.id, service, method, path });
    }
  }

  const publicRules = [];
  for (let i = 0; i < env.randomPublicRules; i += 1) {
    const service = serviceName(project, 'p', i);
    const method = pick(METHODS);
    const path = rulePath(service, 'public', i);
    const rule = addPublicRule('second_admin_add_public_rule', secondToken,
      service, method, path);
    if (rule) {
      publicRules.push({ id: rule.id, service, method, path });
    }
  }

  if (roleRules.length > 0) {
    const listedRoleRules = call('second_admin_list_role_rules', 'GET',
      `/v1/admin/roles/${encodeURIComponent(roleUser)}/rules`, {
        token: secondToken,
        expect: 200,
      }, (res, body) => body !== null && Array.isArray(body.content)
        && roleRules.every((rule) => body.content.some((item) => item.id === rule.id)));
    if (!listedRoleRules.ok) {
      // Ошибка уже учтена в lc_business_errors; продолжаем, чтобы завершить цикл.
    }

    const firstRule = roleRules[0];
    const docUrl = `${KM}/v1/rules?service=${encodeURIComponent(firstRule.service)}`;
    const doc = call('rules_document', 'GET', docUrl, { expect: 200 }, (res, body) => {
      const etag = header(res, 'ETag');
      const items = body && body.rules ? body.rules[roleUser] : null;
      return typeof etag === 'string'
        && etag.startsWith('"')
        && header(res, 'Cache-Control') === 'private, no-cache'
        && Array.isArray(items)
        && items.some((item) => item.method === firstRule.method && item.path === firstRule.path);
    });
    const etag = header(doc.res, 'ETag');
    if (doc.ok && etag) {
      call('rules_document_not_modified', 'GET', docUrl, {
        headers: { 'If-None-Match': etag },
        expect: 304,
      }, (res) => header(res, 'ETag') === etag);
    }
  }

  if (publicRules.length > 0) {
    const lastPublic = publicRules[publicRules.length - 1];
    call('second_admin_list_public_rules', 'GET',
      `/v1/admin/rules/public?service=${encodeURIComponent(lastPublic.service)}`, {
        token: secondToken,
        expect: 200,
      }, (res, body) => body !== null && Array.isArray(body.content)
        && body.content.some((item) => item.id === lastPublic.id
          && item.service === lastPublic.service
          && item.method === lastPublic.method
          && item.path === lastPublic.path));
  }

  // 6. Вероятностные действия: ротация секрета, disable/enable, неудачный вход.
  if (Math.random() < env.secretRotateRate) {
    const newSecret = rotateClientSecret('client_rotate_secret', secondToken, client.id, clientId);
    if (newSecret) {
      invalidClientToken('client_token_old_secret', clientId, client.clientSecret);
      const rotatedToken = clientToken('client_token_new_secret', clientId, newSecret, [roleManager]);
      if (rotatedToken) {
        clientAccessToken = rotatedToken;
        const extra = registerUserViaClient('client_extra_user_after_rotate', rotatedToken,
          `${project}.ur`, userPassword, roleUser);
        if (extra) {
          registeredUsers.push({ id: extra.id, login: `${project}.ur`, password: userPassword });
        }
      }
    }
  }

  if (registeredUsers.length > 0 && Math.random() < env.userToggleRate) {
    const target = pick(registeredUsers);
    call('second_admin_disable_user', 'POST',
      `/v1/admin/principals/${target.id}/disable`, { token: secondToken, expect: 204 });
    call('second_admin_enable_user', 'POST',
      `/v1/admin/principals/${target.id}/enable`, { token: secondToken, expect: 204 });
  }

  if (registeredUsers.length > 0 && Math.random() < env.failedLoginRate) {
    const target = pick(registeredUsers);
    call('registered_user_failed_login', 'POST', '/v1/auth/login', {
      body: { login: target.login, password: `${target.password}-wrong` },
      expect: 401,
    }, (res, body) => body !== null && body.error === 'INVALID_CREDENTIALS');
  }

  // 7. Чистка правил (по умолчанию всегда), затем выход второго админа.
  if (Math.random() < env.cleanupRate) {
    for (let i = roleRules.length - 1; i >= 0; i -= 1) {
      deleteRoleRule('cleanup_role_rule', secondToken, roleUser, roleRules[i].id);
    }
    for (let i = publicRules.length - 1; i >= 0; i -= 1) {
      deletePublicRule('cleanup_public_rule', secondToken, publicRules[i].id);
    }
    if (managerRule) {
      deleteRoleRule('cleanup_registrar_rule', secondToken, roleManager, managerRule.id);
    }
  }

  logout('second_admin_logout', secondLogin.refreshToken);
  cycleDuration.add(Date.now() - cycleStarted);
}
