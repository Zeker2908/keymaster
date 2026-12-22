// Общие настройки и HTTP-клиент для нагрузочных тестов keymaster.
// Трафик идёт через gateway (единственная точка входа) — так же, как у реальных клиентов.
import http from 'k6/http';
import { check, sleep } from 'k6';
import { Trend, Counter, Rate } from 'k6/metrics';

const trimSlash = (url) => url.replace(/\/+$/, '');

function generatedPassword() {
  return ['Lt', Math.random().toString(36).slice(2), Date.now().toString(36), 'Aa1'].join('-');
}

export const env = {
  baseUrl: trimSlash(__ENV.BASE_URL || 'http://localhost:8080'),
  login: __ENV.ADMIN_LOGIN || 'admin',
  password: __ENV.ADMIN_PASSWORD || '',

  vus: Number(__ENV.VUS || 10),
  duration: __ENV.DURATION || '2m',
  ramp: __ENV.RAMP || '20s',

  seedUsers: Number(__ENV.SEED_USERS || 20),
  thinkMin: Number(__ENV.THINK_MIN || 1),
  thinkMax: Number(__ENV.THINK_MAX || 3),

  role: __ENV.ROLE || 'loadtest',
  userPrefix: __ENV.USER_PREFIX || 'lt',
  userPassword: __ENV.USER_PASSWORD || generatedPassword(),

  // Доли шагов в сессии (0..1), чтобы можно было перекосить профиль нагрузки.
  refreshRate: Number(__ENV.REFRESH_RATE || 0.10),
  createUserRate: Number(__ENV.CREATE_USER_RATE || 0.02),
  failedLoginRate: Number(__ENV.FAILED_LOGIN_RATE || 0.03),
  roleRulesRate: Number(__ENV.ROLE_RULES_RATE || 0.25),
  publicRulesRate: Number(__ENV.PUBLIC_RULES_RATE || 0.15),
};

if (!env.password) {
  throw new Error('ADMIN_PASSWORD is required');
}

export const PATH = {
  login: '/api/keymaster/v1/auth/login',
  refresh: '/api/keymaster/v1/auth/refresh',
  logout: '/api/keymaster/v1/auth/logout',
  // Создание и сброс пароля — /admin/users (UserRegistrationResource, AdminResource).
  users: '/api/keymaster/v1/admin/users',
  // Чтение и назначение ролей — только /admin/principals (AdminResource).
  principals: '/api/keymaster/v1/admin/principals',
  roles: '/api/keymaster/v1/admin/roles',
  publicRules: '/api/keymaster/v1/admin/rules/public',
};

export const loginDuration = new Trend('login_duration', true);
export const usersCreated = new Counter('lt_users_created');
export const businessErrors = new Rate('lt_business_errors');

export function randomInt(min, max) {
  return Math.floor(Math.random() * (max - min + 1)) + min;
}

export function think() {
  sleep(randomInt(env.thinkMin, env.thinkMax));
}

function params(token, endpoint, extra) {
  const headers = { 'Content-Type': 'application/json' };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  return Object.assign({ headers, tags: { endpoint } }, extra || {});
}

function parse(res) {
  try {
    return res.json();
  } catch (e) {
    return null;
  }
}

function recordOk(ok) {
  businessErrors.add(!ok);
  return ok;
}

export function login(loginValue, passwordValue) {
  const res = http.post(
    `${env.baseUrl}${PATH.login}`,
    JSON.stringify({ login: loginValue || env.login, password: passwordValue || env.password }),
    params(null, 'login'),
  );
  loginDuration.add(res.timings.duration);
  const body = res.status === 200 ? parse(res) : null;
  const ok = check(res, {
    'login: 200 и пара токенов': () => body !== null && !!body.accessToken && !!body.refreshToken,
  }, { endpoint: 'login' });
  return recordOk(ok) ? body : null;
}

export function failedLogin() {
  const res = http.post(
    `${env.baseUrl}${PATH.login}`,
    JSON.stringify({ login: env.login, password: `${env.password}-wrong` }),
    params(null, 'login_failed', { responseCallback: http.expectedStatuses(401) }),
  );
  const ok = check(res, {
    'login: 401 на неверный пароль': (r) => r.status === 401,
  }, { endpoint: 'login_failed' });
  recordOk(ok);
}

// Возвращает новую пару токенов или null (тогда дальше в сессии refresh-токен уже невалиден).
export function refreshTokens(refreshToken) {
  const res = http.post(
    `${env.baseUrl}${PATH.refresh}`,
    JSON.stringify({ refreshToken }),
    params(null, 'refresh'),
  );
  const body = res.status === 200 ? parse(res) : null;
  const ok = check(res, {
    'refresh: 200 и новые токены': () => body !== null && !!body.accessToken && !!body.refreshToken,
  }, { endpoint: 'refresh' });
  return recordOk(ok) ? body : null;
}

export function logout(refreshToken) {
  const res = http.post(
    `${env.baseUrl}${PATH.logout}`,
    JSON.stringify({ refreshToken }),
    params(null, 'logout'),
  );
  recordOk(check(res, { 'logout: 204': (r) => r.status === 204 }, { endpoint: 'logout' }));
}

export function listUsers(token, page = 0, size = 20) {
  const res = http.get(
    `${env.baseUrl}${PATH.principals}?page=${page}&size=${size}`,
    params(token, 'users_list'),
  );
  const body = res.status === 200 ? parse(res) : null;
  recordOk(check(res, {
    'users list: 200': () => body !== null && Array.isArray(body.content),
  }, { endpoint: 'users_list' }));
  return body;
}

export function getUser(token, id) {
  const res = http.get(`${env.baseUrl}${PATH.principals}/${id}`, params(token, 'user_get'));
  recordOk(check(res, { 'user get: 200': (r) => r.status === 200 }, { endpoint: 'user_get' }));
  return res.status === 200 ? parse(res) : null;
}

export function createUser(token, loginValue, password) {
  const res = http.post(
    `${env.baseUrl}${PATH.users}`,
    JSON.stringify({ login: loginValue, password: password || env.userPassword, roles: [] }),
    params(token, 'user_create'),
  );
  const body = res.status === 201 ? parse(res) : null;
  const ok = recordOk(check(res, { 'user create: 201': () => body !== null }, { endpoint: 'user_create' }));
  if (ok) {
    usersCreated.add(1);
  }
  return ok ? body : null;
}

export function assignRole(token, userId, role) {
  const res = http.put(
    `${env.baseUrl}${PATH.principals}/${userId}/roles/${role}`,
    null,
    params(token, 'role_assign'),
  );
  recordOk(check(res, { 'role assign: 204': (r) => r.status === 204 }, { endpoint: 'role_assign' }));
  return res.status === 204;
}

export function listRoleRules(token, role) {
  const res = http.get(
    `${env.baseUrl}${PATH.roles}/${role}/rules`,
    params(token, 'role_rules'),
  );
  recordOk(check(res, { 'role rules: 200': (r) => r.status === 200 }, { endpoint: 'role_rules' }));
}

export function listPublicRules(token) {
  const res = http.get(`${env.baseUrl}${PATH.publicRules}`, params(token, 'public_rules'));
  recordOk(check(res, { 'public rules: 200': (r) => r.status === 200 }, { endpoint: 'public_rules' }));
}

export function uniqueLogin(prefix) {
  const suffix = Math.random().toString(36).slice(2, 8);
  return `${prefix}.${suffix}`;
}

// Проверки для setup: 409 значит «уже создано ранее», это не ошибка.
export function ensureRole(token, role) {
  const res = http.post(
    `${env.baseUrl}${PATH.roles}`,
    JSON.stringify({ name: role, description: 'Роль для нагрузочного теста' }),
    params(token, 'setup_role', { responseCallback: http.expectedStatuses(201, 409) }),
  );
  check(res, { 'setup: роль есть или создана (201/409)': (r) => r.status === 201 || r.status === 409 });
  return res.status === 201 || res.status === 409;
}

export function ensureUsers(token, count) {
  const ids = [];
  for (let i = 0; i < count; i += 1) {
    const loginValue = `${env.userPrefix}.seed.${i}`;
    const res = http.post(
      `${env.baseUrl}${PATH.users}`,
      JSON.stringify({ login: loginValue, password: env.userPassword, roles: [] }),
      params(token, 'setup_user', { responseCallback: http.expectedStatuses(201, 409) }),
    );
    check(res, {
      [`setup: пользователь ${loginValue} есть или создан`]: (r) => r.status === 201 || r.status === 409,
    });
    if (res.status === 201) {
      const body = parse(res);
      if (body && body.id) {
        ids.push(body.id);
      }
    }
  }
  return ids;
}

export function pick(list) {
  return list && list.length > 0 ? list[Math.floor(Math.random() * list.length)] : null;
}
