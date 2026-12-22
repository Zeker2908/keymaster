// Реалистичный сценарий: админ открывает панель, листает пользователей,
// смотрит карточки/правила, изредка создаёт пользователя и назначает роль,
// в конце — выход. Логин/refresh/logout идут через gateway, как у живого клиента.
import {
  env,
  login,
  failedLogin,
  refreshTokens,
  logout,
  listUsers,
  getUser,
  createUser,
  assignRole,
  listRoleRules,
  listPublicRules,
  ensureRole,
  ensureUsers,
  think,
  pick,
  uniqueLogin,
} from './common.js';

export const options = {
  scenarios: {
    user_sessions: {
      executor: 'ramping-vus',
      startVUs: 0,
      stages: [
        { duration: env.ramp, target: env.vus },
        { duration: env.duration, target: env.vus },
        { duration: env.ramp, target: 0 },
      ],
      gracefulRampDown: '10s',
      exec: 'userSession',
    },
  },
  thresholds: {
    checks: ['rate>0.99'],
    http_req_failed: ['rate<0.01'],
    http_req_duration: ['p(95)<800', 'p(99)<2000'],
    'http_req_duration{endpoint:login}': ['p(95)<1500'],
    login_duration: ['p(95)<1500'],
    lt_business_errors: ['rate<0.01'],
  },
  summaryTrendStats: ['avg', 'min', 'med', 'p(90)', 'p(95)', 'p(99)', 'max'],
};

export function setup() {
  const tokens = login();
  if (!tokens) {
    throw new Error('setup: не удалось залогиниться админом — проверьте ADMIN_LOGIN/ADMIN_PASSWORD');
  }

  ensureRole(tokens.accessToken, env.role);
  ensureUsers(tokens.accessToken, env.seedUsers);

  // Реальные данные стенда + засеянные пользователи — источник id для карточек.
  const page = listUsers(tokens.accessToken, 0, 100);
  const ids = page && Array.isArray(page.content) ? page.content.map((u) => u.id) : [];

  logout(tokens.refreshToken);

  return { userIds: ids };
}

export function userSession(data) {
  // 1. Вход в панель.
  const tokens = login();
  if (!tokens) {
    think();
    return;
  }

  let accessToken = tokens.accessToken;
  let refreshToken = tokens.refreshToken;

  think();

  // 2. Список пользователей.
  const page = listUsers(accessToken, 0, 20);
  think();

  // 3. Просмотр случайной карточки пользователя.
  const fromPage = page && Array.isArray(page.content) ? page.content : [];
  const candidates = fromPage.map((u) => u.id).concat(Array.isArray(data.userIds) ? data.userIds : []);
  const userId = pick(candidates);
  if (userId) {
    getUser(accessToken, userId);
    think();
  }

  // 4. Иногда смотрит правила роли и публичные правила.
  if (Math.random() < env.roleRulesRate) {
    listRoleRules(accessToken, env.role);
    think();
  }
  if (Math.random() < env.publicRulesRate) {
    listPublicRules(accessToken);
    think();
  }

  // 5. Раз в ~10 сессий обновляет токен (ротация refresh).
  if (Math.random() < env.refreshRate) {
    const renewed = refreshTokens(refreshToken);
    if (renewed) {
      accessToken = renewed.accessToken;
      refreshToken = renewed.refreshToken;
    }
    think();
  }

  // 6. Редко — создание пользователя и назначение роли.
  if (Math.random() < env.createUserRate) {
    const created = createUser(accessToken, uniqueLogin(env.userPrefix));
    if (created) {
      if (Math.random() < 0.5) {
        assignRole(accessToken, created.id, env.role);
      }
      think();
    }
  }

  // 7. Иногда кто-то ошибается паролем.
  if (Math.random() < env.failedLoginRate) {
    failedLogin();
    think();
  }

  // 8. Выход.
  logout(refreshToken);
}
