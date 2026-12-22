// Быстрый smoke: один пользователь, один полный цикл.
// Нужен, чтобы проверить стенд и сами скрипты перед нагрузкой.
import {
  login,
  refreshTokens,
  logout,
  listUsers,
  getUser,
  listRoleRules,
} from './common.js';

export const options = {
  vus: 1,
  iterations: 1,
  thresholds: {
    checks: ['rate>0.99'],
    http_req_failed: ['rate<0.01'],
    lt_business_errors: ['rate<0.01'],
  },
};

export default function () {
  const tokens = login();
  if (!tokens) {
    return;
  }

  const page = listUsers(tokens.accessToken, 0, 5);
  if (page && Array.isArray(page.content) && page.content.length > 0) {
    getUser(tokens.accessToken, page.content[0].id);
  }

  listRoleRules(tokens.accessToken, 'admin');

  const renewed = refreshTokens(tokens.refreshToken);
  logout(renewed ? renewed.refreshToken : tokens.refreshToken);
}
