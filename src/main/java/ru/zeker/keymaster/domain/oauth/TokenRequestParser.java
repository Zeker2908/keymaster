package ru.zeker.keymaster.domain.oauth;

import org.apache.commons.lang3.StringUtils;
import ru.zeker.keymaster.exception.OAuth2ErrorCode;
import ru.zeker.keymaster.exception.OAuth2Exception;

import java.util.List;

/**
 * Проверяет параметры token endpoint по RFC 6749 и аутентификацию клиента
 * только через HTTP Basic (client_secret_basic).
 */
public final class TokenRequestParser {

    public static final String CLIENT_CREDENTIALS = "client_credentials";

    private TokenRequestParser() {
    }

    public static TokenRequest parse(
            List<String> authorizationHeaders,
            List<String> grantTypes,
            List<String> clientIds,
            List<String> clientSecrets
    ) {
        String grantType = singleValue(grantTypes);
        if (StringUtils.isBlank(grantType)) {
            throw invalidRequest();
        }
        if (!CLIENT_CREDENTIALS.equals(grantType)) {
            throw new OAuth2Exception(OAuth2ErrorCode.UNSUPPORTED_GRANT_TYPE);
        }

        if (present(clientIds) || present(clientSecrets)) {
            throw invalidRequest();
        }

        if (authorizationHeaders != null && authorizationHeaders.size() > 1) {
            throw invalidRequest();
        }

        if (authorizationHeaders == null || authorizationHeaders.isEmpty()) {
            throw invalidClient();
        }

        ClientCredentials credentials = BasicAuthParser.parse(authorizationHeaders.getFirst());

        if (StringUtils.isBlank(credentials.clientId()) || StringUtils.isBlank(credentials.clientSecret())) {
            throw invalidClient();
        }

        return new TokenRequest(credentials);
    }

    private static String singleValue(List<String> values) {
        if (values == null || values.isEmpty()) {
            return null;
        }
        if (values.size() > 1) {
            throw invalidRequest();
        }
        return values.getFirst();
    }

    private static boolean present(List<String> values) {
        return values != null && !values.isEmpty();
    }

    private static OAuth2Exception invalidRequest() {
        return new OAuth2Exception(OAuth2ErrorCode.INVALID_REQUEST);
    }

    private static OAuth2Exception invalidClient() {
        return new OAuth2Exception(OAuth2ErrorCode.INVALID_CLIENT);
    }
}
