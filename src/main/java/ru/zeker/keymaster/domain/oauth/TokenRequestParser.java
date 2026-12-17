package ru.zeker.keymaster.domain.oauth;

import jakarta.ws.rs.core.MediaType;
import org.apache.commons.lang3.StringUtils;
import ru.zeker.keymaster.exception.OAuth2ErrorCode;
import ru.zeker.keymaster.exception.OAuth2Exception;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Разбирает запрос token endpoint по RFC 6749: form-urlencoded параметры и
 * аутентификацию клиента только через HTTP Basic (client_secret_basic).
 */
public final class TokenRequestParser {

    public static final String CLIENT_CREDENTIALS = "client_credentials";
    private static final String GRANT_TYPE = "grant_type";
    private static final String CLIENT_ID = "client_id";
    private static final String CLIENT_SECRET = "client_secret";

    private TokenRequestParser() {
    }

    public static TokenRequest parse(String contentType, List<String> authorizationHeaders, String body) {
        requireFormContentType(contentType);

        Map<String, String> parameters = parseForm(body);

        String grantType = parameters.get(GRANT_TYPE);
        if (StringUtils.isBlank(grantType)) {
            throw invalidRequest();
        }
        if (!CLIENT_CREDENTIALS.equals(grantType)) {
            throw new OAuth2Exception(OAuth2ErrorCode.UNSUPPORTED_GRANT_TYPE);
        }

        if (parameters.containsKey(CLIENT_ID) || parameters.containsKey(CLIENT_SECRET)) {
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

    private static void requireFormContentType(String contentType) {
        if (StringUtils.isBlank(contentType)) {
            throw invalidRequest();
        }

        String mediaType = contentType.split(";", 2)[0].trim().toLowerCase(Locale.ROOT);
        if (!MediaType.APPLICATION_FORM_URLENCODED.equals(mediaType)) {
            throw invalidRequest();
        }
    }

    private static Map<String, String> parseForm(String body) {
        Map<String, String> parameters = new LinkedHashMap<>();

        if (StringUtils.isEmpty(body)) {
            return parameters;
        }

        for (String pair : body.split("&", -1)) {
            if (pair.isEmpty()) {
                continue;
            }

            int separator = pair.indexOf('=');
            String rawName = separator >= 0 ? pair.substring(0, separator) : pair;
            String rawValue = separator >= 0 ? pair.substring(separator + 1) : StringUtils.EMPTY;

            String name = decode(rawName);
            String value = decode(rawValue);

            if (name.isEmpty()) {
                throw invalidRequest();
            }

            if (parameters.containsKey(name)) {
                throw invalidRequest();
            }

            parameters.put(name, value);
        }

        return parameters;
    }

    private static String decode(String raw) {
        try {
            return URLDecoder.decode(raw, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            throw invalidRequest();
        }
    }

    private static OAuth2Exception invalidRequest() {
        return new OAuth2Exception(OAuth2ErrorCode.INVALID_REQUEST);
    }

    private static OAuth2Exception invalidClient() {
        return new OAuth2Exception(OAuth2ErrorCode.INVALID_CLIENT);
    }
}
