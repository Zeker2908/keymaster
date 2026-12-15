package ru.zeker.keymaster.domain.oauth;

import ru.zeker.keymaster.domain.Consts;
import ru.zeker.keymaster.exception.OAuth2ErrorCode;
import ru.zeker.keymaster.exception.OAuth2Exception;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;

public final class BasicAuthParser {

    private static final String PREFIX = "Basic ";

    private BasicAuthParser() {
    }

    public static ClientCredentials parse(String authorization) {
        if (authorization == null || authorization.length() <= PREFIX.length()
                || !authorization.regionMatches(true, 0, PREFIX, 0, PREFIX.length())) {
            throw invalidClient();
        }

        String encoded = authorization.substring(PREFIX.length()).trim();

        String decoded;
        try {
            decoded = new String(Consts.BASE64_DECODER.decode(encoded), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            throw invalidClient();
        }

        int colon = decoded.indexOf(':');
        if (colon <= 0) {
            throw invalidClient();
        }

        try {
            String clientId = URLDecoder.decode(decoded.substring(0, colon), StandardCharsets.UTF_8);
            String clientSecret = URLDecoder.decode(decoded.substring(colon + 1), StandardCharsets.UTF_8);
            return new ClientCredentials(clientId, clientSecret);
        } catch (IllegalArgumentException e) {
            throw invalidClient();
        }
    }

    private static OAuth2Exception invalidClient() {
        return new OAuth2Exception(OAuth2ErrorCode.INVALID_CLIENT);
    }
}
