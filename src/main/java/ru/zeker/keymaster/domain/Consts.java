package ru.zeker.keymaster.domain;

import java.time.Duration;
import java.util.Base64;

public final class Consts {

    public static final Base64.Encoder BASE64_URL_ENCODER = Base64.getUrlEncoder().withoutPadding();
    public static final Base64.Decoder BASE64_DECODER = Base64.getDecoder();
    public static final String SHA_256 = "SHA-256";
    public static final String NO_STORE = "no-store";
    public static final String REVALIDATE = "private, no-cache";
    public static final String HEADER_REQUEST_ID = "X-Request-Id";
    public static final String HEADER_USER_ID = "X-User-Id";
    public static final String HEADER_USER_ROLES = "X-User-Roles";
    public static final String HEADER_FORWARDED_FOR = "X-Forwarded-For";
    public static final Duration SECONDS_30 = Duration.ofSeconds(30);

    private Consts() {
    }
}
