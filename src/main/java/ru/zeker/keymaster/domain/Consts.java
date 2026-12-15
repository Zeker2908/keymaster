package ru.zeker.keymaster.domain;

import java.time.Duration;
import java.util.Base64;

public final class Consts {

    public static final Base64.Encoder BASE64_URL_ENCODER = Base64.getUrlEncoder().withoutPadding();
    public static final Base64.Decoder BASE64_URL_DECODER = Base64.getUrlDecoder();
    public static final String SHA_256 = "SHA-256";
    public static final String NO_STORE = "no-store";
    /**
     * Для документов, которые клиент хранит и обязан переспросить перед
     * использованием. В отличие от {@link #NO_STORE} разрешает условный GET
     * через {@code If-None-Match}: 304 возможен только если хранить ответ можно.
     */
    public static final String REVALIDATE = "private, no-cache";
    public static final Duration SECONDS_30 = Duration.ofSeconds(30);

    private Consts() {
    }
}
