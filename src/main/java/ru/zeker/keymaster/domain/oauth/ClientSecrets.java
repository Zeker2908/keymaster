package ru.zeker.keymaster.domain.oauth;

import ru.zeker.keymaster.domain.Consts;
import ru.zeker.keymaster.domain.Patterns;
import ru.zeker.keymaster.util.Secrets;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.regex.Pattern;

/**
 * Генерация, хэширование и проверка секретов API-клиентов.
 *
 * <p>Класс чистый: не использует CDI, БД и не хранит состояние секретов.
 * Наружу показывается только сгенерированный секрет, в БД лежит его SHA-256.</p>
 */
public final class ClientSecrets {

    private static final int SECRET_BYTES = 32;
    private static final Pattern SECRET_FORMAT = Pattern.compile(Patterns.REFRESH_TOKEN);
    private static final Pattern HASH_FORMAT = Pattern.compile("^[0-9a-f]{64}$");

    private ClientSecrets() {
    }

    public static String generate(SecureRandom random) {
        byte[] raw = new byte[SECRET_BYTES];
        random.nextBytes(raw);
        try {
            return Consts.BASE64_URL_ENCODER.encodeToString(raw);
        } finally {
            Secrets.wipe(raw);
        }
    }

    public static String hash(String secret) {
        if (secret == null) {
            throw new IllegalArgumentException("Client secret must not be null");
        }
        return Secrets.sha256Hex(secret.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Проверяет секрет по сохранённому SHA-256 хэшу за постоянное время.
     *
     * <p>Формат секрета проверяется до вычисления хэша: заведомо некорректная
     * строка не попадает в хэширование. Порядок аргументов (хэш, секрет) и
     * обратный (секрет, хэш) распознаётся по формату.</p>
     */
    public static boolean verify(String expectedHash, String rawSecret) {
        String hash;
        String secret;

        if (isHash(expectedHash) && !isHash(rawSecret)) {
            hash = expectedHash;
            secret = rawSecret;
        } else if (isHash(rawSecret) && !isHash(expectedHash)) {
            secret = expectedHash;
            hash = rawSecret;
        } else {
            hash = expectedHash;
            secret = rawSecret;
        }

        if (!isValidFormat(secret) || !isHash(hash)) {
            return false;
        }

        byte[] actual = hash(secret).getBytes(StandardCharsets.US_ASCII);
        byte[] expected = hash.getBytes(StandardCharsets.US_ASCII);
        try {
            return Secrets.constantTimeEquals(actual, expected);
        } finally {
            Secrets.wipe(actual);
            Secrets.wipe(expected);
        }
    }

    public static boolean isValidFormat(String secret) {
        return secret != null && SECRET_FORMAT.matcher(secret).matches();
    }

    private static boolean isHash(String value) {
        return value != null && HASH_FORMAT.matcher(value).matches();
    }
}
