package ru.zeker.keymaster.util;

import org.apache.commons.lang3.StringUtils;
import ru.zeker.keymaster.domain.Consts;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/**
 * Сильные ETag для отдаваемых документов и разбор {@code If-None-Match}.
 *
 * <p>ETag считается от байт тела, а не от счётчика версий: любое изменение
 * данных меняет валидатор, даже если запись прошла мимо приложения —
 * миграция, ручной SQL, восстановление из бэкапа. Счётчик версий обновляется
 * только там, где о нём помнит код, и потому не может быть источником
 * валидатора контракта «изменился документ — изменился ETag».</p>
 *
 * <p>Документ должен сериализоваться детерминированно, иначе один и тот же
 * набор правил даст разные ETag и клиент будет скачивать тело каждый раз.</p>
 */
public final class EntityTag {

    private static final String WEAK_PREFIX = "W/";
    private static final int BYTES = 16;

    private EntityTag() {
    }

    /**
     * Сильный ETag для тела: 128 бит SHA-256 в hex, в кавычках, как требует
     * <a href="https://www.rfc-editor.org/rfc/rfc9110#section-8.8.3">RFC 9110</a>.
     */
    public static String of(byte[] body) {
        try {
            byte[] digest = MessageDigest.getInstance(Consts.SHA_256).digest(body);
            return "\"" + HexFormat.of().formatHex(digest, 0, BYTES) + "\"";
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(Consts.SHA_256 + " is not available", e);
        }
    }

    /**
     * Сравнение ETag с заголовком {@code If-None-Match}.
     *
     * <p>Заголовок — это список валидаторов через запятую либо {@code *};
     * сравнение слабое, то есть {@code W/"..."} совпадает с {@code "..."}:
     * наш ETag описывает содержимое модели, а не байтовую идентичность ответа.</p>
     */
    public static boolean matches(String etag, String ifNoneMatch) {
        if (etag == null || StringUtils.isBlank(ifNoneMatch)) {
            return false;
        }

        String strongEtag = strong(etag);

        for (String candidate : ifNoneMatch.split(",")) {
            String value = strong(candidate.trim());

            if (value.equals("*") || value.equals(strongEtag)) {
                return true;
            }
        }

        return false;
    }

    private static String strong(String value) {
        return value.startsWith(WEAK_PREFIX) ? value.substring(WEAK_PREFIX.length()) : value;
    }
}
