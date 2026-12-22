package ru.zeker.keymaster.util;

import org.apache.commons.lang3.StringUtils;

import java.util.HexFormat;

public final class EntityTag {

    private static final String WEAK_PREFIX = "W/";
    private static final int BYTES = 16;

    private EntityTag() {
    }

    public static String of(byte[] body) {
        byte[] digest = Secrets.sha256(body);
        return "\"" + HexFormat.of().formatHex(digest, 0, BYTES) + "\"";
    }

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
