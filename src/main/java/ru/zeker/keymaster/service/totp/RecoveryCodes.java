package ru.zeker.keymaster.service.totp;

import org.apache.commons.codec.binary.Base32;
import ru.zeker.keymaster.util.Secrets;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

public final class RecoveryCodes {

    private static final int CODE_BYTES = 10;
    private static final int CANONICAL_LENGTH = 16;

    private RecoveryCodes() {
    }

    public static List<String> generate(int count, SecureRandom random) {
        List<String> codes = new ArrayList<>(count);
        Base32 base32 = new Base32();
        byte[] raw = new byte[CODE_BYTES];
        try {
            for (int i = 0; i < count; i++) {
                random.nextBytes(raw);
                String canonical = base32.encodeAsString(raw);
                codes.add(format(canonical));
                Secrets.wipe(raw);
            }
        } finally {
            Secrets.wipe(raw);
        }
        return List.copyOf(codes);
    }

    public static String canonicalize(String raw) {
        if (raw == null) {
            return null;
        }
        String trimmed = raw.trim().toUpperCase(Locale.ROOT);
        if (trimmed.isEmpty() || trimmed.length() > 32) {
            return null;
        }
        StringBuilder canonical = new StringBuilder(CANONICAL_LENGTH);
        for (int i = 0; i < trimmed.length(); i++) {
            char ch = trimmed.charAt(i);
            if (ch == '-' || Character.isWhitespace(ch)) {
                continue;
            }
            if (!isBase32Char(ch)) {
                return null;
            }
            canonical.append(ch);
            if (canonical.length() > CANONICAL_LENGTH) {
                return null;
            }
        }
        return canonical.length() == CANONICAL_LENGTH ? canonical.toString() : null;
    }

    public static byte[] hash(String canonical) {
        return Secrets.sha256(canonical.getBytes(StandardCharsets.US_ASCII));
    }

    private static String format(String canonical) {
        return canonical.substring(0, 4) + "-"
                + canonical.substring(4, 8) + "-"
                + canonical.substring(8, 12) + "-"
                + canonical.substring(12, 16);
    }

    private static boolean isBase32Char(char ch) {
        return (ch >= 'A' && ch <= 'Z') || (ch >= '2' && ch <= '7');
    }
}
