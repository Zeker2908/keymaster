package ru.zeker.keymaster.service.totp;

import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.util.HashSet;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RecoveryCodesTest {

    private static final String FORMAT = "[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}";

    @Test
    void generatesRequestedNumberOfUniqueFormattedCodes() {
        List<String> codes = RecoveryCodes.generate(10, new SecureRandom());

        assertEquals(10, codes.size());
        assertEquals(10, new HashSet<>(codes).size());
        for (String code : codes) {
            assertTrue(code.matches(FORMAT), code);
            String canonical = RecoveryCodes.canonicalize(code);
            assertEquals(16, canonical.length());
        }
    }

    @Test
    void canonicalizesCaseDashesAndWhitespace() {
        assertEquals("ABCDEFGH23456723", RecoveryCodes.canonicalize("abcd-efgh-2345-6723"));
        assertEquals("ABCDEFGH23456723", RecoveryCodes.canonicalize("  AB CD-EF GH 23 45 67 23 "));
        assertEquals("ABCDEFGH23456723", RecoveryCodes.canonicalize("ABCDEFGH23456723"));
    }

    @Test
    void rejectsInvalidRecoveryCodeFormats() {
        assertNull(RecoveryCodes.canonicalize(null));
        assertNull(RecoveryCodes.canonicalize(""));
        assertNull(RecoveryCodes.canonicalize("   "));
        assertNull(RecoveryCodes.canonicalize("ABCD-EFGH-2345-678")); // 15 chars
        assertNull(RecoveryCodes.canonicalize("ABCD-EFGH-2345-6723A")); // 17 chars
        assertNull(RecoveryCodes.canonicalize("ABCD-EFGH-2345-6780")); // 0 not base32
        assertNull(RecoveryCodes.canonicalize("ABCD-EFGH-2345-6781")); // 1 not base32
        assertNull(RecoveryCodes.canonicalize("ABCD-EFGH-2345-6788")); // 8 not base32
        assertNull(RecoveryCodes.canonicalize("ABCD-EFGH-2345-6723!"));
        assertNull(RecoveryCodes.canonicalize("A".repeat(33)));
    }

    @Test
    void hashesCanonicalValueAsSha256() {
        byte[] hash = RecoveryCodes.hash("ABCDEFGH23456723");
        byte[] repeated = RecoveryCodes.hash("ABCDEFGH23456723");

        assertEquals(32, hash.length);
        assertArrayEquals(repeated, hash);
        assertArrayEquals(
                ru.zeker.keymaster.util.Secrets.sha256("ABCDEFGH23456723".getBytes(java.nio.charset.StandardCharsets.US_ASCII)),
                hash
        );
    }
}
