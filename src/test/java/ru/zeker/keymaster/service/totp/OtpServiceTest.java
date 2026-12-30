package ru.zeker.keymaster.service.totp;

import com.bastiaanjansen.otp.TOTPGenerator;
import org.apache.commons.codec.binary.Base32;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.config.TotpConfig;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.OptionalLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class OtpServiceTest {

    // Public RFC 6238 Appendix B test vector (ASCII seed "12345678901234567890"), not a credential.
    private static final String RFC_SECRET = rfcSecret();
    private static final int SECRET_BYTES = 20;

    private OtpService otp;

    @BeforeEach
    void setUp() {
        otp = service("KeyMaster", 1);
    }

    @Test
    void matchesRfc6238Sha1VectorsForSixDigits() {
        assertEquals(OptionalLong.of(59 / 30), otp.matchStep(RFC_SECRET, "287082", Instant.ofEpochSecond(59)));
        assertEquals(OptionalLong.of(1111111109L / 30),
                otp.matchStep(RFC_SECRET, "081804", Instant.ofEpochSecond(1111111109L)));
        assertEquals(OptionalLong.of(1111111111L / 30),
                otp.matchStep(RFC_SECRET, "050471", Instant.ofEpochSecond(1111111111L)));
        assertEquals(OptionalLong.of(1234567890L / 30),
                otp.matchStep(RFC_SECRET, "005924", Instant.ofEpochSecond(1234567890L)));
        assertEquals(OptionalLong.of(2000000000L / 30),
                otp.matchStep(RFC_SECRET, "279037", Instant.ofEpochSecond(2000000000L)));
        assertEquals(OptionalLong.of(20000000000L / 30),
                otp.matchStep(RFC_SECRET, "353130", Instant.ofEpochSecond(20000000000L)));
    }

    @Test
    void acceptsAdjacentStepsWithinWindowAndRejectsOutside() {
        Instant now = Instant.parse("2026-01-01T00:00:15Z");
        long currentStep = now.getEpochSecond() / 30;
        TOTPGenerator generator = new TOTPGenerator.Builder(RFC_SECRET).build();

        String previous = generator.at((currentStep - 1) * 30);
        String next = generator.at((currentStep + 1) * 30);
        String outside = generator.at((currentStep - 2) * 30);

        assertEquals(OptionalLong.of(currentStep - 1), otp.matchStep(RFC_SECRET, previous, now));
        assertEquals(OptionalLong.of(currentStep + 1), otp.matchStep(RFC_SECRET, next, now));
        assertTrue(otp.matchStep(RFC_SECRET, outside, now).isEmpty());
    }

    @Test
    void rejectsMalformedCodesWithoutTouchingGenerator() {
        Instant now = Instant.parse("2026-01-01T00:00:15Z");
        assertTrue(otp.matchStep(RFC_SECRET, null, now).isEmpty());
        assertTrue(otp.matchStep(RFC_SECRET, "12345", now).isEmpty());
        assertTrue(otp.matchStep(RFC_SECRET, "1234567", now).isEmpty());
        assertTrue(otp.matchStep(RFC_SECRET, "12a456", now).isEmpty());
        assertTrue(otp.matchStep(RFC_SECRET, " 12345", now).isEmpty());
    }

    @Test
    void formatCheckAcceptsOnlySixAsciiDigits() {
        assertTrue(OtpService.isTotpFormat("000000"));
        assertTrue(OtpService.isTotpFormat("987654"));
        assertFalse(OtpService.isTotpFormat("12345"));
        assertFalse(OtpService.isTotpFormat("1234567"));
        assertFalse(OtpService.isTotpFormat("12 456"));
        assertFalse(OtpService.isTotpFormat("١٢٣٤٥٦"));
        assertFalse(OtpService.isTotpFormat(null));
    }

    @Test
    void generatedSecretIsTwentyRandomBase32Bytes() {
        String first = otp.generateSecret();
        String second = otp.generateSecret();

        byte[] decoded = new Base32().decode(first);
        assertEquals(SECRET_BYTES, decoded.length);
        assertEquals(32, first.length());
        assertFalse(first.equals(second));
        assertTrue(first.matches("[A-Z2-7]{32}"));
    }

    @Test
    void otpauthUriContainsIssuerAccountSecretAndFixedParameters() {
        String uri = otp.otpauthUri(RFC_SECRET, "alice@example.test");

        assertTrue(uri.startsWith("otpauth://totp/"), uri);
        assertTrue(uri.contains("secret=" + RFC_SECRET), uri);
        assertTrue(uri.contains("issuer=KeyMaster"), uri);
        assertTrue(uri.contains("algorithm=SHA1"), uri);
        assertTrue(uri.contains("digits=6"), uri);
        assertTrue(uri.contains("period=30"), uri);
        assertTrue(uri.contains("alice"), uri);
    }

    private static String rfcSecret() {
        byte[] seed = new byte[20];
        for (int i = 0; i < seed.length; i++) {
            seed[i] = (byte) ('0' + (i + 1) % 10);
        }
        return new Base32().encodeAsString(seed);
    }

    private static OtpService service(String issuer, int windowSteps) {
        TotpConfig config = mock(TotpConfig.class);
        when(config.issuer()).thenReturn(issuer);
        when(config.windowSteps()).thenReturn(windowSteps);
        return new OtpService(new SecureRandom(), config);
    }
}
