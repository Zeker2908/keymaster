package ru.zeker.keymaster.service.totp;

import com.bastiaanjansen.otp.TOTPGenerator;
import jakarta.enterprise.context.ApplicationScoped;
import org.apache.commons.codec.binary.Base32;
import ru.zeker.keymaster.config.TotpConfig;
import ru.zeker.keymaster.util.Secrets;

import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.OptionalLong;

@ApplicationScoped
public class OtpService {

    private static final int PERIOD_SECONDS = 30;
    private static final int SECRET_BYTES = 20;

    private final SecureRandom random;
    private final String issuer;
    private final int windowSteps;

    public OtpService(SecureRandom random, TotpConfig config) {
        this.random = random;
        this.issuer = config.issuer();
        this.windowSteps = config.windowSteps();
    }

    public String generateSecret() {
        byte[] raw = new byte[SECRET_BYTES];
        random.nextBytes(raw);
        try {
            return new Base32().encodeAsString(raw);
        } finally {
            Secrets.wipe(raw);
        }
    }

    public String otpauthUri(String secret, String account) {
        try {
            URI uri = new TOTPGenerator.Builder(secret)
                    .build()
                    .getURI(issuer, account);
            return uri.toString();
        } catch (URISyntaxException e) {
            throw new IllegalStateException("TOTP URI could not be built", e);
        }
    }

    public OptionalLong matchStep(String secret, String code, Instant now) {
        if (!isTotpFormat(code)) {
            return OptionalLong.empty();
        }

        TOTPGenerator generator = new TOTPGenerator.Builder(secret).build();
        long currentStep = now.getEpochSecond() / PERIOD_SECONDS;
        byte[] provided = code.getBytes(StandardCharsets.US_ASCII);

        for (int delta = -windowSteps; delta <= windowSteps; delta++) {
            long step = currentStep + delta;
            if (step <= 0) {
                continue;
            }
            String candidate = generator.at(step * PERIOD_SECONDS);
            if (Secrets.constantTimeEquals(provided, candidate.getBytes(StandardCharsets.US_ASCII))) {
                return OptionalLong.of(step);
            }
        }
        return OptionalLong.empty();
    }

    public static boolean isTotpFormat(String code) {
        if (code == null || code.length() != 6) {
            return false;
        }
        for (int i = 0; i < code.length(); i++) {
            char ch = code.charAt(i);
            if (ch < '0' || ch > '9') {
                return false;
            }
        }
        return true;
    }
}
