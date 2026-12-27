package ru.zeker.keymaster.service;

import org.apache.commons.lang3.StringUtils;
import ru.zeker.keymaster.domain.Patterns;
import ru.zeker.keymaster.util.Secrets;

import java.util.Locale;
import java.util.regex.Pattern;

public final class LoginNormalizer {

    public static final int MAX_LENGTH = Patterns.LOGIN_MAX_LENGTH;

    private static final Pattern LOGIN = Pattern.compile(Patterns.LOGIN);

    private LoginNormalizer() {
    }

    public static String normalize(String raw) {
        if (StringUtils.isBlank(raw)) {
            return null;
        }

        String normalized = Secrets.normalize(raw).toLowerCase(Locale.ROOT).trim();

        if (normalized.length() > MAX_LENGTH || !LOGIN.matcher(normalized).matches()) {
            return null;
        }

        return normalized;
    }
}
