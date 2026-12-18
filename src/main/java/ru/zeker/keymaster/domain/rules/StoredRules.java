package ru.zeker.keymaster.domain.rules;

import lombok.extern.slf4j.Slf4j;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyMasterException;

/**
 * Разбор правил, прочитанных из БД: повреждённое сохранённое правило
 * означает недоступность набора правил целиком.
 */
@Slf4j
public final class StoredRules {

    private StoredRules() {
    }

    public static RuleEndpoint endpoint(String method, String path) {
        try {
            return RuleEndpoint.parse(method, path);
        } catch (RulePatternException e) {
            log.error("Stored rule is invalid: method={} path={}: {}", method, path, e.getMessage());
            throw unavailable();
        }
    }

    public static PathPattern path(String path) {
        try {
            return PathPattern.parse(path);
        } catch (RulePatternException e) {
            log.error("Stored rule path is invalid: {}: {}", path, e.getMessage());
            throw unavailable();
        }
    }

    private static KeyMasterException unavailable() {
        return new KeyMasterException(ErrorCode.RULES_UNAVAILABLE);
    }
}
