package ru.zeker.keymaster.domain.rules;

import lombok.extern.slf4j.Slf4j;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyMasterException;

@Slf4j
public final class StoredRules {

    private StoredRules() {
    }

    public static RuleEndpoint endpoint(String service, String method, String path) {
        try {
            return RuleEndpoint.parse(service, method, path);
        } catch (RulePatternException e) {
            log.error("Stored rule is invalid: service={} method={} path={}: {}",
                    service, method, path, e.getMessage());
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
