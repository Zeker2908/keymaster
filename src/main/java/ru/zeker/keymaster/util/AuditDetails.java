package ru.zeker.keymaster.util;

import ru.zeker.keymaster.domain.entity.Role;
import ru.zeker.keymaster.domain.entity.SigningKey;
import ru.zeker.keymaster.domain.key.KeyTimeline;
import ru.zeker.keymaster.domain.rules.RuleEndpoint;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class AuditDetails {

    private AuditDetails() {
    }

    public static Map<String, Object> userCreated(String login, Collection<Role> roles) {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("login", login);
        details.put("roles", roles == null ? List.of() : roles.stream().map(Role::getName).toList());
        return details;
    }

    public static Map<String, Object> clientCreated(String clientId, Collection<Role> roles) {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("clientId", clientId);
        details.put("login", clientId);
        details.put("roles", roles == null ? List.of() : roles.stream().map(Role::getName).toList());
        return details;
    }

    public static Map<String, Object> clientSecretRotated(String clientId) {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("clientId", clientId);
        details.put("login", clientId);
        return details;
    }

    public static Map<String, Object> login(String login) {
        return Map.of("login", login);
    }

    public static Map<String, Object> role(Role role) {
        return Map.of("role", role.getName());
    }

    public static Map<String, Object> delegation(String managerRole, String assignableRole) {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("manager", managerRole);
        details.put("assignable", assignableRole);
        return details;
    }

    public static Map<String, Object> roleRule(String roleName, RuleEndpoint rule, boolean adminPath) {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("role", roleName);
        details.put("method", rule.method().value());
        details.put("path", rule.path().value());
        details.put("admin_path", adminPath);
        return details;
    }

    public static Map<String, Object> publicRule(RuleEndpoint rule, boolean broad) {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("method", rule.method().value());
        details.put("path", rule.path().value());
        details.put("broad", broad);
        return details;
    }

    public static Map<String, Object> keyCreated(SigningKey key) {
        KeyTimeline timeline = key.getTimeline();
        return Map.of(
                "kid", key.getKid(),
                "alg", key.getAlg(),
                "publish_at", timeline.publishAt(),
                "activate_at", timeline.activateAt()
        );
    }
}
