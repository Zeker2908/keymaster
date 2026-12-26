package ru.zeker.keymaster.util;

import ru.zeker.keymaster.domain.Algorithm;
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
        details.put("service", rule.service().value());
        details.put("method", rule.method().value());
        details.put("path", rule.path().value());
        details.put("admin_path", adminPath);
        return details;
    }

    public static Map<String, Object> publicRule(RuleEndpoint rule, boolean broad) {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("service", rule.service().value());
        details.put("method", rule.method().value());
        details.put("path", rule.path().value());
        details.put("broad", broad);
        return details;
    }

    public static Map<String, Object> keyCreated(SigningKey key) {
        return keyCreated(key.getKid(), key.getAlg(), key.getTimeline());
    }

    public static Map<String, Object> keyCreated(String kid, Algorithm algorithm, KeyTimeline timeline) {
        return keyDetails(kid, algorithm, timeline);
    }

    public static Map<String, Object> keyRevoked(String kid, Algorithm algorithm, KeyTimeline timeline) {
        return keyDetails(kid, algorithm, timeline);
    }

    public static Map<String, Object> keyPromoted(String kid, Algorithm algorithm, KeyTimeline timeline) {
        return keyDetails(kid, algorithm, timeline);
    }

    public static Map<String, Object> keyReencrypted(
            String kid,
            int oldMasterKeyVersion,
            int newMasterKeyVersion
    ) {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("kid", kid);
        details.put("old_master_key_version", oldMasterKeyVersion);
        details.put("new_master_key_version", newMasterKeyVersion);
        return details;
    }

    public static Map<String, Object> keyRescheduled(
            String kid,
            Algorithm algorithm,
            KeyTimeline before,
            KeyTimeline after
    ) {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("kid", kid);
        details.put("alg", algorithm);
        putTimeline(details, "old_", before);
        putTimeline(details, "new_", after);
        return details;
    }

    private static void putTimeline(Map<String, Object> details, String prefix, KeyTimeline timeline) {
        details.put(prefix + "publish_at", timeline.publishAt());
        details.put(prefix + "activate_at", timeline.activateAt());
        details.put(prefix + "retire_at", timeline.retireAt());
        details.put(prefix + "remove_at", timeline.removeAt());
        details.put(prefix + "revoked_at", timeline.revokedAt());
    }

    private static Map<String, Object> keyDetails(String kid, Algorithm algorithm, KeyTimeline timeline) {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("kid", kid);
        details.put("alg", algorithm);
        putTimeline(details, "", timeline);
        return details;
    }
}
