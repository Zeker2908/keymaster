package ru.zeker.keymaster.service;

import io.quarkus.hibernate.reactive.panache.Panache;
import io.quarkus.runtime.StartupEvent;
import io.quarkus.vertx.VertxContextSupport;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import ru.zeker.keymaster.config.RulesConfig;
import ru.zeker.keymaster.domain.AuditAction;
import ru.zeker.keymaster.domain.Consts;
import ru.zeker.keymaster.domain.context.Actor;
import ru.zeker.keymaster.domain.entity.PublicRule;
import ru.zeker.keymaster.domain.entity.Role;
import ru.zeker.keymaster.domain.entity.RoleRule;
import ru.zeker.keymaster.domain.rules.PathPattern;
import ru.zeker.keymaster.domain.rules.RoleRules;
import ru.zeker.keymaster.domain.rules.RuleEndpoint;
import ru.zeker.keymaster.domain.rules.RuleMethod;
import ru.zeker.keymaster.domain.rules.RulePatternException;
import ru.zeker.keymaster.domain.rules.RuleSet;
import ru.zeker.keymaster.domain.rules.RuleViolation;
import ru.zeker.keymaster.domain.rules.RulesValidator;
import ru.zeker.keymaster.dto.request.NewRuleRequest;
import ru.zeker.keymaster.dto.response.GatewayRule;
import ru.zeker.keymaster.dto.response.RuleResponse;
import ru.zeker.keymaster.dto.response.RulesDocument;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyMasterException;
import ru.zeker.keymaster.exception.dto.ErrorDetail;
import ru.zeker.keymaster.repository.PublicRuleRepository;
import ru.zeker.keymaster.repository.RoleRepository;
import ru.zeker.keymaster.repository.RoleRuleRepository;
import ru.zeker.keymaster.repository.RulesStateRepository;
import ru.zeker.keymaster.util.AuditDetails;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Slf4j
@ApplicationScoped
@RequiredArgsConstructor
public class RuleService {

    private static final String ROLE_RULE_TARGET = "roleRule";
    private static final String PUBLIC_RULE_TARGET = "publicRule";

    private final RoleRepository roles;
    private final RoleRuleRepository roleRules;
    private final PublicRuleRepository publicRules;
    private final RulesStateRepository rulesState;
    private final AuditService audits;
    private final RulesConfig config;

    public Uni<List<RuleResponse>> listRoleRules(String roleName) {
        return Panache.withSession(() -> roles.findByName(roleName)
                .onItem().ifNull().failWith(() -> new KeyMasterException(ErrorCode.ROLE_NOT_FOUND))
                .chain(role -> roleRules.findByRoleId(role.getId()))
                .map(rules -> rules.stream().map(RuleService::toResponse).toList()));
    }

    public Uni<List<RuleResponse>> listPublicRules() {
        return Panache.withSession(() -> publicRules.findAllOrdered()
                .map(rules -> rules.stream().map(RuleService::toResponse).toList()));
    }

    public Uni<RuleResponse> addRoleRule(Actor actor, String roleName, NewRuleRequest request) {
        RuleEndpoint endpoint = parseInput(request);

        return Panache.withTransaction(() -> lockState()
                .chain(() -> roles.findByName(roleName))
                .onItem().ifNull().failWith(() -> new KeyMasterException(ErrorCode.ROLE_NOT_FOUND))
                .chain(role -> {
                    if (isProtectedRole(role)) {
                        return fail(ErrorCode.ROLE_PROTECTED);
                    }

                    return loadRuleSet()
                            .chain(current -> {
                                ensureWritable(withRoleRule(current, roleName, endpoint));
                                return persistRoleRule(actor, role, roleName, endpoint);
                            });
                }));
    }

    public Uni<Void> deleteRoleRule(Actor actor, String roleName, UUID ruleId) {
        return Panache.withTransaction(() -> lockState()
                        .chain(() -> roles.findByName(roleName))
                        .onItem().ifNull().failWith(() -> new KeyMasterException(ErrorCode.ROLE_NOT_FOUND))
                        .chain(role -> {
                            if (isProtectedRole(role)) {
                                return fail(ErrorCode.ROLE_PROTECTED);
                            }

                            return roleRules.findByIdAndRoleId(ruleId, role.getId())
                                    .onItem().ifNull().failWith(() -> new KeyMasterException(ErrorCode.RULE_NOT_FOUND))
                                    .chain(rule -> {
                                        if (rule.isSystem()) {
                                            return fail(ErrorCode.RULE_PROTECTED);
                                        }

                                        RuleEndpoint endpoint = storedEndpoint(rule.getMethod(), rule.getPath());
                                        return loadRuleSet()
                                                .chain(current -> {
                                                    ensureWritable(withoutRoleRule(current, roleName, endpoint));
                                                    return roleRules.removeByIdAndRoleId(ruleId, role.getId())
                                                            .chain(deleted -> deleted == 0
                                                                    ? fail(ErrorCode.RULE_NOT_FOUND)
                                                                    : bumpVersion())
                                                            .chain(_ -> audits.record(actor,
                                                                    AuditAction.ROLE_RULE_REMOVED,
                                                                    ROLE_RULE_TARGET,
                                                                    ruleId.toString(),
                                                                    AuditDetails.roleRule(roleName, endpoint,
                                                                            isOnAdminPath(endpoint))));
                                                });
                                    });
                        }))
                .replaceWithVoid();
    }

    public Uni<RuleResponse> addPublicRule(Actor actor, NewRuleRequest request) {
        RuleEndpoint endpoint = parseInput(request);

        return Panache.withTransaction(() -> lockState()
                .chain(this::loadRuleSet)
                .chain(current -> {
                    ensureWritable(withPublicRule(current, endpoint));
                    return persistPublicRule(actor, endpoint);
                }));
    }

    public Uni<Void> deletePublicRule(Actor actor, UUID ruleId) {
        return Panache.withTransaction(() -> lockState()
                        .chain(() -> publicRules.findById(ruleId))
                        .onItem().ifNull().failWith(() -> new KeyMasterException(ErrorCode.RULE_NOT_FOUND))
                        .chain(rule -> {
                            if (rule.isSystem()) {
                                return fail(ErrorCode.RULE_PROTECTED);
                            }

                            RuleEndpoint endpoint = storedEndpoint(rule.getMethod(), rule.getPath());
                            return loadRuleSet()
                                    .chain(current -> {
                                        ensureWritable(withoutPublicRule(current, endpoint));
                                        return publicRules.removeById(ruleId)
                                                .chain(deleted -> deleted == 0
                                                        ? fail(ErrorCode.RULE_NOT_FOUND)
                                                        : bumpVersion())
                                                .chain(_ -> audits.record(actor,
                                                        AuditAction.PUBLIC_RULE_REMOVED,
                                                        PUBLIC_RULE_TARGET,
                                                        ruleId.toString(),
                                                        AuditDetails.publicRule(endpoint, isBroad(endpoint))));
                                    });
                        }))
                .replaceWithVoid();
    }

    /**
     * Согласованный снимок для GET /rules. Валидация обязательна: гейтвей
     * отвергает весь набор при любой ошибке, поэтому не отдаём заведомо
     * нерабочий документ.
     */
    public Uni<RulesSnapshot> snapshot() {
        return Panache.withSession(() -> rulesState.snapshot()
                .map(this::toLoadedRules)
                .invoke(loaded -> ensureReadable(loaded.rules()))
                .map(loaded -> new RulesSnapshot(toDocument(loaded.rules()), loaded.version())));
    }

    void warnBroadPublicRulesAtStartup(@Observes StartupEvent event) throws Throwable {
        try {
            List<PublicRule> stored = VertxContextSupport.subscribeAndAwait(
                    () -> Panache.withSession(publicRules::findAllOrdered)
                            .ifNoItem()
                            .after(Consts.SECONDS_30)
                            .fail());

            stored.stream()
                    .map(rule -> storedEndpoint(rule.getMethod(), rule.getPath()))
                    .filter(RuleService::isBroad)
                    .forEach(rule -> log.warn("Broad public rule is configured: {} {}",
                            rule.method().value(), rule.path().value()));
        } catch (Exception e) {
            log.warn("Could not check broad public rules at startup: {}", e.toString());
        }
    }

    private Uni<RuleResponse> persistRoleRule(
            Actor actor,
            Role role,
            String roleName,
            RuleEndpoint endpoint
    ) {
        RoleRule rule = new RoleRule();
        rule.setRole(role);
        rule.setMethod(endpoint.method().value());
        rule.setPath(endpoint.path().value());
        rule.setSystem(false);

        boolean adminPath = isOnAdminPath(endpoint);
        if (adminPath) {
            log.warn("Role '{}' is granted admin-path rule {} {}", roleName,
                    endpoint.method().value(), endpoint.path().value());
        }

        return roleRules.create(rule)
                .chain(created -> bumpVersion().replaceWith(created))
                .chain(created -> audits.record(actor,
                                AuditAction.ROLE_RULE_ADDED,
                                ROLE_RULE_TARGET,
                                created.getId().toString(),
                                AuditDetails.roleRule(roleName, endpoint, adminPath))
                        .replaceWith(toResponse(created)))
                .invoke(created -> log.info("Rule {} {} added to role '{}'",
                        created.method(), created.path(), roleName));
    }

    private Uni<RuleResponse> persistPublicRule(Actor actor, RuleEndpoint endpoint) {
        PublicRule rule = new PublicRule();
        rule.setMethod(endpoint.method().value());
        rule.setPath(endpoint.path().value());
        rule.setSystem(false);

        boolean broad = isBroad(endpoint);
        if (broad) {
            log.warn("Broad public rule is being added: {} {}",
                    endpoint.method().value(), endpoint.path().value());
        }

        return publicRules.create(rule)
                .chain(created -> bumpVersion().replaceWith(created))
                .chain(created -> audits.record(actor,
                                AuditAction.PUBLIC_RULE_ADDED,
                                PUBLIC_RULE_TARGET,
                                created.getId().toString(),
                                AuditDetails.publicRule(endpoint, broad))
                        .replaceWith(toResponse(created)))
                .invoke(created -> log.info("Public rule {} {} added",
                        created.method(), created.path()));
    }

    private Uni<Void> lockState() {
        return rulesState.lock()
                .onItem().ifNull().failWith(() -> new KeyMasterException(ErrorCode.RULES_UNAVAILABLE))
                .replaceWithVoid();
    }

    private Uni<Long> bumpVersion() {
        return rulesState.bumpVersion()
                .onItem().ifNull().failWith(() -> new KeyMasterException(ErrorCode.RULES_UNAVAILABLE));
    }

    private Uni<RuleSet> loadRuleSet() {
        return roleRules.findAllForRules()
                .chain(roleRows -> publicRules.findAllOrdered()
                        .map(publicRows -> toRuleSet(roleRows, publicRows)));
    }

    private RuleSet toRuleSet(List<RoleRule> roleRows, List<PublicRule> publicRows) {
        Map<String, List<RuleEndpoint>> byRole = new LinkedHashMap<>();
        for (RoleRule row : roleRows) {
            byRole.computeIfAbsent(row.getRole().getName(), ignored -> new ArrayList<>())
                    .add(storedEndpoint(row.getMethod(), row.getPath()));
        }

        List<RoleRules> roleRules = byRole.entrySet().stream()
                .map(entry -> new RoleRules(entry.getKey(), entry.getValue()))
                .toList();

        List<RuleEndpoint> publicEndpoints = publicRows.stream()
                .map(row -> storedEndpoint(row.getMethod(), row.getPath()))
                .toList();

        return new RuleSet(roleRules, publicEndpoints);
    }

    private LoadedRules toLoadedRules(List<Object[]> rows) {
        if (rows.isEmpty()) {
            log.error("Rules state row is missing");
            throw new KeyMasterException(ErrorCode.RULES_UNAVAILABLE);
        }

        long version = ((Number) rows.getFirst()[0]).longValue();
        Map<String, List<RuleEndpoint>> byRole = new LinkedHashMap<>();
        List<RuleEndpoint> publicEndpoints = new ArrayList<>();

        for (Object[] row : rows) {
            String kind = (String) row[1];
            if (kind == null) {
                continue;
            }

            RuleEndpoint endpoint = storedEndpoint((String) row[3], (String) row[4]);
            if ("role".equals(kind)) {
                byRole.computeIfAbsent((String) row[2], ignored -> new ArrayList<>()).add(endpoint);
            } else if ("public".equals(kind)) {
                publicEndpoints.add(endpoint);
            } else {
                log.error("Unknown rule row kind '{}' in rules snapshot", kind);
                throw new KeyMasterException(ErrorCode.RULES_UNAVAILABLE);
            }
        }

        List<RoleRules> roleRules = byRole.entrySet().stream()
                .map(entry -> new RoleRules(entry.getKey(), entry.getValue()))
                .toList();

        return new LoadedRules(new RuleSet(roleRules, publicEndpoints), version);
    }

    private static RulesDocument toDocument(RuleSet ruleSet) {
        Map<String, List<GatewayRule>> roles = new LinkedHashMap<>();
        for (RoleRules role : ruleSet.roles()) {
            roles.put(role.role(), role.rules().stream()
                    .map(RuleService::toGatewayRule)
                    .toList());
        }

        List<GatewayRule> publicRules = ruleSet.publicRules().stream()
                .map(RuleService::toGatewayRule)
                .toList();

        return new RulesDocument(publicRules, roles);
    }

    private static GatewayRule toGatewayRule(RuleEndpoint endpoint) {
        return new GatewayRule(endpoint.method().value(), endpoint.path().value());
    }

    private RuleEndpoint parseInput(NewRuleRequest request) {
        if (request == null) {
            throw invalidRule(new ErrorDetail("request", "request body is required"));
        }

        List<ErrorDetail> details = new ArrayList<>();
        RuleMethod method = null;
        PathPattern path = null;

        try {
            method = RuleMethod.parse(request.method());
        } catch (RulePatternException e) {
            details.add(new ErrorDetail("method", e.reason()));
        }

        try {
            path = PathPattern.parse(request.path());
        } catch (RulePatternException e) {
            details.add(new ErrorDetail("path", e.reason()));
        }

        if (path != null && path.length() > config.maxPathLength()) {
            details.add(new ErrorDetail("path",
                    "must not exceed " + config.maxPathLength() + " characters"));
        }

        if (!details.isEmpty()) {
            throw new KeyMasterException(ErrorCode.INVALID_RULE, "Invalid rule", details);
        }

        return new RuleEndpoint(method, path);
    }

    private RuleEndpoint storedEndpoint(String method, String path) {
        try {
            return RuleEndpoint.parse(method, path);
        } catch (RulePatternException e) {
            log.error("Stored rule is invalid: {}", e.getMessage());
            throw new KeyMasterException(ErrorCode.RULES_UNAVAILABLE);
        }
    }

    private void ensureWritable(RuleSet ruleSet) {
        List<RuleViolation> violations = RulesValidator.validate(
                ruleSet, config.limits(), config.policy());
        if (violations.isEmpty()) {
            return;
        }

        RuleViolation duplicate = first(violations, RuleViolation.Code.DUPLICATE_RULE);
        if (duplicate != null) {
            throw new KeyMasterException(ErrorCode.RULE_ALREADY_EXISTS, duplicate.message());
        }

        RuleViolation protectedPath = first(violations, RuleViolation.Code.PUBLIC_PROTECTED_PATH);
        if (protectedPath != null) {
            throw new KeyMasterException(ErrorCode.RULE_PROTECTED, protectedPath.message());
        }

        List<ErrorDetail> details = violations.stream()
                .map(violation -> new ErrorDetail(violation.location(), violation.message()))
                .toList();

        log.warn("Rule set validation failed: {}", details);
        throw new KeyMasterException(ErrorCode.INVALID_RULE, "Rule set is invalid", details);
    }

    private void ensureReadable(RuleSet ruleSet) {
        List<RuleViolation> violations = RulesValidator.validate(
                ruleSet, config.limits(), config.policy());
        if (!violations.isEmpty()) {
            log.error("Stored rule set is invalid: {}", violations);
            throw new KeyMasterException(ErrorCode.RULES_UNAVAILABLE);
        }
    }

    private static RuleViolation first(List<RuleViolation> violations, RuleViolation.Code code) {
        return violations.stream()
                .filter(violation -> violation.code() == code)
                .findFirst()
                .orElse(null);
    }

    private static RuleSet withRoleRule(RuleSet ruleSet, String roleName, RuleEndpoint endpoint) {
        List<RoleRules> roles = new ArrayList<>(ruleSet.roles().size() + 1);
        boolean replaced = false;

        for (RoleRules role : ruleSet.roles()) {
            if (!role.role().equals(roleName)) {
                roles.add(role);
                continue;
            }

            List<RuleEndpoint> updated = new ArrayList<>(role.rules());
            updated.add(endpoint);
            roles.add(new RoleRules(roleName, updated));
            replaced = true;
        }

        if (!replaced) {
            roles.add(new RoleRules(roleName, List.of(endpoint)));
        }

        return new RuleSet(roles, ruleSet.publicRules());
    }

    private static RuleSet withoutRoleRule(RuleSet ruleSet, String roleName, RuleEndpoint endpoint) {
        List<RoleRules> roles = new ArrayList<>(ruleSet.roles().size());

        for (RoleRules role : ruleSet.roles()) {
            if (!role.role().equals(roleName)) {
                roles.add(role);
                continue;
            }

            List<RuleEndpoint> remaining = role.rules().stream()
                    .filter(rule -> !sameEndpoint(rule, endpoint))
                    .toList();
            if (!remaining.isEmpty()) {
                roles.add(new RoleRules(roleName, remaining));
            }
        }

        return new RuleSet(roles, ruleSet.publicRules());
    }

    private static RuleSet withPublicRule(RuleSet ruleSet, RuleEndpoint endpoint) {
        List<RuleEndpoint> publicRules = new ArrayList<>(ruleSet.publicRules());
        publicRules.add(endpoint);
        return new RuleSet(ruleSet.roles(), publicRules);
    }

    private static RuleSet withoutPublicRule(RuleSet ruleSet, RuleEndpoint endpoint) {
        List<RuleEndpoint> publicRules = ruleSet.publicRules().stream()
                .filter(rule -> !sameEndpoint(rule, endpoint))
                .toList();
        return new RuleSet(ruleSet.roles(), publicRules);
    }

    private static boolean sameEndpoint(RuleEndpoint left, RuleEndpoint right) {
        return left.method().value().equals(right.method().value())
                && left.path().value().equals(right.path().value());
    }

    private boolean isOnAdminPath(RuleEndpoint endpoint) {
        return config.policy().protectedAdminPrefixes().stream()
                .anyMatch(prefix -> endpoint.path().canMatchUnder(prefix));
    }

    private static boolean isBroad(RuleEndpoint endpoint) {
        return endpoint.method().isAny() || endpoint.path().value().contains("**");
    }

    private static boolean isProtectedRole(Role role) {
        return Role.ADMIN_ROLE.equals(role.getName()) || Role.ACCOUNT_ROLE.equals(role.getName());
    }

    private static KeyMasterException invalidRule(ErrorDetail detail) {
        return new KeyMasterException(ErrorCode.INVALID_RULE, "Invalid rule", List.of(detail));
    }

    private static <T> Uni<T> fail(ErrorCode code) {
        return Uni.createFrom().failure(new KeyMasterException(code));
    }

    private static RuleResponse toResponse(RoleRule rule) {
        return new RuleResponse(rule.getId(), rule.getMethod(), rule.getPath(), rule.isSystem());
    }

    private static RuleResponse toResponse(PublicRule rule) {
        return new RuleResponse(rule.getId(), rule.getMethod(), rule.getPath(), rule.isSystem());
    }

    private record LoadedRules(RuleSet rules, long version) {
    }
}
