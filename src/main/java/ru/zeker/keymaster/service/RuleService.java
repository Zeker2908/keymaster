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
import ru.zeker.keymaster.domain.rules.RuleRow;
import ru.zeker.keymaster.domain.rules.RuleSet;
import ru.zeker.keymaster.domain.rules.RuleViolation;
import ru.zeker.keymaster.domain.rules.RulesValidator;
import ru.zeker.keymaster.dto.request.NewRuleRequest;
import ru.zeker.keymaster.dto.response.RuleResponse;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyMasterException;
import ru.zeker.keymaster.exception.dto.ErrorDetail;
import ru.zeker.keymaster.mapper.RuleMapper;
import ru.zeker.keymaster.repository.PublicRuleRepository;
import ru.zeker.keymaster.repository.RoleDelegationRepository;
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

    private final RuleMapper mapper;
    private final RoleRepository roles;
    private final RoleRuleRepository roleRules;
    private final RoleDelegationRepository delegations;
    private final PublicRuleRepository publicRules;
    private final RulesStateRepository rulesState;
    private final AuditService audits;
    private final RulesConfig config;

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

    public Uni<List<RuleResponse>> listRoleRules(String roleName) {
        return Panache.withSession(() -> roles.findByName(roleName)
                .onItem().ifNull().failWith(() -> new KeyMasterException(ErrorCode.ROLE_NOT_FOUND))
                .chain(role -> roleRules.findByRoleId(role.getId()))
                .map(rules -> rules.stream().map(mapper::toResponse).toList()));
    }

    public Uni<List<RuleResponse>> listPublicRules() {
        return Panache.withSession(() -> publicRules.findAllOrdered()
                .map(rules -> rules.stream().map(mapper::toResponse).toList()));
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
                                ensureWritable(current.addRoleRule(roleName, endpoint));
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
                                                    ensureWritable(current.removeRoleRule(roleName, endpoint));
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
                    ensureWritable(current.addPublicRule(endpoint));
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
                                        ensureWritable(current.removePublicRule(endpoint));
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

    public Uni<RulesSnapshot> snapshot() {
        return Panache.withSession(() -> rulesState.snapshot()
                .map(this::toLoadedRules)
                .invoke(loaded -> ensureReadable(loaded.rules()))
                .map(loaded -> new RulesSnapshot(
                        mapper.toDocument(loaded.rules().roles(), loaded.rules().publicRules()),
                        loaded.version()
                )));
    }

    private Uni<RuleResponse> persistRoleRule(Actor actor, Role role, String roleName, RuleEndpoint endpoint) {
        RoleRule rule = mapper.toEntity(role, endpoint);

        boolean adminPath = isOnAdminPath(endpoint);
        if (adminPath) {
            log.warn("Role '{}' is granted admin-path rule {} {}",
                    roleName, endpoint.method().value(), endpoint.path().value());
        }

        return warnIfAdminRuleOnDelegatedRole(role, endpoint, adminPath)
                .chain(() -> roleRules.create(rule))
                .chain(created -> bumpVersion().replaceWith(created))
                .chain(created -> audits.record(actor,
                                AuditAction.ROLE_RULE_ADDED,
                                ROLE_RULE_TARGET,
                                created.getId().toString(),
                                AuditDetails.roleRule(roleName, endpoint, adminPath))
                        .replaceWith(mapper.toResponse(created)))
                .invoke(created -> log.info("Rule {} {} added to role '{}'",
                        created.method(), created.path(), roleName));
    }

    private Uni<Void> warnIfAdminRuleOnDelegatedRole(Role role, RuleEndpoint endpoint, boolean adminPath) {
        if (!adminPath) {
            return Uni.createFrom().voidItem();
        }

        return delegations.findManagerRoleNamesByAssignableRoleId(role.getId())
                .invoke(managers -> {
                    if (!managers.isEmpty()) {
                        log.warn("Role '{}' is assignable by {} and receives admin-path rule {} {}",
                                role.getName(), String.join(", ", managers),
                                endpoint.method().value(), endpoint.path().value());
                    }
                })
                .replaceWithVoid();
    }

    private Uni<RuleResponse> persistPublicRule(Actor actor, RuleEndpoint endpoint) {
        PublicRule rule = mapper.toEntity(endpoint);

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
                        .replaceWith(mapper.toResponse(created)))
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

    private static RuleSet toRuleSet(
            Map<String, List<RuleEndpoint>> byRole,
            List<RuleEndpoint> publicEndpoints
    ) {
        List<RoleRules> roles = byRole.entrySet().stream()
                .map(entry -> new RoleRules(entry.getKey(), entry.getValue()))
                .toList();

        return new RuleSet(roles, publicEndpoints);
    }

    private RuleSet toRuleSet(List<RoleRule> roleRows, List<PublicRule> publicRows) {
        Map<String, List<RuleEndpoint>> byRole = new LinkedHashMap<>();

        for (RoleRule row : roleRows) {
            byRole.computeIfAbsent(row.getRole().getName(), ignored -> new ArrayList<>())
                    .add(storedEndpoint(row.getMethod(), row.getPath()));
        }

        List<RuleEndpoint> publicEndpoints = publicRows.stream()
                .map(row -> storedEndpoint(row.getMethod(), row.getPath()))
                .toList();

        return toRuleSet(byRole, publicEndpoints);
    }

    private LoadedRules toLoadedRules(List<RuleRow> rows) {
        if (rows.isEmpty()) {
            log.error("Rules state row is missing");
            throw new KeyMasterException(ErrorCode.RULES_UNAVAILABLE);
        }

        long version = rows.getFirst().version();
        Map<String, List<RuleEndpoint>> byRole = new LinkedHashMap<>();
        List<RuleEndpoint> publicEndpoints = new ArrayList<>();

        for (RuleRow row : rows) {
            if (row.kind() == null) {
                continue;
            }

            RuleEndpoint endpoint = storedEndpoint(row.method(), row.path());

            switch (row.kind()) {
                case "role" -> byRole.computeIfAbsent(row.roleName(), ignored -> new ArrayList<>())
                        .add(endpoint);
                case "public" -> publicEndpoints.add(endpoint);
                default -> {
                    log.error("Unknown rule row kind '{}' in rules snapshot", row.kind());
                    throw new KeyMasterException(ErrorCode.RULES_UNAVAILABLE);
                }
            }
        }

        return new LoadedRules(toRuleSet(byRole, publicEndpoints), version);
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

    private record LoadedRules(RuleSet rules, long version) {
    }
}
