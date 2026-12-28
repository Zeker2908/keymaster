package ru.zeker.keymaster.admin.service;

import io.quarkus.hibernate.reactive.panache.Panache;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import ru.zeker.keymaster.admin.view.AuditLogView;
import ru.zeker.keymaster.admin.view.DashboardView;
import ru.zeker.keymaster.admin.view.DelegationView;
import ru.zeker.keymaster.admin.view.RoleRuleView;
import ru.zeker.keymaster.admin.view.RoleView;
import ru.zeker.keymaster.admin.view.RuleReminderView;
import ru.zeker.keymaster.domain.PrincipalKind;
import ru.zeker.keymaster.domain.PrincipalStatus;
import ru.zeker.keymaster.domain.entity.AuditLog;
import ru.zeker.keymaster.domain.entity.Role;
import ru.zeker.keymaster.domain.entity.RoleDelegation;
import ru.zeker.keymaster.domain.entity.RoleRule;
import ru.zeker.keymaster.domain.key.KeyState;
import ru.zeker.keymaster.domain.key.SigningKeyView;
import ru.zeker.keymaster.domain.rules.RuleEndpoint;
import ru.zeker.keymaster.domain.rules.StoredRules;
import ru.zeker.keymaster.dto.response.PageResponse;
import ru.zeker.keymaster.dto.response.PrincipalResponse;
import ru.zeker.keymaster.repository.AuditRepository;
import ru.zeker.keymaster.repository.PrincipalRepository;
import ru.zeker.keymaster.repository.PublicRuleRepository;
import ru.zeker.keymaster.repository.RoleDelegationRepository;
import ru.zeker.keymaster.repository.RoleRepository;
import ru.zeker.keymaster.repository.RoleRuleRepository;
import ru.zeker.keymaster.service.PrincipalService;
import ru.zeker.keymaster.service.key.SigningKeyService;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

@ApplicationScoped
public class AdminQueryService {

    private static final List<RuleEndpoint> DELEGATED_USER_MANAGEMENT_RULES = List.of(
            RuleEndpoint.parse("keymaster", "POST", "/api/keymaster/v1/admin/users"),
            RuleEndpoint.parse("keymaster", "PUT", "/api/keymaster/v1/admin/users/{id}/password")
    );

    private final PrincipalService principalService;
    private final PrincipalRepository principals;
    private final RoleRepository roles;
    private final RoleDelegationRepository delegations;
    private final RoleRuleRepository roleRules;
    private final PublicRuleRepository publicRules;
    private final AuditRepository audits;
    private final SigningKeyService signingKeys;

    public AdminQueryService(
            PrincipalService principalService,
            PrincipalRepository principals,
            RoleRepository roles,
            RoleDelegationRepository delegations,
            RoleRuleRepository roleRules,
            PublicRuleRepository publicRules,
            AuditRepository audits,
            SigningKeyService signingKeys
    ) {
        this.principalService = principalService;
        this.principals = principals;
        this.roles = roles;
        this.delegations = delegations;
        this.roleRules = roleRules;
        this.publicRules = publicRules;
        this.audits = audits;
        this.signingKeys = signingKeys;
    }

    public Uni<DashboardView> dashboard() {
        long[] counts = new long[12];
        @SuppressWarnings("unchecked")
        List<SigningKeyView>[] keys = new List[1];
        @SuppressWarnings("unchecked")
        List<AuditLog>[] recent = new List[1];

        Uni<Void> chain = collect(counts, 0,
                () -> inSession(() -> principals.countByKind(PrincipalKind.USER)))
                .chain(() -> collect(counts, 1,
                        () -> inSession(() -> principals.countByKindAndStatus(
                                PrincipalKind.USER, PrincipalStatus.ACTIVE))))
                .chain(() -> collect(counts, 2,
                        () -> inSession(() -> principals.countByKindAndStatus(
                                PrincipalKind.USER, PrincipalStatus.DISABLED))))
                .chain(() -> collect(counts, 3,
                        () -> inSession(() -> principals.countByKind(PrincipalKind.CLIENT))))
                .chain(() -> collect(counts, 4,
                        () -> inSession(() -> principals.countByKindAndStatus(
                                PrincipalKind.CLIENT, PrincipalStatus.ACTIVE))))
                .chain(() -> collect(counts, 5,
                        () -> inSession(() -> principals.countByKindAndStatus(
                                PrincipalKind.CLIENT, PrincipalStatus.DISABLED))))
                .chain(() -> collect(counts, 6, () -> inSession(roles::count)))
                .chain(() -> collect(counts, 7, () -> inSession(delegations::count)))
                .chain(() -> collect(counts, 8, () -> inSession(roleRules::count)))
                .chain(() -> collect(counts, 9, () -> inSession(publicRules::count)))
                .chain(() -> signingKeys.list().invoke(list -> keys[0] = list).replaceWithVoid())
                .chain(() -> inSession(() -> audits.findRecent(8))
                        .invoke(list -> recent[0] = list).replaceWithVoid())
                .chain(() -> collect(counts, 11, () -> inSession(audits::count)));

        return chain.map(ignored -> {
            long usersTotal = counts[0];
            long usersActive = counts[1];
            long usersDisabled = counts[2];
            long clientsTotal = counts[3];
            long clientsActive = counts[4];
            long clientsDisabled = counts[5];
            long rolesTotal = counts[6];
            long delegationsTotal = counts[7];
            long roleRulesTotal = counts[8];
            long publicRulesTotal = counts[9];
            List<SigningKeyView> keyViews = keys[0] == null ? List.of() : keys[0];
            List<AuditLog> recentAudit = recent[0] == null ? List.of() : recent[0];
            long auditEntries = counts[11];

            long keysActive = keyViews.stream().filter(key -> key.state() == KeyState.ACTIVE).count();
            long keysScheduled = keyViews.stream()
                    .filter(key -> key.state() == KeyState.PLANNED || key.state() == KeyState.PENDING)
                    .count();

            return new DashboardView(
                    usersTotal,
                    usersActive,
                    usersDisabled,
                    clientsTotal,
                    clientsActive,
                    clientsDisabled,
                    rolesTotal,
                    delegationsTotal,
                    roleRulesTotal,
                    publicRulesTotal,
                    keyViews.size(),
                    keysActive,
                    keysScheduled,
                    auditEntries,
                    recentAudit.stream().map(this::toAuditView).toList()
            );
        });
    }

    private static Uni<Void> collect(long[] counts, int index, java.util.function.Supplier<Uni<Long>> query) {
        return query.get()
                .invoke(value -> counts[index] = value == null ? 0L : value)
                .replaceWithVoid();
    }

    public Uni<PageResponse<PrincipalResponse>> listUsers(String search, int page, int size) {
        return principalService.findPrincipals(PrincipalKind.USER, search, page, size);
    }

    public Uni<PageResponse<PrincipalResponse>> listClients(String search, int page, int size) {
        return principalService.findPrincipals(PrincipalKind.CLIENT, search, page, size);
    }

    public Uni<List<RoleView>> listRoles() {
        return inSession(() -> roles.findAllOrdered().map(list -> list.stream().map(this::toRoleView).toList()));
    }

    public Uni<List<DelegationView>> listDelegations() {
        return inSession(() -> delegations.findAllOrdered()
                .map(list -> list.stream().map(this::toDelegationView).toList()));
    }

    public Uni<List<RuleReminderView>> delegationRuleReminders() {
        return inSession(() -> delegations.findAllOrdered()
                .chain(delegationList -> roleRules.findAllForRules()
                        .map(ruleList -> buildRuleReminders(delegationList, ruleList))));
    }

    private static List<RuleReminderView> buildRuleReminders(
            List<RoleDelegation> delegationList,
            List<RoleRule> ruleList
    ) {
        if (delegationList.isEmpty()) {
            return List.of();
        }

        Set<String> managers = new LinkedHashSet<>();
        for (RoleDelegation delegation : delegationList) {
            managers.add(delegation.getManagerRole().getName());
        }

        Map<String, List<RuleEndpoint>> rulesByRole = new HashMap<>();
        for (RoleRule rule : ruleList) {
            rulesByRole.computeIfAbsent(rule.getRole().getName(), ignored -> new ArrayList<>())
                    .add(StoredRules.endpoint(rule.getService(), rule.getMethod(), rule.getPath()));
        }

        List<RuleReminderView> reminders = new ArrayList<>();
        for (String manager : managers) {
            List<RuleEndpoint> existing = rulesByRole.getOrDefault(manager, List.of());
            List<String> missing = DELEGATED_USER_MANAGEMENT_RULES.stream()
                    .filter(required -> existing.stream().noneMatch(rule -> rule.matches(
                            required.method().value(), required.path().value())))
                    .map(required -> required.method().value() + " " + required.path().value())
                    .toList();
            if (!missing.isEmpty()) {
                reminders.add(new RuleReminderView(
                        manager,
                        missing,
                        "/admin/rules?role=" + URLEncoder.encode(manager, StandardCharsets.UTF_8)
                                + "&roleService=keymaster"
                ));
            }
        }
        return reminders;
    }

    public Uni<PageResponse<AuditLogView>> searchAudit(
            String action,
            UUID actorId,
            String targetType,
            Instant from,
            Instant to,
            int page,
            int size
    ) {
        return inSession(() -> audits.search(action, actorId, targetType, from, to, page, size)
                .map(result -> new PageResponse<>(
                        result.content().stream().map(this::toAuditView).toList(),
                        result.page(),
                        result.size(),
                        result.totalElements(),
                        result.totalPages()
                )));
    }

    public Uni<List<String>> roleRuleServices() {
        return inSession(roleRules::findDistinctServices);
    }

    public Uni<List<String>> publicRuleServices() {
        return inSession(publicRules::findDistinctServices);
    }

    public Uni<PageResponse<RoleRuleView>> listRoleRules(
            String roleName,
            String service,
            int page,
            int size
    ) {
        return inSession(() -> roleRules.findPage(roleName, service, page, size)
                .map(result -> new PageResponse<>(
                        result.content().stream()
                                .map(rule -> new RoleRuleView(
                                        rule.getId(),
                                        rule.getRole().getName(),
                                        rule.getService(),
                                        rule.getMethod(),
                                        rule.getPath(),
                                        rule.isSystem(),
                                        rule.getCreatedAt()
                                ))
                                .toList(),
                        result.page(),
                        result.size(),
                        result.totalElements(),
                        result.totalPages()
                )));
    }

    public Uni<PageResponse<RoleRuleView>> listPublicRules(String service, int page, int size) {
        return inSession(() -> publicRules.findAllOrdered(service, page, size)
                .map(result -> new PageResponse<>(
                        result.content().stream()
                                .map(rule -> new RoleRuleView(
                                        rule.getId(),
                                        null,
                                        rule.getService(),
                                        rule.getMethod(),
                                        rule.getPath(),
                                        rule.isSystem(),
                                        rule.getCreatedAt()
                                ))
                                .toList(),
                        result.page(),
                        result.size(),
                        result.totalElements(),
                        result.totalPages()
                )));
    }

    private AuditLogView toAuditView(AuditLog entry) {
        return new AuditLogView(
                entry.getId(),
                entry.getAt(),
                entry.getActorId() == null ? "system" : entry.getActorId().toString(),
                entry.getAction(),
                entry.getTargetType(),
                entry.getTargetId(),
                entry.getDetails() == null ? "{}" : entry.getDetails().toString(),
                entry.getRequestId()
        );
    }

    private RoleView toRoleView(Role role) {
        return new RoleView(
                role.getId(),
                role.getName(),
                role.getDescription(),
                role.getCreatedAt(),
                role.isProtected(),
                role.isAdmin(),
                role.isAccount()
        );
    }

    private DelegationView toDelegationView(RoleDelegation delegation) {
        return new DelegationView(
                delegation.getManagerRole().getName(),
                delegation.getAssignableRole().getName(),
                delegation.getCreatedAt()
        );
    }

    private static <T> Uni<T> inSession(java.util.function.Supplier<Uni<T>> supplier) {
        return Panache.withSession(supplier);
    }
}
