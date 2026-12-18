package ru.zeker.keymaster.service;

import io.quarkus.hibernate.reactive.panache.Panache;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import ru.zeker.keymaster.domain.AuditAction;
import ru.zeker.keymaster.domain.context.Actor;
import ru.zeker.keymaster.domain.entity.Role;
import ru.zeker.keymaster.domain.rules.RulePolicy;
import ru.zeker.keymaster.domain.rules.StoredRules;
import ru.zeker.keymaster.dto.response.RoleResponse;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyMasterException;
import ru.zeker.keymaster.repository.RoleDelegationRepository;
import ru.zeker.keymaster.repository.RoleRepository;
import ru.zeker.keymaster.repository.RoleRuleRepository;
import ru.zeker.keymaster.repository.RulesStateRepository;
import ru.zeker.keymaster.util.AuditDetails;

import java.util.List;

@Slf4j
@ApplicationScoped
@RequiredArgsConstructor
public class DelegationService {

    private final RoleRepository roles;
    private final RoleDelegationRepository delegations;
    private final RoleRuleRepository roleRules;
    private final AuditService audits;
    private final RulePolicy policy;
    private final RulesStateRepository rulesState;

    public Uni<List<RoleResponse>> list(String managerName) {
        return Panache.withSession(() -> findRole(managerName)
                .call(this::ensureNotProtected)
                .chain(manager -> delegations.findAssignableRolesByManagerId(manager.getId()))
                .map(assignable -> assignable.stream()
                        .map(RoleResponse::new)
                        .toList()));
    }

    public Uni<Void> add(Actor actor, String managerName, String assignableName) {
        log.debug("Adding delegation '{}' -> '{}'", managerName, assignableName);

        return Panache.withTransaction(() -> rulesState.lock()
                        .onItem().ifNull().failWith(() -> new KeyMasterException(ErrorCode.RULES_UNAVAILABLE))
                        .chain(_ -> lockRoles(managerName, assignableName))
                        .chain(locked -> {
                            Role manager = locked.get(0);
                            Role assignable = locked.get(1);

                            return ensureNotProtected(manager)
                                    .chain(() -> ensureNotProtected(assignable))
                                    .chain(() -> ensureNoChain(manager, assignable))
                                    .chain(() -> ensureSafe(assignable))
                                    .chain(() -> delegations.add(manager.getId(), assignable.getId()))
                                    .chain(added -> added
                                            ? audits.recordRole(actor, AuditAction.DELEGATION_ADDED, manager,
                                            AuditDetails.delegation(manager.getName(), assignable.getName()))
                                            : Uni.createFrom().voidItem());
                        }))
                .replaceWithVoid()
                .invoke(() -> log.info("Delegation '{}' -> '{}' is in place", managerName, assignableName));
    }

    public Uni<Void> remove(Actor actor, String managerName, String assignableName) {
        log.debug("Removing delegation '{}' -> '{}'", managerName, assignableName);

        return Panache.withTransaction(() -> findRole(managerName)
                        .chain(manager -> findRole(assignableName)
                                .chain(assignable -> ensureNotProtected(manager)
                                        .chain(() -> ensureNotProtected(assignable))
                                        .chain(() -> delegations.remove(manager.getId(), assignable.getId()))
                                        .chain(removed -> removed > 0
                                                ? audits.recordRole(actor, AuditAction.DELEGATION_REMOVED, manager,
                                                AuditDetails.delegation(manager.getName(), assignable.getName()))
                                                : Uni.createFrom().voidItem()))))
                .replaceWithVoid()
                .invoke(() -> log.info("Delegation '{}' -> '{}' is removed", managerName, assignableName));
    }

    private Uni<Role> findRole(String name) {
        return roles.findByName(name)
                .onItem().ifNull().failWith(() -> new KeyMasterException(ErrorCode.ROLE_NOT_FOUND));
    }

    private Uni<List<Role>> lockRoles(String managerName, String assignableName) {
        if (managerName.equals(assignableName)) {
            return lockRole(managerName).map(role -> List.of(role, role));
        }

        boolean managerFirst = managerName.compareTo(assignableName) < 0;
        String first = managerFirst ? managerName : assignableName;
        String second = managerFirst ? assignableName : managerName;

        return lockRole(first)
                .chain(firstRole -> lockRole(second)
                        .map(secondRole -> managerFirst
                                ? List.of(firstRole, secondRole)
                                : List.of(secondRole, firstRole)));
    }

    private Uni<Role> lockRole(String name) {
        return roles.lockByName(name)
                .onItem().ifNull().failWith(() -> new KeyMasterException(ErrorCode.ROLE_NOT_FOUND));
    }

    private Uni<Void> ensureNotProtected(Role role) {
        if (role.isProtected()) {
            return fail(ErrorCode.ROLE_PROTECTED,
                    "Role '" + role.getName() + "' cannot participate in delegations");
        }
        return Uni.createFrom().voidItem();
    }

    private Uni<Void> ensureNoChain(Role manager, Role assignable) {
        if (manager.getId().equals(assignable.getId())) {
            return fail(ErrorCode.DELEGATION_CHAIN,
                    "Role cannot delegate to itself");
        }

        return delegations.existsByAssignableRoleId(manager.getId())
                .chain(managerIsAssignable -> managerIsAssignable
                        ? fail(ErrorCode.DELEGATION_CHAIN,
                        "Role '" + manager.getName() + "' is already assignable")
                        : delegations.existsByManagerRoleId(assignable.getId()))
                .chain(assignableIsManager -> assignableIsManager
                        ? fail(ErrorCode.DELEGATION_CHAIN,
                        "Role '" + assignable.getName() + "' is already a manager")
                        : Uni.createFrom().voidItem());
    }

    private Uni<Void> ensureSafe(Role assignable) {
        return roleRules.findPathsByRoleId(assignable.getId())
                .chain(paths -> {
                    boolean unsafe = paths.stream()
                            .map(StoredRules::path)
                            .anyMatch(policy::isOnAdminPath);

                    if (unsafe) {
                        return fail(ErrorCode.DELEGATION_UNSAFE,
                                "Role '" + assignable.getName()
                                        + "' has a rule on the admin API and cannot be delegated");
                    }

                    return Uni.createFrom().voidItem();
                });
    }

    private static <T> Uni<T> fail(ErrorCode code, String message) {
        return Uni.createFrom().failure(new KeyMasterException(code, message));
    }
}
