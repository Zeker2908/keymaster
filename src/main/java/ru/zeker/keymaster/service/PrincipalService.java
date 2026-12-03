package ru.zeker.keymaster.service;

import io.quarkus.hibernate.reactive.panache.Panache;
import io.smallrye.mutiny.Multi;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import ru.zeker.keymaster.domain.AuditAction;
import ru.zeker.keymaster.domain.PasswordViolation;
import ru.zeker.keymaster.domain.PrincipalStatus;
import ru.zeker.keymaster.domain.RevokedReason;
import ru.zeker.keymaster.domain.context.Actor;
import ru.zeker.keymaster.domain.entity.Principal;
import ru.zeker.keymaster.domain.entity.Role;
import ru.zeker.keymaster.domain.jwt.Subject;
import ru.zeker.keymaster.dto.request.NewUserRequest;
import ru.zeker.keymaster.dto.response.PageResponse;
import ru.zeker.keymaster.dto.response.UserResponse;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyMasterException;
import ru.zeker.keymaster.exception.PasswordPolicyException;
import ru.zeker.keymaster.mapper.PrincipalMapper;
import ru.zeker.keymaster.repository.CredentialRepository;
import ru.zeker.keymaster.repository.PrincipalRepository;
import ru.zeker.keymaster.repository.PrincipalRoleRepository;
import ru.zeker.keymaster.service.jwt.RefreshTokenService;
import ru.zeker.keymaster.service.password.PasswordHasher;
import ru.zeker.keymaster.util.AuditDetails;
import ru.zeker.keymaster.util.PasswordPolicy;
import ru.zeker.keymaster.util.Secrets;

import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Slf4j
@ApplicationScoped
@RequiredArgsConstructor
public class PrincipalService {

    private static final String ADMIN_ROLE = "admin";
    private static final String ACCOUNT_ROLE = "account";

    private final PrincipalRepository principals;
    private final CredentialRepository credentials;
    private final PrincipalRoleRepository principalRoles;
    private final RoleService roles;
    private final AuditService audits;
    private final PrincipalMapper mapper;
    private final PasswordHasher hasher;
    private final RefreshTokenService refreshTokens;
    private final Clock clock;

    public Uni<Subject> getByLogin(String login) {
        String normalized = LoginNormalizer.normalize(login);

        if (normalized == null) {
            log.debug("Login has an invalid format");
            return Uni.createFrom().nullItem();
        }

        log.info("Finding user '{}'", normalized);

        return Panache.withSession(() -> principals.findSubjectByLogin(normalized)
                .onItem().invoke(subject -> {
                    if (subject == null) {
                        log.warn("User '{}' not found", normalized);
                    } else {
                        log.info("User '{}' found, id={}", normalized, subject.userId());
                    }
                }));
    }

    public Uni<Subject> getSubjectById(UUID id) {
        return Panache.withSession(() -> principals.findSubjectById(id));
    }

    public Uni<UserResponse> create(Actor actor, NewUserRequest request) {
        log.info("Creating user '{}'", request.login());

        List<PasswordViolation> violations = PasswordPolicy.validate(request.login(), request.password());
        if (!violations.isEmpty()) {
            log.warn("Password policy violated for user '{}', violations={}", request.login(), violations);
            Secrets.wipe(request.password());
            return Uni.createFrom().failure(new PasswordPolicyException(violations));
        }

        return hasher.hash(request.password())
                .chain(hash -> Panache.withTransaction(() -> persistUser(actor, request, hash)))
                .invoke(response -> log.info("User '{}' created, id={}", response.login(), response.id()));
    }

    public Uni<UserResponse> getById(UUID id) {
        log.info("Searching for user, id={}", id);
        return Panache.withSession(() -> principals.findById(id)
                .onItem().ifNull().failWith(() ->
                        new KeyMasterException(ErrorCode.USER_NOT_FOUND))
                .chain(principal -> principalRoles.findRolesByPrincipalId(id)
                        .map(userRoles -> mapper.toResponse(principal, userRoles)))
                .invoke(() -> log.info("User found, id={}", id)));
    }

    public Uni<PageResponse<UserResponse>> getAllPageable(int page, int size) {
        return Panache.withSession(() -> principals.findUsers(page, size)
                .chain(result -> principalRoles.findRolesByPrincipalIds(
                                result.content().stream()
                                        .map(Principal::getId)
                                        .toList())
                        .map(rolesByPrincipal -> new PageResponse<>(
                                result.content().stream()
                                        .map(principal -> mapper.toResponse(principal,
                                                rolesByPrincipal.getOrDefault(principal.getId(), List.of())))
                                        .toList(),
                                result.page(),
                                result.size(),
                                result.totalElements(),
                                result.totalPages()
                        ))));
    }

    public Uni<Void> assignRole(Actor actor, UUID userId, String roleName) {
        log.info("Assigning role '{}' to user id={}", roleName, userId);

        return Panache.withTransaction(() -> principals.findById(userId)
                        .onItem().ifNull().failWith(() ->
                                new KeyMasterException(ErrorCode.USER_NOT_FOUND))
                        .chain(principal -> roles.findByName(roleName)
                                .onItem().ifNull().failWith(() ->
                                        new KeyMasterException(ErrorCode.ROLE_NOT_FOUND))
                                .chain(role -> linkRole(actor, principal, role).replaceWithVoid())))
                .replaceWithVoid();
    }

    public Uni<Void> revokeRole(Actor actor, UUID userId, String roleName) {
        log.info("Revoking role '{}' from user id={}", roleName, userId);

        return Panache.withTransaction(() -> principals.findById(userId)
                .onItem().ifNull().failWith(() ->
                        new KeyMasterException(ErrorCode.USER_NOT_FOUND))
                .chain(principal -> roles.findByName(roleName)
                        .onItem().ifNull().failWith(() ->
                                new KeyMasterException(ErrorCode.ROLE_NOT_FOUND))
                        .chain(role -> revokeWithAdminGuard(actor, principal, role))));
    }

    public Uni<Void> disable(Actor actor, UUID userId) {
        log.info("Disabling user id={}", userId);

        return Panache.withTransaction(() -> principals.findById(userId)
                .onItem().ifNull().failWith(() ->
                        new KeyMasterException(ErrorCode.USER_NOT_FOUND))
                .chain(principal -> {
                    if (principal.getStatus() == PrincipalStatus.DISABLED) {
                        log.debug("User id={} is already disabled", userId);
                        return Uni.createFrom().voidItem();
                    }

                    return ensureNotLastActiveAdmin(principal)
                            .chain(() -> changeStatus(actor, principal, PrincipalStatus.DISABLED,
                                    AuditAction.USER_DISABLED, AuditDetails.userDisabled(principal.getLogin())))
                            .chain(() -> refreshTokens.revokeAllForPrincipal(
                                    principal.getId(), RevokedReason.USER_DISABLED, clock.instant()));
                }))
                .replaceWithVoid();
    }

    public Uni<Void> enable(Actor actor, UUID userId) {
        log.info("Enabling user id={}", userId);

        return Panache.withTransaction(() -> principals.findById(userId)
                .onItem().ifNull().failWith(() ->
                        new KeyMasterException(ErrorCode.USER_NOT_FOUND))
                .chain(principal -> {
                    if (principal.getStatus() == PrincipalStatus.ACTIVE) {
                        log.debug("User id={} is already active", userId);
                        return Uni.createFrom().voidItem();
                    }

                    return changeStatus(actor, principal, PrincipalStatus.ACTIVE,
                            AuditAction.USER_ENABLED, AuditDetails.userEnabled(principal.getLogin()));
                }))
                .replaceWithVoid();
    }

    private Uni<Void> ensureNotLastActiveAdmin(Principal principal) {
        return roles.lockByName(ADMIN_ROLE)
                .chain(adminRole -> principalRoles
                        .existsByPrincipalIdAndRoleId(principal.getId(), adminRole.getId())
                        .chain(assigned -> {
                            if (!assigned) {
                                return Uni.createFrom().voidItem();
                            }
                            return principalRoles.countActiveByRoleIdExcludingPrincipal(
                                            adminRole.getId(), principal.getId())
                                    .chain(remaining -> remaining > 0
                                            ? Uni.createFrom().voidItem()
                                            : Uni.createFrom().failure(
                                            new KeyMasterException(ErrorCode.LAST_ADMIN)));
                        }));
    }

    private Uni<Void> changeStatus(Actor actor, Principal principal, PrincipalStatus status,
                                   AuditAction action, Map<String, ?> details) {
        principal.setStatus(status);
        return principals.flush()
                .chain(() -> audits.recordUser(actor, action, principal, details));
    }

    private Uni<Void> revokeWithAdminGuard(Actor actor, Principal principal, Role role) {
        if (ACCOUNT_ROLE.equals(role.getName())) {
            return Uni.createFrom().failure(new KeyMasterException(ErrorCode.ROLE_NOT_REVOCABLE));
        }

        if (!ADMIN_ROLE.equals(role.getName())) {
            return unlinkRole(actor, principal, role);
        }

        return roles.lockByName(ADMIN_ROLE)
                .chain(ignored -> principalRoles.existsByPrincipalIdAndRoleId(principal.getId(), role.getId()))
                .chain(assigned -> {
                    if (!assigned) {
                        return Uni.createFrom().voidItem();
                    }
                    return principalRoles.countActiveByRoleIdExcludingPrincipal(role.getId(), principal.getId())
                            .chain(remaining -> remaining > 0
                                    ? unlinkRole(actor, principal, role)
                                    : Uni.createFrom().failure(new KeyMasterException(ErrorCode.LAST_ADMIN)));
                });
    }

    private Uni<Void> unlinkRole(Actor actor, Principal principal, Role role) {
        return principalRoles.deleteByPrincipalIdAndRoleId(principal.getId(), role.getId())
                .invoke(deleted -> log.debug("Role '{}' revoked from user '{}' (deleted={})",
                        role.getName(), principal.getLogin(), deleted))
                .chain(deleted -> deleted > 0
                        ? audits.recordUser(actor, AuditAction.ROLE_REVOKED, principal,
                        AuditDetails.roleRevoked(role))
                        : Uni.createFrom().voidItem());
    }

    private Uni<UserResponse> persistUser(Actor actor, NewUserRequest request, String hash) {
        return resolveRoles(request.roles())
                .chain(resolved -> {
                    log.debug("Resolved {} role(s) for user '{}': {}",
                            resolved.size(), request.login(), roleNames(resolved));

                    Principal principal = mapper.toUser(request);

                    return principals.create(principal)
                            .invoke(() -> log.debug("Principal persisted for user '{}', id={}",
                                    principal.getLogin(), principal.getId()))
                            .call(() -> audits.recordUser(actor, AuditAction.USER_CREATED, principal,
                                    AuditDetails.userCreated(principal.getLogin(), resolved)))
                            .chain(() -> credentials.persist(mapper.toCredential(principal, hash)))
                            .invoke(() -> log.debug("Credential persisted for user '{}'", principal.getLogin()))
                            .chain(() -> assignRoles(actor, principal, resolved))
                            .map(applied -> mapper.toResponse(principal, applied));
                });
    }

    private Uni<List<Role>> resolveRoles(List<String> requested) {
        List<String> names = new ArrayList<>();
        names.add(ACCOUNT_ROLE);
        if (requested != null) {
            names.addAll(requested);
        }
        return roles.resolve(names);
    }

    private Uni<List<Role>> assignRoles(Actor actor, Principal principal, List<Role> resolved) {
        return Multi.createFrom().iterable(resolved)
                .onItem().transformToUniAndConcatenate(role -> linkRole(actor, principal, role))
                .collect().asList();
    }

    private Uni<Role> linkRole(Actor actor, Principal principal, Role role) {
        return principalRoles.assign(principal.getId(), role.getId())
                .invoke(assigned -> log.debug("Role '{}' {} user '{}'",
                        role.getName(), assigned ? "linked to" : "already linked to", principal.getLogin()))
                .chain(assigned -> assigned
                        ? audits.recordUser(actor, AuditAction.ROLE_ASSIGNED, principal,
                        AuditDetails.roleAssigned(role))
                        : Uni.createFrom().voidItem())
                .replaceWith(role);
    }

    private static List<String> roleNames(List<Role> roles) {
        return roles.stream().map(Role::getName).toList();
    }
}
