package ru.zeker.keymaster.service;

import io.quarkus.hibernate.reactive.panache.Panache;
import io.smallrye.mutiny.Multi;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import ru.zeker.keymaster.domain.AuditAction;
import ru.zeker.keymaster.domain.PasswordViolation;
import ru.zeker.keymaster.domain.PrincipalKind;
import ru.zeker.keymaster.domain.PrincipalStatus;
import ru.zeker.keymaster.domain.RevokedReason;
import ru.zeker.keymaster.domain.context.Actor;
import ru.zeker.keymaster.domain.entity.Principal;
import ru.zeker.keymaster.domain.entity.Role;
import ru.zeker.keymaster.domain.jwt.Subject;
import ru.zeker.keymaster.dto.request.NewUserRequest;
import ru.zeker.keymaster.dto.request.ResetPasswordRequest;
import ru.zeker.keymaster.dto.response.PageResponse;
import ru.zeker.keymaster.dto.response.PrincipalResponse;
import ru.zeker.keymaster.dto.response.UserResponse;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyMasterException;
import ru.zeker.keymaster.exception.PasswordPolicyException;
import ru.zeker.keymaster.exception.dto.ErrorDetail;
import ru.zeker.keymaster.mapper.PrincipalMapper;
import ru.zeker.keymaster.repository.CredentialRepository;
import ru.zeker.keymaster.repository.PrincipalRepository;
import ru.zeker.keymaster.repository.PrincipalRoleRepository;
import ru.zeker.keymaster.repository.RoleDelegationRepository;
import ru.zeker.keymaster.service.jwt.RefreshTokenService;
import ru.zeker.keymaster.service.password.PasswordHasher;
import ru.zeker.keymaster.service.throttle.ThrottleTicket;
import ru.zeker.keymaster.service.throttle.UserCreationThrottle;
import ru.zeker.keymaster.util.AuditDetails;
import ru.zeker.keymaster.util.PasswordPolicy;
import ru.zeker.keymaster.util.Secrets;

import java.time.Clock;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

@Slf4j
@ApplicationScoped
@RequiredArgsConstructor
public class PrincipalService {

    private final PrincipalRepository principals;
    private final CredentialRepository credentials;
    private final PrincipalRoleRepository principalRoles;
    private final RoleDelegationRepository delegations;
    private final RoleService roles;
    private final AuditService audits;
    private final PrincipalMapper mapper;
    private final PasswordHasher hasher;
    private final RefreshTokenService refreshTokens;
    private final UserCreationThrottle creationThrottle;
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

    public Uni<PrincipalResponse> getPrincipalById(UUID id) {
        log.info("Searching for principal, id={}", id);
        return Panache.withSession(() -> principals.findById(id)
                .onItem().ifNull().failWith(() ->
                        new KeyMasterException(ErrorCode.PRINCIPAL_NOT_FOUND))
                .chain(principal -> principalRoles.findRolesByPrincipalId(id)
                        .map(principalRoles -> mapper.toPrincipalResponse(principal, principalRoles)))
                .invoke(() -> log.info("Principal found, id={}", id)));
    }

    public Uni<PageResponse<PrincipalResponse>> getAllPrincipalsPageable(int page, int size) {
        return Panache.withSession(() -> principals.findAllPrincipals(page, size)
                .chain(result -> rolesByPrincipal(result)
                        .map(rolesByPrincipal -> new PageResponse<>(
                                result.content().stream()
                                        .map(principal -> mapper.toPrincipalResponse(principal,
                                                rolesByPrincipal.getOrDefault(principal.getId(), List.of())))
                                        .toList(),
                                result.page(),
                                result.size(),
                                result.totalElements(),
                                result.totalPages()
                        ))));
    }

    private Uni<Map<UUID, List<Role>>> rolesByPrincipal(PageResponse<Principal> result) {
        return principalRoles.findRolesByPrincipalIds(
                result.content().stream()
                        .map(Principal::getId)
                        .toList());
    }

    public Uni<UserResponse> create(Actor actor, NewUserRequest request) {
        return createWithoutLimit(actor, request);
    }

    public Uni<UserResponse> create(Actor actor, List<String> actorRoles, NewUserRequest request) {
        if (actorRoles != null && actorRoles.contains(Role.ADMIN_ROLE)) {
            return createWithoutLimit(actor, request);
        }

        return allowedRoleNames(actorRoles)
                .chain(allowed -> checkDelegation(request.roles(), allowed))
                .chain(() -> createWithLimit(actor, request));
    }

    private Uni<UserResponse> createWithoutLimit(Actor actor, NewUserRequest request) {
        log.info("Creating user '{}'", request.login());
        validatePassword(request.login(), request.password());
        return hashAndPersist(actor, request);
    }

    private Uni<UserResponse> createWithLimit(Actor actor, NewUserRequest request) {
        ThrottleTicket ticket = creationThrottle.acquire(actor.userId());
        log.info("Creating user '{}' with actor id={}", request.login(), actor.userId());

        return createAfterLimit(actor, request)
                .onFailure(PrincipalService::isInfrastructureFailure)
                .invoke(ticket::refund)
                .onFailure(PrincipalService::isLoginConflict)
                .transform(failure -> new KeyMasterException(ErrorCode.LOGIN_ALREADY_EXISTS, failure));
    }

    private Uni<UserResponse> createAfterLimit(Actor actor, NewUserRequest request) {
        validatePassword(request.login(), request.password());
        return hashAndPersist(actor, request);
    }

    private Uni<UserResponse> hashAndPersist(Actor actor, NewUserRequest request) {
        return hasher.hash(request.password())
                .chain(hash -> Panache.withTransaction(() -> persistUser(actor, request, hash)))
                .invoke(response -> log.info("User '{}' created, id={}", response.login(), response.id()));
    }

    private Uni<Set<String>> allowedRoleNames(List<String> actorRoles) {
        return Panache.withSession(() -> delegations.findAssignableRolesByManagerNames(actorRoles))
                .map(roles -> roles.stream()
                        .map(Role::getName)
                        .collect(Collectors.toCollection(LinkedHashSet::new)));
    }

    private static Uni<Void> checkDelegation(List<String> requested, Set<String> allowed) {
        if (allowed.isEmpty()) {
            return Uni.createFrom().failure(
                    new KeyMasterException(ErrorCode.FORBIDDEN, "No delegated roles available"));
        }

        List<String> normalized = normalizeRequested(requested);
        List<String> denied = normalized.stream()
                .filter(role -> !allowed.contains(role))
                .toList();

        if (!denied.isEmpty()) {
            List<ErrorDetail> details = denied.stream()
                    .map(role -> new ErrorDetail("roles", role))
                    .toList();
            return Uni.createFrom().failure(new KeyMasterException(
                    ErrorCode.ROLE_NOT_DELEGATED,
                    "Role(s) not delegated: " + String.join(", ", denied),
                    details));
        }

        return Uni.createFrom().voidItem();
    }

    private static List<String> normalizeRequested(List<String> roles) {
        if (roles == null) {
            return List.of();
        }

        return roles.stream()
                .filter(Objects::nonNull)
                .map(String::trim)
                .filter(role -> !role.isEmpty() && !Role.ACCOUNT_ROLE.equals(role))
                .distinct()
                .toList();
    }

    private static boolean isInfrastructureFailure(Throwable failure) {
        return failure instanceof KeyMasterException e
                && e.getCode() == ErrorCode.SERVICE_OVERLOADED;
    }

    private static boolean isLoginConflict(Throwable failure) {
        return failure instanceof KeyMasterException e
                && e.getCode() == ErrorCode.PRINCIPAL_ALREADY_EXISTS;
    }

    public Uni<Void> assignRole(Actor actor, UUID principalId, String roleName) {
        log.info("Assigning role '{}' to principal id={}", roleName, principalId);

        return Panache.withTransaction(() -> principals.findById(principalId)
                        .onItem().ifNull().failWith(() ->
                                new KeyMasterException(ErrorCode.PRINCIPAL_NOT_FOUND))
                        .chain(principal -> roles.findByName(roleName)
                                .onItem().ifNull().failWith(() ->
                                        new KeyMasterException(ErrorCode.ROLE_NOT_FOUND))
                                .chain(role -> {
                                    if (isRoleForbiddenForClient(principal, role)) {
                                        return Uni.createFrom().failure(
                                                new KeyMasterException(ErrorCode.ROLE_FORBIDDEN,
                                                        "Role '" + roleName
                                                                + "' is not allowed for API clients"));
                                    }
                                    return linkRole(actor, principal, role).replaceWithVoid();
                                })))
                .replaceWithVoid();
    }

    public Uni<Void> revokeRole(Actor actor, UUID principalId, String roleName) {
        log.info("Revoking role '{}' from principal id={}", roleName, principalId);

        return Panache.withTransaction(() -> principals.findById(principalId)
                .onItem().ifNull().failWith(() ->
                        new KeyMasterException(ErrorCode.PRINCIPAL_NOT_FOUND))
                .chain(principal -> roles.findByName(roleName)
                        .onItem().ifNull().failWith(() ->
                                new KeyMasterException(ErrorCode.ROLE_NOT_FOUND))
                        .chain(role -> revokeWithAdminGuard(actor, principal, role))));
    }

    public Uni<Void> disable(Actor actor, UUID principalId) {
        log.info("Disabling principal id={}", principalId);

        return Panache.withTransaction(() -> principals.findById(principalId)
                        .onItem().ifNull().failWith(() ->
                                new KeyMasterException(ErrorCode.PRINCIPAL_NOT_FOUND))
                        .chain(principal -> {
                            if (principal.getStatus() == PrincipalStatus.DISABLED) {
                                log.debug("Principal id={} is already disabled", principalId);
                                return Uni.createFrom().voidItem();
                            }

                            return ensureNotLastActiveAdmin(principal)
                                    .chain(() -> changeStatus(actor, principal, PrincipalStatus.DISABLED,
                                            disabledAction(principal),
                                            AuditDetails.login(principal.getLogin())))
                                    .chain(() -> principal.getKind() == PrincipalKind.USER
                                            ? refreshTokens.revokeAllForPrincipal(
                                            principal.getId(), RevokedReason.USER_DISABLED, clock.instant())
                                            : Uni.createFrom().voidItem());
                        }))
                .replaceWithVoid();
    }

    public Uni<Void> enable(Actor actor, UUID principalId) {
        log.info("Enabling principal id={}", principalId);

        return Panache.withTransaction(() -> principals.findById(principalId)
                        .onItem().ifNull().failWith(() ->
                                new KeyMasterException(ErrorCode.PRINCIPAL_NOT_FOUND))
                        .chain(principal -> {
                            if (principal.getStatus() == PrincipalStatus.ACTIVE) {
                                log.debug("Principal id={} is already active", principalId);
                                return Uni.createFrom().voidItem();
                            }

                            return changeStatus(actor, principal, PrincipalStatus.ACTIVE,
                                    enabledAction(principal),
                                    AuditDetails.login(principal.getLogin()));
                        }))
                .replaceWithVoid();
    }

    public Uni<Void> adminResetPassword(Actor actor, UUID userId, ResetPasswordRequest request) {
        log.info("Reset password user id={}", userId);

        return Panache.withSession(() -> principals.findById(userId))
                .onItem().ifNull().failWith(() ->
                        new KeyMasterException(ErrorCode.USER_NOT_FOUND))
                .chain(user -> user.getKind() == PrincipalKind.USER
                        ? changePassword(actor, user, request)
                        : Uni.createFrom().failure(new KeyMasterException(ErrorCode.USER_NOT_FOUND)));
    }

    public Uni<Void> resetPassword(Actor actor, ResetPasswordRequest request) {
        UUID userId = actor.userId();

        if (userId == null) {
            log.warn("Password reset denied: missing user identity");
            return Uni.createFrom().failure(
                    new KeyMasterException(ErrorCode.UNAUTHORIZED, "Missing or invalid user identity"));
        }

        log.info("Reset own password user id={}", userId);

        return Panache.withSession(() -> principals.findSubjectById(userId)
                .onItem().ifNull().failWith(() -> {
                    Secrets.wipe(request.oldPassword());
                    return new KeyMasterException(ErrorCode.UNAUTHORIZED, "Missing or invalid user identity");
                })
                .chain(subject -> hasher.verify(subject.secretHash(), request.oldPassword())
                        .chain(valid -> {
                            if (!valid) {
                                Secrets.wipe(request.newPassword());
                                log.warn("Password reset denied: invalid current password, userId={}", userId);
                                return Uni.createFrom().failure(new KeyMasterException(
                                        ErrorCode.INVALID_CREDENTIALS, "Invalid current password"));
                            }
                            return principals.findById(userId)
                                    .onItem().ifNull().failWith(() -> {
                                        Secrets.wipe(request.newPassword());
                                        return new KeyMasterException(ErrorCode.UNAUTHORIZED,
                                                "Missing or invalid user identity");
                                    });
                        })
                        .chain(user -> changePassword(actor, user, request))));
    }

    private Uni<Void> changePassword(Actor actor, Principal user, ResetPasswordRequest request) {
        validatePassword(user.getLogin(), request.newPassword());

        return hasher.hash(request.newPassword())
                .chain(hash -> Panache.withTransaction(() ->
                        credentials.changeSecretHash(user.getId(), hash)
                                .chain(() -> refreshTokens.revokeAllForPrincipal(
                                        user.getId(), RevokedReason.PASSWORD_CHANGED, clock.instant()))
                                .chain(() -> audits.recordUser(actor,
                                        AuditAction.CREDENTIALS_CHANGED_AT, user,
                                        AuditDetails.login(user.getLogin())))))
                .replaceWithVoid();
    }

    private Uni<Void> ensureNotLastActiveAdmin(Principal principal) {
        return roles.lockByName(Role.ADMIN_ROLE)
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
                .chain(() -> audits.recordPrincipal(actor, action, principal, details));
    }

    private static boolean isRoleForbiddenForClient(Principal principal, Role role) {
        return principal.getKind() == PrincipalKind.CLIENT
                && (Role.ADMIN_ROLE.equals(role.getName()) || Role.ACCOUNT_ROLE.equals(role.getName()));
    }

    private static AuditAction disabledAction(Principal principal) {
        return principal.getKind() == PrincipalKind.CLIENT
                ? AuditAction.CLIENT_DISABLED
                : AuditAction.USER_DISABLED;
    }

    private static AuditAction enabledAction(Principal principal) {
        return principal.getKind() == PrincipalKind.CLIENT
                ? AuditAction.CLIENT_ENABLED
                : AuditAction.USER_ENABLED;
    }

    private Uni<Void> revokeWithAdminGuard(Actor actor, Principal principal, Role role) {
        if (Role.ACCOUNT_ROLE.equals(role.getName())) {
            return Uni.createFrom().failure(new KeyMasterException(ErrorCode.ROLE_NOT_REVOCABLE));
        }

        if (!Role.ADMIN_ROLE.equals(role.getName())) {
            return unlinkRole(actor, principal, role);
        }

        return roles.lockByName(Role.ADMIN_ROLE)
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
                .invoke(deleted -> log.debug("Role '{}' revoked from principal '{}' (deleted={})",
                        role.getName(), principal.getLogin(), deleted))
                .chain(deleted -> deleted > 0
                        ? audits.recordPrincipal(actor, AuditAction.ROLE_REVOKED, principal,
                        AuditDetails.role(role))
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
        names.add(Role.ACCOUNT_ROLE);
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
                .invoke(assigned -> log.debug("Role '{}' {} principal '{}'",
                        role.getName(), assigned ? "linked to" : "already linked to", principal.getLogin()))
                .chain(assigned -> assigned
                        ? audits.recordPrincipal(actor, AuditAction.ROLE_ASSIGNED, principal,
                        AuditDetails.role(role))
                        : Uni.createFrom().voidItem())
                .replaceWith(role);
    }

    private static List<String> roleNames(List<Role> roles) {
        return roles.stream().map(Role::getName).toList();
    }

    private static void validatePassword(String login, char[] password) {
        List<PasswordViolation> violations = PasswordPolicy.validate(login, password);
        if (!violations.isEmpty()) {
            log.warn("Password policy violated for user '{}', violations={}", login, violations);
            Secrets.wipe(password);
            throw new PasswordPolicyException(violations);
        }
    }
}
