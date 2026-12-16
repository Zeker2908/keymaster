package ru.zeker.keymaster.service;

import io.quarkus.hibernate.reactive.panache.Panache;
import io.smallrye.mutiny.Multi;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import ru.zeker.keymaster.domain.AuditAction;
import ru.zeker.keymaster.domain.PrincipalKind;
import ru.zeker.keymaster.domain.context.Actor;
import ru.zeker.keymaster.domain.entity.Principal;
import ru.zeker.keymaster.domain.entity.Role;
import ru.zeker.keymaster.domain.oauth.ClientSecrets;
import ru.zeker.keymaster.dto.request.NewClientRequest;
import ru.zeker.keymaster.dto.response.ClientResponse;
import ru.zeker.keymaster.dto.response.ClientSecretResponse;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyMasterException;
import ru.zeker.keymaster.mapper.PrincipalMapper;
import ru.zeker.keymaster.repository.CredentialRepository;
import ru.zeker.keymaster.repository.PrincipalRepository;
import ru.zeker.keymaster.repository.PrincipalRoleRepository;
import ru.zeker.keymaster.util.AuditDetails;

import java.security.SecureRandom;
import java.util.List;
import java.util.UUID;

@Slf4j
@ApplicationScoped
@RequiredArgsConstructor
public class ClientService {

    private final PrincipalRepository principals;
    private final CredentialRepository credentials;
    private final PrincipalRoleRepository principalRoles;
    private final RoleService roles;
    private final AuditService audits;
    private final PrincipalMapper mapper;
    private final SecureRandom random;

    public Uni<ClientResponse> create(Actor actor, NewClientRequest request) {
        log.info("Creating API client '{}'", request.clientId());

        return Panache.withTransaction(() -> resolveRoles(request.roles())
                .chain(resolved -> persistClient(actor, request, resolved))
                .onFailure().transform(this::mapDuplicateClient));
    }

    public Uni<ClientSecretResponse> rotateSecret(Actor actor, UUID clientId) {
        log.info("Rotating secret for API client id={}", clientId);

        return Panache.withTransaction(() -> principals.lockById(clientId)
                .onItem().ifNull().failWith(() -> new KeyMasterException(ErrorCode.CLIENT_NOT_FOUND))
                .chain(principal -> {
                    if (principal.getKind() != PrincipalKind.CLIENT) {
                        return Uni.createFrom().failure(new KeyMasterException(ErrorCode.CLIENT_NOT_FOUND));
                    }

                    String secret = ClientSecrets.generate(random);
                    String secretHash = ClientSecrets.hash(secret);

                    return credentials.changeSecretHash(clientId, secretHash)
                            .chain(updated -> {
                                if (updated == 0) {
                                    return Uni.createFrom().failure(
                                            new KeyMasterException(ErrorCode.CLIENT_NOT_FOUND));
                                }

                                return audits.recordClient(actor, AuditAction.CLIENT_SECRET_ROTATED,
                                                principal,
                                                AuditDetails.clientSecretRotated(principal.getLogin()))
                                        .replaceWith(new ClientSecretResponse(
                                                principal.getId(), principal.getLogin(), secret));
                            });
                }))
                .invoke(_ -> log.info("Secret rotated for API client id={}", clientId));
    }

    private Uni<ClientResponse> persistClient(Actor actor, NewClientRequest request, List<Role> resolved) {
        String secret = ClientSecrets.generate(random);
        String secretHash = ClientSecrets.hash(secret);

        Principal principal = mapper.toClient(request);

        return principals.create(principal)
                .call(() -> audits.recordClient(actor, AuditAction.CLIENT_CREATED, principal,
                        AuditDetails.clientCreated(principal.getLogin(), resolved)))
                .chain(() -> credentials.persist(mapper.toCredential(principal, secretHash)))
                .chain(() -> assignRoles(actor, principal, resolved))
                .map(applied -> mapper.toClientResponse(principal, applied, secret))
                .invoke(response -> log.info("API client '{}' created, id={}",
                        response.clientId(), response.id()));
    }

    private Uni<List<Role>> resolveRoles(List<String> requested) {
        if (requested == null || requested.isEmpty()) {
            return Uni.createFrom().item(List.of());
        }

        for (String roleName : requested) {
            if (Role.ADMIN_ROLE.equals(roleName) || Role.ACCOUNT_ROLE.equals(roleName)) {
                return Uni.createFrom().failure(
                        new KeyMasterException(ErrorCode.ROLE_FORBIDDEN,
                                "Role '" + roleName + "' is not allowed for API clients"));
            }
        }

        return roles.resolve(requested);
    }

    private Uni<List<Role>> assignRoles(Actor actor, Principal principal, List<Role> resolved) {
        return Multi.createFrom().iterable(resolved)
                .onItem().transformToUniAndConcatenate(role -> linkRole(actor, principal, role))
                .collect().asList();
    }

    private Uni<Role> linkRole(Actor actor, Principal principal, Role role) {
        return principalRoles.assign(principal.getId(), role.getId())
                .chain(assigned -> assigned
                        ? audits.recordPrincipal(actor, AuditAction.ROLE_ASSIGNED, principal,
                        AuditDetails.role(role))
                        : Uni.createFrom().voidItem())
                .replaceWith(role);
    }

    private Throwable mapDuplicateClient(Throwable failure) {
        if (failure instanceof KeyMasterException exception
                && exception.getCode() == ErrorCode.LOGIN_ALREADY_EXISTS) {
            return new KeyMasterException(ErrorCode.CLIENT_ALREADY_EXISTS, failure);
        }
        return failure;
    }
}
