package ru.zeker.keymaster.service;

import io.quarkus.hibernate.reactive.panache.Panache;
import io.smallrye.mutiny.Multi;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import ru.zeker.keymaster.domain.AuditAction;
import ru.zeker.keymaster.domain.context.Actor;
import ru.zeker.keymaster.domain.entity.Principal;
import ru.zeker.keymaster.domain.entity.Role;
import ru.zeker.keymaster.dto.request.NewRoleRequest;
import ru.zeker.keymaster.dto.response.RoleDetailsResponse;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyMasterException;
import ru.zeker.keymaster.mapper.RoleMapper;
import ru.zeker.keymaster.repository.PrincipalRoleRepository;
import ru.zeker.keymaster.repository.RoleRepository;
import ru.zeker.keymaster.util.AuditDetails;
import ru.zeker.keymaster.util.RoleNames;

import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

@Slf4j
@ApplicationScoped
@RequiredArgsConstructor
public class RoleService {

    private final RoleRepository roles;
    private final PrincipalRoleRepository principalRoles;
    private final AuditService audits;
    private final RoleMapper mapper;

    public Uni<Role> findByName(String name) {
        return roles.findByName(name);
    }

    public Uni<Role> lockByName(String name) {
        return roles.lockByName(name);
    }

    public Uni<RoleDetailsResponse> create(Actor actor, NewRoleRequest request) {
        log.info("Creating role '{}'", request.name());
        return Panache.withTransaction(() -> roles.create(mapper.toEntity(request))
                .call(role -> audits.recordRole(actor, AuditAction.ROLE_CREATED, role))
                .map(mapper::toResponse)
                .invoke(response -> log.info("Role '{}' created with id {}", response.name(), response.id())));
    }

    public Uni<List<Role>> resolve(Collection<String> rawNames) {
        List<String> names = RoleNames.normalize(rawNames);
        if (names.isEmpty()) {
            return Uni.createFrom().item(List::of);
        }

        return roles.findByNameIn(names).map(found -> {
            Map<String, Role> byName = found.stream()
                    .collect(Collectors.toMap(Role::getName, Function.identity()));

            List<String> missing = names.stream()
                    .filter(name -> !byName.containsKey(name))
                    .toList();
            if (!missing.isEmpty()) {
                throw new KeyMasterException(ErrorCode.UNKNOWN_ROLE,
                        "Unknown role(s): " + String.join(", ", missing));
            }
            return names.stream().map(byName::get).toList();
        });
    }

    /**
     * Назначает роли принципалу последовательно и пишет аудит на каждую новую связь.
     */
    public Uni<List<Role>> linkAll(Actor actor, Principal principal, List<Role> roles) {
        return Multi.createFrom().iterable(roles)
                .onItem().transformToUniAndConcatenate(role -> link(actor, principal, role))
                .collect().asList();
    }

    public Uni<Role> link(Actor actor, Principal principal, Role role) {
        return principalRoles.assign(principal.getId(), role.getId())
                .invoke(assigned -> log.debug("Role '{}' {} principal '{}'",
                        role.getName(), assigned ? "linked to" : "already linked to", principal.getLogin()))
                .chain(assigned -> assigned
                        ? audits.recordPrincipal(actor, AuditAction.ROLE_ASSIGNED, principal,
                        AuditDetails.role(role))
                        : Uni.createFrom().voidItem())
                .replaceWith(role);
    }
}
