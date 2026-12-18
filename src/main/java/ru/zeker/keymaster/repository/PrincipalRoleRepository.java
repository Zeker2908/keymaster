package ru.zeker.keymaster.repository;

import io.quarkus.hibernate.reactive.panache.PanacheRepositoryBase;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import ru.zeker.keymaster.domain.PrincipalStatus;
import ru.zeker.keymaster.domain.entity.PrincipalRole;
import ru.zeker.keymaster.domain.entity.PrincipalRoleId;
import ru.zeker.keymaster.domain.entity.Role;

import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.stream.Collectors;

@ApplicationScoped
public class PrincipalRoleRepository implements PanacheRepositoryBase<PrincipalRole, PrincipalRoleId> {

    public Uni<List<Role>> findRolesByPrincipalId(UUID principalId) {
        return find("select pr.role from PrincipalRole pr where pr.principal.id = ?1 order by pr.role.name",
                principalId)
                .project(Role.class)
                .list();
    }

    public Uni<Map<UUID, List<Role>>> findRolesByPrincipalIds(Collection<UUID> principalIds) {
        if (principalIds.isEmpty()) {
            return Uni.createFrom().item(Map.of());
        }

        return find("""
                        select pr
                        from PrincipalRole pr
                        join fetch pr.role
                        where pr.id.principalId in ?1
                        order by pr.role.name
                        """, principalIds)
                .list()
                .map(links -> links.stream().collect(Collectors.groupingBy(
                        link -> link.getId().getPrincipalId(),
                        Collectors.mapping(PrincipalRole::getRole, Collectors.toList()))));
    }

    public Uni<Boolean> existsByPrincipalIdAndRoleId(UUID principalId, UUID roleId) {
        return find("principal.id = ?1 and role.id = ?2", principalId, roleId)
                .firstResult()
                .map(Objects::nonNull);
    }

    public Uni<Boolean> assign(UUID principalId, UUID roleId) {
        return getSession()
                .chain(session -> session.createNativeQuery("""
                                INSERT INTO {h-schema}principal_role (principal_id, role_id)
                                VALUES (:principalId, :roleId)
                                ON CONFLICT (principal_id, role_id) DO NOTHING
                                """)
                        .setParameter("principalId", principalId)
                        .setParameter("roleId", roleId)
                        .executeUpdate())
                .map(rows -> rows > 0);
    }

    public Uni<Boolean> existsActiveAdmin() {
        return find("role.name = ?1 and principal.status = ?2", Role.ADMIN_ROLE, PrincipalStatus.ACTIVE)
                .firstResult()
                .map(Objects::nonNull);
    }

    public Uni<Long> countActiveByRoleIdExcludingPrincipal(UUID roleId, UUID principalId) {
        return count("role.id = ?1 and principal.status = ?2 and principal.id <> ?3",
                roleId, PrincipalStatus.ACTIVE, principalId);
    }

    public Uni<Long> deleteByPrincipalIdAndRoleId(UUID principalId, UUID roleId) {
        return delete("principal.id = ?1 and role.id = ?2", principalId, roleId);
    }
}
