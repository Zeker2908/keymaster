package ru.zeker.keymaster.repository;

import io.quarkus.hibernate.reactive.panache.PanacheRepositoryBase;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import ru.zeker.keymaster.domain.entity.RoleDelegation;
import ru.zeker.keymaster.domain.entity.RoleDelegationId;

import java.util.Collection;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

@ApplicationScoped
public class RoleDelegationRepository implements PanacheRepositoryBase<RoleDelegation, RoleDelegationId> {

    public Uni<List<String>> findAssignableRolesByManagerNames(Collection<String> managerNames) {
        if (managerNames == null || managerNames.isEmpty()) {
            return Uni.createFrom().item(List::of);
        }

        return find("""
                        select distinct d.assignableRole.name
                        from RoleDelegation d
                        where d.managerRole.name in ?1
                        order by d.assignableRole.name
                        """, List.copyOf(managerNames))
                .project(String.class)
                .list();
    }

    public Uni<List<String>> findAssignableRolesByManagerId(UUID managerRoleId) {
        return find("""
                        select d.assignableRole.name
                        from RoleDelegation d
                        where d.managerRole.id = ?1
                        order by d.assignableRole.name
                        """, managerRoleId)
                .project(String.class)
                .list();
    }

    public Uni<List<String>> findManagerRoleNamesByAssignableRoleId(UUID assignableRoleId) {
        return find("""
                        select d.managerRole.name
                        from RoleDelegation d
                        where d.assignableRole.id = ?1
                        order by d.managerRole.name
                        """, assignableRoleId)
                .project(String.class)
                .list();
    }

    public Uni<Boolean> existsByManagerRoleId(UUID managerRoleId) {
        return find("managerRole.id = ?1", managerRoleId)
                .firstResult()
                .map(Objects::nonNull);
    }

    public Uni<Boolean> existsByAssignableRoleId(UUID assignableRoleId) {
        return find("assignableRole.id = ?1", assignableRoleId)
                .firstResult()
                .map(Objects::nonNull);
    }

    public Uni<Boolean> add(UUID managerRoleId, UUID assignableRoleId) {
        return getSession()
                .chain(session -> session.createNativeQuery("""
                                INSERT INTO {h-schema}role_delegation (manager_role_id, assignable_role_id)
                                VALUES (:managerRoleId, :assignableRoleId)
                                ON CONFLICT (manager_role_id, assignable_role_id) DO NOTHING
                                """)
                        .setParameter("managerRoleId", managerRoleId)
                        .setParameter("assignableRoleId", assignableRoleId)
                        .executeUpdate())
                .map(rows -> rows > 0);
    }

    public Uni<Long> remove(UUID managerRoleId, UUID assignableRoleId) {
        return delete("managerRole.id = ?1 and assignableRole.id = ?2", managerRoleId, assignableRoleId);
    }
}
