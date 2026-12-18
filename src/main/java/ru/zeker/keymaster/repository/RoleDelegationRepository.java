package ru.zeker.keymaster.repository;

import io.quarkus.hibernate.reactive.panache.PanacheRepositoryBase;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import ru.zeker.keymaster.domain.entity.Role;
import ru.zeker.keymaster.domain.entity.RoleDelegation;
import ru.zeker.keymaster.domain.entity.RoleDelegationId;

import java.util.Collection;
import java.util.List;
import java.util.UUID;

@ApplicationScoped
public class RoleDelegationRepository implements PanacheRepositoryBase<RoleDelegation, RoleDelegationId> {

    public Uni<List<Role>> findAssignableRolesByManagerNames(Collection<String> managerNames) {
        if (managerNames == null || managerNames.isEmpty()) {
            return Uni.createFrom().item(List::of);
        }

        return find("""
                        select d.assignableRole
                        from RoleDelegation d
                        where d.managerRole.name in ?1
                        order by d.assignableRole.name
                        """, List.copyOf(managerNames))
                .project(Role.class)
                .list();
    }

    public Uni<List<Role>> findAssignableRolesByManagerId(UUID managerRoleId) {
        return find("""
                        select d.assignableRole
                        from RoleDelegation d
                        where d.managerRole.id = ?1
                        order by d.assignableRole.name
                        """, managerRoleId)
                .project(Role.class)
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
        return count("managerRole.id = ?1", managerRoleId).map(count -> count > 0);
    }

    public Uni<Boolean> existsByAssignableRoleId(UUID assignableRoleId) {
        return count("assignableRole.id = ?1", assignableRoleId).map(count -> count > 0);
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
