package ru.zeker.keymaster.repository;

import io.quarkus.hibernate.reactive.panache.PanacheQuery;
import io.quarkus.hibernate.reactive.panache.PanacheRepositoryBase;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import ru.zeker.keymaster.domain.entity.RoleRule;
import ru.zeker.keymaster.dto.response.PageResponse;
import ru.zeker.keymaster.util.ReactivePagination;

import java.util.List;
import java.util.UUID;

@ApplicationScoped
public class RoleRuleRepository implements PanacheRepositoryBase<RoleRule, UUID> {

    public Uni<RoleRule> create(RoleRule rule) {
        return PersistenceErrors.translate(persistAndFlush(rule));
    }

    public Uni<PageResponse<RoleRule>> findByRoleId(UUID roleId, String service, int page, int size) {
        PanacheQuery<RoleRule> query = service == null
                ? find("role.id = ?1 order by service, path, method", roleId)
                : find("role.id = ?1 and service = ?2 order by path, method", roleId, service);
        return ReactivePagination.paginate(query, page, size);
    }

    public Uni<List<String>> findPathsByRoleId(UUID roleId) {
        return find("select rr.path from RoleRule rr where rr.role.id = ?1 order by rr.path", roleId)
                .project(String.class)
                .list();
    }

    public Uni<RoleRule> findByIdAndRoleId(UUID id, UUID roleId) {
        return find("id = ?1 and role.id = ?2", id, roleId).firstResult();
    }

    public Uni<Long> removeByIdAndRoleId(UUID id, UUID roleId) {
        return delete("id = ?1 and role.id = ?2", id, roleId);
    }

    public Uni<List<RoleRule>> findAllForRules() {
        return find("""
                select rr
                from RoleRule rr
                join fetch rr.role
                order by rr.role.name, rr.service, rr.path, rr.method
                """).list();
    }
}
