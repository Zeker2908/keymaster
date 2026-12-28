package ru.zeker.keymaster.repository;

import io.quarkus.hibernate.reactive.panache.PanacheQuery;
import io.quarkus.hibernate.reactive.panache.PanacheRepositoryBase;
import io.quarkus.panache.common.Page;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import ru.zeker.keymaster.domain.entity.RoleRule;
import ru.zeker.keymaster.dto.response.PageResponse;
import ru.zeker.keymaster.util.ReactivePagination;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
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

    public Uni<PageResponse<RoleRule>> findPage(String roleName, String service, int page, int size) {
        StringBuilder where = new StringBuilder();
        Map<String, Object> params = new HashMap<>();

        if (roleName != null) {
            where.append("rr.role.name = :role");
            params.put("role", roleName);
        }
        if (service != null) {
            if (!where.isEmpty()) {
                where.append(" and ");
            }
            where.append("rr.service = :service");
            params.put("service", service);
        }

        String suffix = where.isEmpty() ? "" : " where " + where;
        PanacheQuery<RoleRule> query = find(
                "select rr from RoleRule rr join fetch rr.role" + suffix
                        + " order by rr.role.name, rr.service, rr.path, rr.method",
                params);
        query.page(Page.of(page, size));

        return query.list()
                .chain(items -> countAdmin(roleName, service)
                        .map(total -> new PageResponse<>(
                                items,
                                page,
                                size,
                                total,
                                (int) Math.ceil((double) total / size)
                        )));
    }

    private Uni<Long> countAdmin(String roleName, String service) {
        StringBuilder where = new StringBuilder();
        Map<String, Object> params = new HashMap<>();

        if (roleName != null) {
            where.append("role.name = :role");
            params.put("role", roleName);
        }
        if (service != null) {
            if (!where.isEmpty()) {
                where.append(" and ");
            }
            where.append("service = :service");
            params.put("service", service);
        }

        if (where.isEmpty()) {
            return count();
        }
        return count(where.toString(), params);
    }

    public Uni<List<String>> findDistinctServices() {
        return find("select distinct rr.service from RoleRule rr order by rr.service")
                .project(String.class)
                .list();
    }
}
