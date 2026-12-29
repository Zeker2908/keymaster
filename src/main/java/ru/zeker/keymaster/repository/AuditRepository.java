package ru.zeker.keymaster.repository;

import io.quarkus.hibernate.reactive.panache.PanacheQuery;
import io.quarkus.hibernate.reactive.panache.PanacheRepositoryBase;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import ru.zeker.keymaster.domain.entity.AuditLog;
import ru.zeker.keymaster.dto.response.PageResponse;
import ru.zeker.keymaster.util.ReactivePagination;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@ApplicationScoped
public class AuditRepository implements PanacheRepositoryBase<AuditLog, Long> {

    public Uni<PageResponse<AuditLog>> search(
            String action,
            UUID actorId,
            String targetType,
            Instant from,
            Instant to,
            int page,
            int size
    ) {
        StringBuilder where = new StringBuilder();
        Map<String, Object> params = new HashMap<>();

        append(where, "action = :action", params, "action", action);
        append(where, "actorId = :actorId", params, "actorId", actorId);
        append(where, "targetType = :targetType", params, "targetType", targetType);
        append(where, "at >= :from", params, "from", from);
        append(where, "at <= :to", params, "to", to);

        PanacheQuery<AuditLog> query = where.isEmpty()
                ? find("order by at desc, id desc")
                : find(where + " order by at desc, id desc", params);

        return ReactivePagination.paginate(query, page, size);
    }

    public Uni<List<AuditLog>> findRecent(int limit) {
        return find("order by at desc, id desc")
                .page(0, limit)
                .list();
    }

    private static void append(
            StringBuilder where,
            String condition,
            Map<String, Object> params,
            String name,
            Object value
    ) {
        if (value == null) {
            return;
        }
        if (!where.isEmpty()) {
            where.append(" and ");
        }
        where.append(condition);
        params.put(name, value);
    }
}
