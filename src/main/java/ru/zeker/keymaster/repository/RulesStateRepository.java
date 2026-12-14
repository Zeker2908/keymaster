package ru.zeker.keymaster.repository;

import io.quarkus.hibernate.reactive.panache.PanacheRepositoryBase;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.persistence.LockModeType;
import ru.zeker.keymaster.domain.entity.RulesState;

import java.util.List;

@ApplicationScoped
public class RulesStateRepository implements PanacheRepositoryBase<RulesState, Short> {

    private static final String SNAPSHOT_SQL = """
            SELECT s.version,
                   x.kind,
                   x.role_name,
                   x.method,
                   x.path
            FROM {h-schema}rules_state s
            LEFT JOIN (
                SELECT 'role' AS kind, r.name AS role_name, rr.method, rr.path
                FROM {h-schema}role_rule rr
                JOIN {h-schema}role r ON r.id = rr.role_id
                UNION ALL
                SELECT 'public' AS kind, NULL::text AS role_name, pr.method, pr.path
                FROM {h-schema}public_rule pr
            ) x ON true
            WHERE s.id = 1
            ORDER BY (x.kind = 'public'), x.role_name, x.path, x.method
            """;

    private static final String BUMP_SQL = """
            UPDATE {h-schema}rules_state
            SET version = version + 1,
                updated_at = now()
            WHERE id = 1
            RETURNING version
            """;

    public Uni<RulesState> lock() {
        return find("id = ?1", RulesState.SINGLETON_ID)
                .withLock(LockModeType.PESSIMISTIC_WRITE)
                .firstResult();
    }

    public Uni<Long> bumpVersion() {
        return getSession()
                .chain(session -> session.createNativeQuery(BUMP_SQL, Long.class)
                        .getSingleResultOrNull());
    }

    /**
     * Один SQL-оператор: версия и все правила в согласованном снимке.
     * При отсутствии правил возвращается одна строка с версией и NULL-полями правила.
     */
    public Uni<List<Object[]>> snapshot() {
        return getSession()
                .chain(session -> session.createNativeQuery(SNAPSHOT_SQL, Object[].class)
                        .getResultList());
    }
}
