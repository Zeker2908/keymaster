package ru.zeker.keymaster.repository;

import io.quarkus.hibernate.reactive.panache.PanacheRepositoryBase;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.persistence.LockModeType;
import ru.zeker.keymaster.domain.entity.RulesState;
import ru.zeker.keymaster.domain.rules.RuleRow;

import java.util.List;

@ApplicationScoped
public class RulesStateRepository implements PanacheRepositoryBase<RulesState, Short> {

    private static final String SNAPSHOT_SQL = """
            SELECT s.version,
                   x.kind,
                   x.role_name,
                   x.service,
                   x.method,
                   x.path
            FROM {h-schema}rules_state s
            LEFT JOIN (
                SELECT 'role' AS kind, r.name AS role_name, rr.service, rr.method, rr.path
                FROM {h-schema}role_rule rr
                JOIN {h-schema}role r ON r.id = rr.role_id
                WHERE rr.service = :service

                UNION ALL

                SELECT 'public' AS kind, NULL::text AS role_name, pr.service, pr.method, pr.path
                FROM {h-schema}public_rule pr
                WHERE pr.service = :service
            ) x ON true
            WHERE s.id = 1
            ORDER BY (x.kind = 'public'), x.role_name, x.service, x.path, x.method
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

    public Uni<List<RuleRow>> snapshot(String service) {
        return getSession()
                .chain(session -> session.createNativeQuery(SNAPSHOT_SQL, Object[].class)
                        .setParameter("service", service)
                        .getResultList()
                        .map(rows -> rows.stream()
                                .map(RulesStateRepository::toRuleRow)
                                .toList()));
    }

    private static RuleRow toRuleRow(Object[] row) {
        if (row.length != 6) {
            throw new IllegalStateException("Unexpected rules snapshot projection");
        }

        return new RuleRow(
                ((Number) row[0]).longValue(),
                (String) row[1],
                (String) row[2],
                (String) row[3],
                (String) row[4],
                (String) row[5]
        );
    }
}
