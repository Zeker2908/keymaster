package ru.zeker.keymaster.repository;

import io.quarkus.hibernate.reactive.panache.PanacheQuery;
import io.quarkus.hibernate.reactive.panache.PanacheRepositoryBase;
import io.quarkus.panache.common.Sort;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.persistence.LockModeType;
import ru.zeker.keymaster.domain.PrincipalKind;
import ru.zeker.keymaster.domain.PrincipalStatus;
import ru.zeker.keymaster.domain.PrincipalWithSecret;
import ru.zeker.keymaster.domain.entity.Principal;
import ru.zeker.keymaster.domain.jwt.Subject;
import ru.zeker.keymaster.dto.response.PageResponse;
import ru.zeker.keymaster.util.ReactivePagination;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

@ApplicationScoped
public class PrincipalRepository implements PanacheRepositoryBase<Principal, UUID> {

    private static final String SUBJECT_SQL = """
            SELECT p.id,
                   c.secret_hash,
                   COALESCE(
                       (SELECT string_agg(r.name, ',' ORDER BY r.name)
                        FROM {h-schema}principal_role pr
                        JOIN {h-schema}role r ON r.id = pr.role_id
                        WHERE pr.principal_id = p.id),
                       ''
                   ) AS roles
            FROM {h-schema}principal p
            JOIN {h-schema}credential c ON c.principal_id = p.id
            WHERE %s
              AND p.kind = '%s'
              AND p.status = 'ACTIVE'
            """;

    public Uni<Principal> create(Principal principal) {
        return PersistenceErrors.translate(persistAndFlush(principal));
    }

    public Uni<Principal> findById(UUID id) {
        return find("id = ?1", id).firstResult();
    }

    public Uni<Principal> lockById(UUID id) {
        return find("id = ?1", id)
                .withLock(LockModeType.PESSIMISTIC_WRITE)
                .firstResult();
    }

    public Uni<PageResponse<Principal>> findAllPrincipals(int page, int size) {
        return ReactivePagination.paginate(
                findAll(Sort.by("login")),
                page,
                size
        );
    }

    public Uni<PageResponse<Principal>> findPrincipals(PrincipalKind kind, String search, int page, int size) {
        String normalized = search == null ? "" : search.trim().toLowerCase(Locale.ROOT);
        PanacheQuery<Principal> query = normalized.isEmpty()
                ? find("kind = ?1 order by login", kind)
                : find("kind = ?1 and lower(login) like ?2 order by login", kind, "%" + normalized + "%");
        return ReactivePagination.paginate(query, page, size);
    }

    public Uni<Long> countByKind(PrincipalKind kind) {
        return count("kind = ?1", kind);
    }

    public Uni<Long> countByKindAndStatus(PrincipalKind kind, PrincipalStatus status) {
        return count("kind = ?1 and status = ?2", kind, status);
    }

    public Uni<Subject> findSubjectByLogin(String login) {
        return findSubject(SUBJECT_SQL.formatted("p.login = :login", PrincipalKind.USER), "login", login);
    }

    public Uni<Subject> findClientSubjectByLogin(String login) {
        return findSubject(SUBJECT_SQL.formatted("p.login = :login", PrincipalKind.CLIENT), "login", login);
    }

    public Uni<Subject> findSubjectById(UUID id) {
        return findSubject(SUBJECT_SQL.formatted("p.id = :id", PrincipalKind.USER), "id", id);
    }

    public Uni<PrincipalWithSecret> findUserWithSecretById(UUID id) {
        return getSession()
                .chain(session -> session.createQuery("""
                            select p, c.secretHash
                            from Principal p
                            join Credential c on c.principalId = p.id
                            where p.id = :id
                              and p.kind = :kind
                              and p.status = :status
                            """, Object[].class)
                        .setParameter("id", id)
                        .setParameter("kind", PrincipalKind.USER)
                        .setParameter("status", PrincipalStatus.ACTIVE)
                        .setMaxResults(1)
                        .getSingleResultOrNull())
                .map(row -> row == null
                        ? null
                        : new PrincipalWithSecret((Principal) row[0], (String) row[1]));
    }

    private Uni<Subject> findSubject(String sql, String parameter, Object value) {
        return getSession()
                .chain(session -> session.createNativeQuery(sql, Object[].class)
                        .setParameter(parameter, value)
                        .getSingleResultOrNull())
                .map(PrincipalRepository::toSubject);
    }

    private static Subject toSubject(Object[] row) {
        return row == null ? null : new Subject(
                (UUID) row[0],
                (String) row[1],
                ((String) row[2]).isBlank()
                        ? List.of()
                        : Arrays.asList(((String) row[2]).split(","))
        );
    }
}
