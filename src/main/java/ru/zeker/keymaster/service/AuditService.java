package ru.zeker.keymaster.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import lombok.RequiredArgsConstructor;
import ru.zeker.keymaster.domain.AuditAction;
import ru.zeker.keymaster.domain.PrincipalKind;
import ru.zeker.keymaster.domain.context.Actor;
import ru.zeker.keymaster.domain.entity.AuditLog;
import ru.zeker.keymaster.domain.entity.Principal;
import ru.zeker.keymaster.domain.entity.Role;
import ru.zeker.keymaster.domain.entity.SigningKey;
import ru.zeker.keymaster.repository.AuditRepository;

import java.util.Map;
import java.util.UUID;

@ApplicationScoped
@RequiredArgsConstructor
public class AuditService {

    private static final String USER = "user";
    private static final String CLIENT = "client";
    private static final String ROLE = "role";
    private static final String KEY = "signing_key";
    private static final String ROLE_RULE = "role_rule";
    private static final String PUBLIC_RULE = "public_rule";

    private final AuditRepository audits;
    private final ObjectMapper mapper;

    public Uni<Void> recordUser(Actor actor, AuditAction action, Principal principal, Map<String, ?> details) {
        return record(actor, action, USER, principal.getId().toString(), details);
    }

    public Uni<Void> recordClient(Actor actor, AuditAction action, Principal client, Map<String, ?> details) {
        return record(actor, action, CLIENT, client.getId().toString(), details);
    }

    public Uni<Void> recordPrincipal(Actor actor, AuditAction action, Principal principal, Map<String, ?> details) {
        return principal.getKind() == PrincipalKind.CLIENT
                ? recordClient(actor, action, principal, details)
                : recordUser(actor, action, principal, details);
    }

    public Uni<Void> recordRole(Actor actor, AuditAction action, Role role, Map<String, ?> details) {
        return record(actor, action, ROLE, role.getId().toString(), details);
    }

    public Uni<Void> recordKey(Actor actor, AuditAction action, SigningKey signingKey, Map<String, ?> details) {
        return recordKey(actor, action, signingKey.getKid(), details);
    }

    public Uni<Void> recordKey(Actor actor, AuditAction action, String kid, Map<String, ?> details) {
        return record(actor, action, KEY, kid, details);
    }

    public Uni<Void> recordRoleRule(Actor actor, AuditAction action, UUID ruleId, Map<String, ?> details) {
        return record(actor, action, ROLE_RULE, ruleId.toString(), details);
    }

    public Uni<Void> recordPublicRule(Actor actor, AuditAction action, UUID ruleId, Map<String, ?> details) {
        return record(actor, action, PUBLIC_RULE, ruleId.toString(), details);
    }

    public Uni<Void> record(
            Actor actor,
            AuditAction action,
            String targetType,
            String targetId,
            Map<String, ?> details
    ) {
        AuditLog e = AuditLog.builder()
                .actorId(actor != null ? actor.userId() : null)
                .action(action.code())
                .targetType(targetType)
                .targetId(targetId)
                .details(mapper.valueToTree(details))
                .requestId(actor != null ? actor.requestId() : null)
                .build();
        return audits.persist(e).replaceWithVoid();
    }
}
