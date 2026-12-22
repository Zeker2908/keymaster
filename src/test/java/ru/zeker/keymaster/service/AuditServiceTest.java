package ru.zeker.keymaster.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.smallrye.mutiny.Uni;
import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.domain.AuditAction;
import ru.zeker.keymaster.domain.PrincipalKind;
import ru.zeker.keymaster.domain.context.Actor;
import ru.zeker.keymaster.domain.entity.AuditLog;
import ru.zeker.keymaster.domain.entity.Principal;
import ru.zeker.keymaster.domain.entity.Role;
import ru.zeker.keymaster.domain.entity.SigningKey;
import ru.zeker.keymaster.repository.AuditRepository;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class AuditServiceTest {

    private static final Pattern SNAKE_CASE = Pattern.compile("^[a-z]+(?:_[a-z]+)*$");

    @Test
    void targetTypesUseUnifiedSnakeCaseFormat() {
        AuditRepository repository = mock(AuditRepository.class);
        List<AuditLog> persisted = new ArrayList<>();
        when(repository.persist(any(AuditLog.class))).thenAnswer(invocation -> {
            AuditLog audit = invocation.getArgument(0);
            persisted.add(audit);
            return Uni.createFrom().item(audit);
        });

        AuditService auditService = new AuditService(repository, new ObjectMapper());
        Actor actor = Actor.SYSTEM;
        Map<String, Object> details = Map.of("test", true);
        UUID userId = UUID.randomUUID();
        UUID clientId = UUID.randomUUID();
        UUID roleId = UUID.randomUUID();
        UUID ruleId = UUID.randomUUID();

        Principal user = mock(Principal.class);
        when(user.getId()).thenReturn(userId);
        when(user.getKind()).thenReturn(PrincipalKind.USER);

        Principal client = mock(Principal.class);
        when(client.getId()).thenReturn(clientId);
        when(client.getKind()).thenReturn(PrincipalKind.CLIENT);

        Role role = mock(Role.class);
        when(role.getId()).thenReturn(roleId);

        SigningKey key = mock(SigningKey.class);
        when(key.getKid()).thenReturn("kid");

        auditService.recordUser(actor, AuditAction.USER_CREATED, user, details).await().indefinitely();
        auditService.recordClient(actor, AuditAction.CLIENT_CREATED, client, details).await().indefinitely();
        auditService.recordRole(actor, AuditAction.ROLE_CREATED, role, details).await().indefinitely();
        auditService.recordKey(actor, AuditAction.KEY_CREATED, key, details).await().indefinitely();
        auditService.recordKey(actor, AuditAction.KEY_RESCHEDULED, "kid", details).await().indefinitely();
        auditService.recordRoleRule(actor, AuditAction.ROLE_RULE_ADDED, ruleId, details).await().indefinitely();
        auditService.recordPublicRule(actor, AuditAction.PUBLIC_RULE_ADDED, ruleId, details).await().indefinitely();

        assertEquals(
                List.of("user", "client", "role", "signing_key", "signing_key", "role_rule", "public_rule"),
                persisted.stream().map(AuditLog::getTargetType).toList());
        for (AuditLog audit : persisted) {
            assertTrue(SNAKE_CASE.matcher(audit.getTargetType()).matches(),
                    () -> "audit target type must be snake_case: " + audit.getTargetType());
        }
    }
}
