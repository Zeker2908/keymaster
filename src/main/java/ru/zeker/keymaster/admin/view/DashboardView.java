package ru.zeker.keymaster.admin.view;

import io.quarkus.runtime.annotations.RegisterForReflection;

import java.util.List;

@RegisterForReflection
public record DashboardView(
        long usersTotal,
        long usersActive,
        long usersDisabled,
        long clientsTotal,
        long clientsActive,
        long clientsDisabled,
        long rolesTotal,
        long delegationsTotal,
        long roleRulesTotal,
        long publicRulesTotal,
        long keysTotal,
        long keysActive,
        long keysScheduled,
        long auditEntries,
        List<AuditLogView> recentAudit
) {
    public DashboardView {
        recentAudit = recentAudit == null ? List.of() : List.copyOf(recentAudit);
    }
}
