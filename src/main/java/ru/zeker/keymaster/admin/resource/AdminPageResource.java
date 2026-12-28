package ru.zeker.keymaster.admin.resource;

import io.smallrye.mutiny.Uni;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import ru.zeker.keymaster.admin.http.AdminHttp;
import ru.zeker.keymaster.admin.service.AdminQueryService;
import ru.zeker.keymaster.admin.view.AuditLogView;
import ru.zeker.keymaster.admin.view.DelegationGroupView;
import ru.zeker.keymaster.admin.view.DelegationView;
import ru.zeker.keymaster.admin.view.RoleRuleView;
import ru.zeker.keymaster.admin.view.RoleView;
import ru.zeker.keymaster.admin.view.RuleReminderView;
import ru.zeker.keymaster.config.SigningConfig;
import ru.zeker.keymaster.domain.Algorithm;
import ru.zeker.keymaster.domain.AuditAction;
import ru.zeker.keymaster.domain.PrincipalKind;
import ru.zeker.keymaster.dto.response.PageResponse;
import ru.zeker.keymaster.dto.response.PrincipalResponse;
import ru.zeker.keymaster.dto.response.RoleResponse;
import ru.zeker.keymaster.dto.response.SigningKeyResponse;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyMasterException;
import ru.zeker.keymaster.service.PrincipalService;
import ru.zeker.keymaster.service.key.SigningKeyService;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

@ApplicationScoped
public class AdminPageResource {

    private static final int PAGE_SIZE = 20;

    private final AdminQueryService queries;
    private final PrincipalService principals;
    private final SigningKeyService signingKeys;
    private final SigningConfig signingConfig;
    private final AdminHttp http;

    public AdminPageResource(
            AdminQueryService queries,
            PrincipalService principals,
            SigningKeyService signingKeys,
            SigningConfig signingConfig,
            AdminHttp http
    ) {
        this.queries = queries;
        this.principals = principals;
        this.signingKeys = signingKeys;
        this.signingConfig = signingConfig;
        this.http = http;
    }

    public void dashboard(RoutingContext ctx) {
        http.execute(ctx, queries.dashboard()
                .flatMap(view -> {
                    Map<String, Object> data = base("dashboard", "Dashboard",
                            "Live operational overview of KeyMaster");
                    data.put("dashboard", view);
                    return http.renderPage(ctx, "admin/dashboard", data);
                }));
    }

    public void usersPage(RoutingContext ctx) {
        handlePrincipals(ctx, PrincipalKind.USER, false);
    }

    public void usersContent(RoutingContext ctx) {
        handlePrincipals(ctx, PrincipalKind.USER, true);
    }

    public void clientsPage(RoutingContext ctx) {
        handlePrincipals(ctx, PrincipalKind.CLIENT, false);
    }

    public void clientsContent(RoutingContext ctx) {
        handlePrincipals(ctx, PrincipalKind.CLIENT, true);
    }

    private void handlePrincipals(RoutingContext ctx, PrincipalKind kind, boolean fragment) {
        String search = blankToNull(ctx.request().getParam("search"));
        int page = http.parsePage(ctx.request().getParam("page"));

        Uni<PageResponse<PrincipalResponse>> pageUni = kind == PrincipalKind.USER
                ? queries.listUsers(search, page, PAGE_SIZE)
                : queries.listClients(search, page, PAGE_SIZE);

        Uni<Void> render = queries.listRoles().flatMap(roles -> {
            List<RoleView> availableRoles = roles.stream()
                    .filter(role -> kind == PrincipalKind.CLIENT
                            ? !role.protectedRole()
                            : !role.account())
                    .toList();

            return pageUni.flatMap(result -> {
                boolean users = kind == PrincipalKind.USER;
                Map<String, Object> data = base(
                        users ? "users" : "clients",
                        users ? "Users" : "API Clients",
                        users
                                ? "Create accounts, manage roles, block access and reset passwords"
                                : "Manage machine identities, rotate secrets and control access"
                );
                data.put("kind", users ? "users" : "clients");
                data.put("isUser", users);
                data.put("principalKind", kind.name());
                data.put("items", result);
                data.put("availableRoles", availableRoles);
                data.put("search", search == null ? "" : search);
                LinkedHashMap<String, String> queryParams = new LinkedHashMap<>();
                queryParams.put("search", search);
                data.put("query", AdminHttp.query(queryParams));
                data.put("contentUrl", "/admin/" + (users ? "users" : "clients") + "/content");
                data.put("pageUrl", users ? "/admin/users" : "/admin/clients");
                data.put("createUrl", users ? "/admin/users" : "/admin/clients");
                putPagination(data, result, "");

                return fragment
                        ? http.renderFragment(ctx, "admin/fragments/principals-content", data)
                        : http.renderPage(ctx, "admin/principals", data);
            });
        });

        http.execute(ctx, render);
    }

    public void principalPage(RoutingContext ctx) {
        UUID id;
        try {
            id = UUID.fromString(ctx.pathParam("id"));
        } catch (RuntimeException e) {
            http.execute(ctx, http.pageFailure(ctx, new KeyMasterException(ErrorCode.PRINCIPAL_NOT_FOUND)));
            return;
        }

        Uni<Void> render = principals.getPrincipalById(id).flatMap(principal -> {
            boolean user = principal.kind() == PrincipalKind.USER;
            return queries.listRoles().flatMap(roles -> {
                List<RoleView> availableRoles = roles.stream()
                        .filter(role -> user ? !role.account() : !role.protectedRole())
                        .toList();
                Set<String> principalRoleNames = principal.roles().stream()
                        .map(RoleResponse::name)
                        .collect(Collectors.toSet());
                return queries.delegationRuleReminders().flatMap(reminders -> {
                    List<RuleReminderView> ruleReminders = reminders.stream()
                            .filter(reminder -> principalRoleNames.contains(reminder.role()))
                            .toList();
                    Map<String, Object> data = base(
                            user ? "users" : "clients",
                            principal.login(),
                            (user ? "User" : "API client") + " · " + principal.id()
                    );
                    data.put("principal", principal);
                    data.put("isUser", user);
                    data.put("kind", user ? "users" : "clients");
                    data.put("availableRoles", availableRoles);
                    data.put("ruleReminders", ruleReminders);
                    data.put("backUrl", user ? "/admin/users" : "/admin/clients");
                    data.put("backLabel", user ? "Back to users" : "Back to API clients");
                    return http.renderPage(ctx, "admin/principal-detail", data);
                });
            });
        });

        http.execute(ctx, render);
    }

    public void rolesPage(RoutingContext ctx) {
        Uni<Void> render = queries.listRoles().flatMap(roles ->
                queries.listDelegations().flatMap(delegations ->
                        queries.delegationRuleReminders().flatMap(ruleReminders -> {
                            Map<String, Object> data = base(
                                    "roles",
                                    "Roles & Delegations",
                                    "Define roles, inspect grants and control who can delegate access"
                            );
                            data.put("roles", roles);
                            data.put("delegations", delegations);
                            data.put("delegationRuleReminders", ruleReminders);
                            data.put("delegationGroups", groups(delegations));
                            data.put("delegationRoles",
                                    roles.stream().filter(role -> !role.protectedRole()).toList());
                            return http.renderPage(ctx, "admin/roles", data);
                        })));

        http.execute(ctx, render);
    }

    public void rulesPage(RoutingContext ctx) {
        loadRules(ctx, false);
    }

    public void rulesContent(RoutingContext ctx) {
        loadRules(ctx, true);
    }

    private void loadRules(RoutingContext ctx, boolean fragment) {
        String role = blankToNull(ctx.request().getParam("role"));
        String roleService = blankToNull(ctx.request().getParam("roleService"));
        int rolePage = http.parsePage(ctx.request().getParam("rolePage"));
        String publicService = blankToNull(ctx.request().getParam("publicService"));
        int publicPage = http.parsePage(ctx.request().getParam("publicPage"));

        Uni<Void> render = queries.listRoles()
                .flatMap(roles -> queries.listRoleRules(role, roleService, rolePage, PAGE_SIZE)
                        .flatMap(roleRules -> queries.listPublicRules(publicService, publicPage, PAGE_SIZE)
                                .flatMap(publicRules -> queries.roleRuleServices()
                                        .flatMap(roleServices -> queries.publicRuleServices()
                                                .flatMap(publicServices -> {
                                                    Map<String, Object> data = base(
                                                            "rules",
                                                            "Access Rules",
                                                            "Role grants and public endpoints across gateway services"
                                                    );
                                                    data.put("allRoles", roles);
                                                    data.put("assignableRoles",
                                                            roles.stream().filter(r -> !r.protectedRole()).toList());
                                                    data.put("roleFilter", role == null ? "" : role);
                                                    data.put("roleService", roleService == null ? "" : roleService);
                                                    data.put("publicService", publicService == null ? "" : publicService);
                                                    data.put("roleRules", roleRules);
                                                    data.put("publicRules", publicRules);
                                                    data.put("roleServices", roleServices);
                                                    data.put("publicServices", publicServices);

                                                    LinkedHashMap<String, String> roleParams = new LinkedHashMap<>();
                                                    roleParams.put("role", role);
                                                    roleParams.put("roleService", roleService);
                                                    roleParams.put("publicService", publicService);
                                                    roleParams.put("publicPage", Integer.toString(publicPage));
                                                    data.put("roleQuery", AdminHttp.query(roleParams));
                                                    putPagination(data, roleRules, "role");

                                                    LinkedHashMap<String, String> publicParams = new LinkedHashMap<>();
                                                    publicParams.put("publicService", publicService);
                                                    publicParams.put("role", role);
                                                    publicParams.put("roleService", roleService);
                                                    publicParams.put("rolePage", Integer.toString(rolePage));
                                                    data.put("publicQuery", AdminHttp.query(publicParams));
                                                    putPagination(data, publicRules, "public");

                                                    return fragment
                                                            ? http.renderFragment(ctx, "admin/fragments/rules-content", data)
                                                            : http.renderPage(ctx, "admin/rules", data);
                                                })))));

        http.execute(ctx, render);
    }

    public void keysPage(RoutingContext ctx) {
        http.execute(ctx, signingKeys.list()
                .flatMap(views -> {
                    List<SigningKeyResponse> keys = views.stream().map(SigningKeyResponse::from).toList();
                    Map<String, Object> data = base(
                            "keys",
                            "Signing Keys",
                            "Public metadata and lifecycle of JWT signing keys — no private material is exposed"
                    );
                    data.put("keys", keys);
                    data.put("allowedAlgorithms", signingConfig.allowedAlgorithms());
                    data.put("defaultAlgorithm", signingConfig.algorithm());
                    return http.renderPage(ctx, "admin/keys", data);
                }));
    }

    public void auditPage(RoutingContext ctx) {
        loadAudit(ctx, false);
    }

    public void auditContent(RoutingContext ctx) {
        loadAudit(ctx, true);
    }

    private void loadAudit(RoutingContext ctx, boolean fragment) {
        String action = blankToNull(ctx.request().getParam("action"));
        String actorRaw = blankToNull(ctx.request().getParam("actor"));
        String targetType = blankToNull(ctx.request().getParam("targetType"));
        String fromRaw = blankToNull(ctx.request().getParam("from"));
        String toRaw = blankToNull(ctx.request().getParam("to"));
        int page = http.parsePage(ctx.request().getParam("page"));

        UUID actorId = null;
        if (actorRaw != null) {
            actorId = http.parseUuid(actorRaw).orElse(new UUID(0L, 0L));
        }
        var from = http.parseDayStart(fromRaw, false);
        var to = http.parseDayStart(toRaw, true);

        Uni<Void> render = queries.searchAudit(action, actorId, targetType, from, to, page, PAGE_SIZE)
                .flatMap(result -> {
                    Map<String, Object> data = base(
                            "audit",
                            "Audit Log",
                            "Append-only trail of administrative and scheduled changes"
                    );
                    data.put("auditPage", result);
                    data.put("actions", Arrays.stream(AuditAction.values()).map(AuditAction::code).toList());
                    data.put("targetTypes", List.of(
                            "user", "client", "role", "signing_key", "role_rule", "public_rule"
                    ));
                    data.put("action", action == null ? "" : action);
                    data.put("actor", actorRaw == null ? "" : actorRaw);
                    data.put("targetType", targetType == null ? "" : targetType);
                    data.put("from", fromRaw == null ? "" : fromRaw);
                    data.put("to", toRaw == null ? "" : toRaw);
                    LinkedHashMap<String, String> params = new LinkedHashMap<>();
                    params.put("action", action);
                    params.put("actor", actorRaw);
                    params.put("targetType", targetType);
                    params.put("from", fromRaw);
                    params.put("to", toRaw);
                    data.put("query", AdminHttp.query(params));
                    data.put("contentUrl", "/admin/audit/content");
                    putPagination(data, result, "");

                    return fragment
                            ? http.renderFragment(ctx, "admin/fragments/audit-content", data)
                            : http.renderPage(ctx, "admin/audit", data);
                });

        http.execute(ctx, render);
    }

    private static Map<String, Object> base(String active, String pageTitle, String pageSubtitle) {
        Map<String, Object> data = new HashMap<>();
        data.put("active", active);
        data.put("pageTitle", pageTitle);
        data.put("pageSubtitle", pageSubtitle);
        return data;
    }

    private static List<DelegationGroupView> groups(List<DelegationView> delegations) {
        LinkedHashMap<String, List<String>> grouped = new LinkedHashMap<>();
        for (DelegationView delegation : delegations) {
            grouped.computeIfAbsent(delegation.manager(), ignored -> new ArrayList<>())
                    .add(delegation.assignable());
        }
        List<DelegationGroupView> result = new ArrayList<>();
        grouped.forEach((manager, assignable) -> result.add(new DelegationGroupView(manager, List.copyOf(assignable))));
        return result;
    }

    private static void putPagination(Map<String, Object> data, PageResponse<?> page, String prefix) {
        int current = page.page();
        int totalPages = page.totalPages();
        data.put(key(prefix, "Page"), current);
        data.put(key(prefix, "PageNumber"), current + 1);
        data.put(key(prefix, "Size"), page.size());
        data.put(key(prefix, "TotalElements"), page.totalElements());
        data.put(key(prefix, "TotalPages"), totalPages);
        data.put(key(prefix, "HasPrev"), current > 0);
        data.put(key(prefix, "HasNext"), current + 1 < totalPages);
        data.put(key(prefix, "PrevPage"), Math.max(0, current - 1));
        data.put(key(prefix, "NextPage"), current + 1);
    }

    private static String key(String prefix, String suffix) {
        if (prefix == null || prefix.isEmpty()) {
            return Character.toLowerCase(suffix.charAt(0)) + suffix.substring(1);
        }
        return prefix + suffix;
    }

    private static String blankToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }
}
