package ru.zeker.keymaster.admin.resource;

import io.smallrye.mutiny.Uni;
import io.vertx.core.MultiMap;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validator;
import ru.zeker.keymaster.admin.http.AdminHttp;
import ru.zeker.keymaster.admin.service.AdminRequestContext;
import ru.zeker.keymaster.admin.service.AdminSessionService;
import ru.zeker.keymaster.admin.view.AdminBadRequestException;
import ru.zeker.keymaster.domain.Algorithm;
import ru.zeker.keymaster.domain.context.Actor;
import ru.zeker.keymaster.dto.request.AdminResetPasswordRequest;
import ru.zeker.keymaster.dto.request.NewClientRequest;
import ru.zeker.keymaster.dto.request.NewRoleRequest;
import ru.zeker.keymaster.dto.request.NewRuleRequest;
import ru.zeker.keymaster.dto.request.NewUserRequest;
import ru.zeker.keymaster.dto.request.ResetPasswordRequest;
import ru.zeker.keymaster.dto.response.ClientResponse;
import ru.zeker.keymaster.dto.response.ClientSecretResponse;
import ru.zeker.keymaster.service.ClientService;
import ru.zeker.keymaster.service.DelegationService;
import ru.zeker.keymaster.service.PrincipalService;
import ru.zeker.keymaster.service.RoleService;
import ru.zeker.keymaster.service.RuleService;
import ru.zeker.keymaster.service.key.SigningKeyService;
import ru.zeker.keymaster.util.Secrets;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Supplier;
import java.util.stream.Collectors;

@ApplicationScoped
public class AdminActionResource {

    private final PrincipalService principals;
    private final ClientService clients;
    private final RoleService roles;
    private final DelegationService delegations;
    private final RuleService rules;
    private final SigningKeyService signingKeys;
    private final AdminSessionService sessions;
    private final Validator validator;
    private final AdminHttp http;

    public AdminActionResource(
            PrincipalService principals,
            ClientService clients,
            RoleService roles,
            DelegationService delegations,
            RuleService rules,
            SigningKeyService signingKeys,
            AdminSessionService sessions,
            Validator validator,
            AdminHttp http
    ) {
        this.principals = principals;
        this.clients = clients;
        this.roles = roles;
        this.delegations = delegations;
        this.rules = rules;
        this.signingKeys = signingKeys;
        this.sessions = sessions;
        this.validator = validator;
        this.http = http;
    }

    public void createUser(RoutingContext ctx) {
        runMutation(ctx, "/admin/users", "flash.userCreated", () -> {
            char[] password = requiredRaw(ctx, "password", "Password").toCharArray();
            try {
                NewUserRequest request = validate(new NewUserRequest(
                        required(ctx, "login", "Login"),
                        password,
                        roles(ctx)
                ));
                return principals.create(actor(ctx), request)
                        .replaceWithVoid()
                        .onTermination().invoke(() -> Secrets.wipe(password));
            } catch (RuntimeException e) {
                Secrets.wipe(password);
                throw e;
            }
        });
    }

    public void assignRole(RoutingContext ctx) {
        runMutation(ctx, "/admin/users", "flash.roleAssigned", () -> {
            UUID id = principalId(ctx);
            String role = required(ctx, "role", "Role");
            return principals.assignRole(actor(ctx), id, role).replaceWithVoid();
        });
    }

    public void revokeRole(RoutingContext ctx) {
        runMutation(ctx, "/admin/users", "flash.roleRevoked", () -> {
            UUID id = principalId(ctx);
            String role = required(ctx, "role", "Role");
            return principals.revokeRole(actor(ctx), id, role).replaceWithVoid();
        });
    }

    public void disablePrincipal(RoutingContext ctx) {
        runMutation(ctx, "/admin/users", "flash.principalBlocked", () ->
                principals.disable(actor(ctx), principalId(ctx)).replaceWithVoid());
    }

    public void enablePrincipal(RoutingContext ctx) {
        runMutation(ctx, "/admin/users", "flash.principalUnblocked", () ->
                principals.enable(actor(ctx), principalId(ctx)).replaceWithVoid());
    }

    public void resetPassword(RoutingContext ctx) {
        runMutation(ctx, "/admin/users", "flash.passwordReset", () -> {
            UUID id = principalId(ctx);
            char[] password = requiredRaw(ctx, "newPassword", "New password").toCharArray();
            try {
                AdminResetPasswordRequest request = new AdminResetPasswordRequest(password);
                return principals.adminResetPassword(actor(ctx), session(ctx).roles(), id, request)
                        .onTermination().invoke(() -> Secrets.wipe(password));
            } catch (RuntimeException e) {
                Secrets.wipe(password);
                throw e;
            }
        });
    }

    public void changeOwnPassword(RoutingContext ctx) {
        char[] current = null;
        char[] replacement = null;
        char[] confirmation = null;
        Uni<Void> action;
        try {
            current = requiredRaw(ctx, "currentPassword", "Current password").toCharArray();
            replacement = requiredRaw(ctx, "newPassword", "New password").toCharArray();
            confirmation = requiredRaw(ctx, "confirmPassword", "Password confirmation").toCharArray();
            if (current.length > 128 || replacement.length > 128) {
                throw new AdminBadRequestException("Password is too long");
            }
            if (!java.util.Arrays.equals(replacement, confirmation)) {
                throw new AdminBadRequestException("New password and confirmation do not match");
            }
            if (java.util.Arrays.equals(current, replacement)) {
                throw new AdminBadRequestException("New password must be different from current password");
            }
            Secrets.wipe(confirmation);
            confirmation = null;

            char[] currentForWipe = current;
            char[] replacementForWipe = replacement;
            ResetPasswordRequest request = new ResetPasswordRequest(currentForWipe, replacementForWipe);
            action = principals.resetPassword(actor(ctx), request)
                    .onTermination().invoke(() -> {
                        Secrets.wipe(currentForWipe);
                        Secrets.wipe(replacementForWipe);
                    })
                    .chain(() -> sessions.logoutQuietly(http.sessionCookie(ctx)))
                    .flatMap(ignored -> passwordChanged(ctx));
        } catch (RuntimeException e) {
            Secrets.wipe(current);
            Secrets.wipe(replacement);
            Secrets.wipe(confirmation);
            http.execute(ctx, http.mutationFailure(ctx, e, "/admin"));
            return;
        }

        http.execute(ctx, action.onFailure().recoverWithUni(
                failure -> http.mutationFailure(ctx, failure, "/admin")));
    }

    private Uni<Void> passwordChanged(RoutingContext ctx) {
        ctx.response().putHeader("Set-Cookie", http.clearSessionCookie());
        if (http.isHtmx(ctx)) {
            ctx.response().setStatusCode(200);
            ctx.response().putHeader("HX-Redirect", "/login?passwordChanged=1");
            ctx.response().end();
        } else {
            http.redirect(ctx, "/login?passwordChanged=1", 303);
        }
        return Uni.createFrom().voidItem();
    }

    public void createClient(RoutingContext ctx) {
        runSecretMutation(ctx, "/admin/clients", () -> {
            NewClientRequest request = validate(new NewClientRequest(
                    required(ctx, "clientId", "Client ID"),
                    roles(ctx)
            ));
            return clients.create(actor(ctx), request)
                    .map(response -> new SecretResult(
                            "secret.clientCreatedTitle",
                            response.clientId(),
                            response.clientSecret(),
                            "secret.clientCreatedNote"
                    ));
        });
    }

    public void rotateClientSecret(RoutingContext ctx) {
        runSecretMutation(ctx, "/admin/clients", () -> {
            UUID id = principalId(ctx);
            return clients.rotateSecret(actor(ctx), id)
                    .map(response -> new SecretResult(
                            "secret.rotatedTitle",
                            response.clientId(),
                            response.clientSecret(),
                            "secret.rotatedNote"
                    ));
        });
    }

    public void createRole(RoutingContext ctx) {
        runMutation(ctx, "/admin/roles", "flash.roleCreated", () -> {
            NewRoleRequest request = validate(new NewRoleRequest(
                    required(ctx, "name", "Role name"),
                    required(ctx, "description", "Description")
            ));
            return roles.create(actor(ctx), request).replaceWithVoid();
        });
    }

    public void addDelegation(RoutingContext ctx) {
        runMutation(ctx, "/admin/roles", "flash.delegationAdded", () -> {
            String manager = required(ctx, "manager", "Manager role");
            String assignable = required(ctx, "assignable", "Assignable role");
            return delegations.add(actor(ctx), manager, assignable).replaceWithVoid();
        });
    }

    public void removeDelegation(RoutingContext ctx) {
        runMutation(ctx, "/admin/roles", "flash.delegationRemoved", () -> {
            String manager = required(ctx, "manager", "Manager role");
            String assignable = required(ctx, "assignable", "Assignable role");
            return delegations.remove(actor(ctx), manager, assignable).replaceWithVoid();
        });
    }

    public void addRoleRule(RoutingContext ctx) {
        runMutation(ctx, "/admin/rules", "flash.roleRuleAdded", () -> {
            String role = required(ctx, "role", "Role");
            NewRuleRequest request = ruleRequest(ctx);
            return rules.addRoleRule(actor(ctx), role, request).replaceWithVoid();
        });
    }

    public void deleteRoleRule(RoutingContext ctx) {
        runMutation(ctx, "/admin/rules", "flash.roleRuleRemoved", () -> {
            String role = requiredPath(ctx, "role", "Role");
            UUID ruleId = uuid(ctx.pathParam("ruleId"), "Rule ID");
            return rules.deleteRoleRule(actor(ctx), role, ruleId).replaceWithVoid();
        });
    }

    public void addPublicRule(RoutingContext ctx) {
        runMutation(ctx, "/admin/rules", "flash.publicRuleAdded", () ->
                rules.addPublicRule(actor(ctx), ruleRequest(ctx)).replaceWithVoid());
    }

    public void deletePublicRule(RoutingContext ctx) {
        runMutation(ctx, "/admin/rules", "flash.publicRuleRemoved", () -> {
            UUID ruleId = uuid(ctx.pathParam("ruleId"), "Rule ID");
            return rules.deletePublicRule(actor(ctx), ruleId).replaceWithVoid();
        });
    }

    public void createSigningKey(RoutingContext ctx) {
        runMutation(ctx, "/admin/keys", "flash.signingKeyScheduled", () -> {
            Algorithm algorithm = parseAlgorithm(ctx.request().getFormAttribute("algorithm"));
            Instant activateAt = parseActivation(ctx.request().getFormAttribute("activateAt"));
            return signingKeys.scheduleSuccessor(actor(ctx), algorithm, activateAt).replaceWithVoid();
        });
    }

    public void revokeSigningKey(RoutingContext ctx) {
        runMutation(ctx, "/admin/keys", "flash.signingKeyRevoked", () -> {
            String kid = ctx.pathParam("kid");
            if (kid == null || kid.isBlank()) {
                throw new AdminBadRequestException("Key ID is required");
            }
            boolean force = "true".equalsIgnoreCase(ctx.request().getFormAttribute("force"))
                    || "on".equalsIgnoreCase(ctx.request().getFormAttribute("force"));
            return signingKeys.revoke(actor(ctx), kid, force).replaceWithVoid();
        });
    }

    private NewRuleRequest ruleRequest(RoutingContext ctx) {
        return new NewRuleRequest(
                required(ctx, "method", "HTTP method"),
                required(ctx, "path", "Path"),
                required(ctx, "service", "Service")
        );
    }

    private void runMutation(RoutingContext ctx, String fallback, String successMessage, Supplier<Uni<Void>> operation) {
        Uni<Void> action;
        try {
            action = operation.get();
        } catch (RuntimeException e) {
            action = Uni.createFrom().failure(e);
        }
        http.execute(ctx, action
                .flatMap(ignored -> http.mutationSuccess(ctx, successMessage, fallback))
                .onFailure().recoverWithUni(failure -> http.mutationFailure(ctx, failure, fallback)));
    }

    private void runSecretMutation(RoutingContext ctx, String fallback, Supplier<Uni<SecretResult>> operation) {
        Uni<SecretResult> action;
        try {
            action = operation.get();
        } catch (RuntimeException e) {
            action = Uni.createFrom().failure(e);
        }
        http.execute(ctx, action
                .flatMap(secret -> renderSecret(ctx, secret, fallback))
                .onFailure().recoverWithUni(failure -> http.mutationFailure(ctx, failure, fallback)));
    }

    private Uni<Void> renderSecret(RoutingContext ctx, SecretResult secret, String fallback) {
        var translator = http.translator(ctx);
        String title = translator.get(secret.titleKey());
        String note = translator.get(secret.noteKey());
        ctx.response().putHeader("HX-Trigger",
                "{\"toast\":{\"type\":\"success\",\"message\":\"" + title.replace("\"", "\\\"") + "\"}}");
        Map<String, Object> data = new java.util.HashMap<>();
        data.put("secretTitle", title);
        data.put("secretClientId", secret.clientId());
        data.put("secretValue", secret.secret());
        data.put("secretNote", note);
        data.put("returnPath", http.refererPath(ctx, fallback));
        return http.renderFragment(ctx, "admin/fragments/secret-modal", data);
    }

    private Actor actor(RoutingContext ctx) {
        return adminContext(ctx).actor();
    }

    private ru.zeker.keymaster.admin.session.AdminSession session(RoutingContext ctx) {
        return adminContext(ctx).session();
    }

    private AdminRequestContext adminContext(RoutingContext ctx) {
        AdminRequestContext context = http.adminContext(ctx);
        if (context == null) {
            throw new IllegalStateException("Missing admin request context");
        }
        return context;
    }

    private UUID principalId(RoutingContext ctx) {
        return uuid(ctx.pathParam("id"), "Principal ID");
    }

    private static UUID uuid(String raw, String label) {
        if (raw == null || raw.isBlank()) {
            throw new AdminBadRequestException(label + " is required");
        }
        try {
            return UUID.fromString(raw);
        } catch (IllegalArgumentException e) {
            throw new AdminBadRequestException(label + " is invalid");
        }
    }

    private static String required(RoutingContext ctx, String name, String label) {
        String value = ctx.request().getFormAttribute(name);
        if (value == null || value.trim().isEmpty()) {
            throw new AdminBadRequestException(label + " is required");
        }
        return value.trim();
    }

    private static String requiredRaw(RoutingContext ctx, String name, String label) {
        String value = ctx.request().getFormAttribute(name);
        if (value == null || value.isEmpty()) {
            throw new AdminBadRequestException(label + " is required");
        }
        return value;
    }

    private static String requiredPath(RoutingContext ctx, String name, String label) {
        String value = ctx.pathParam(name);
        if (value == null || value.trim().isEmpty()) {
            throw new AdminBadRequestException(label + " is required");
        }
        return value.trim();
    }

    private static List<String> roles(RoutingContext ctx) {
        MultiMap attributes = ctx.request().formAttributes();
        List<String> values = attributes.getAll("roles");
        if (values == null || values.isEmpty()) {
            return List.of();
        }
        Set<String> distinct = new LinkedHashSet<>();
        for (String value : values) {
            if (value != null && !value.isBlank()) {
                distinct.add(value.trim());
            }
        }
        return new ArrayList<>(distinct);
    }

    private <T> T validate(T request) {
        Set<ConstraintViolation<T>> violations = validator.validate(request);
        if (!violations.isEmpty()) {
            String message = violations.stream()
                    .sorted(java.util.Comparator.comparing(v -> v.getPropertyPath().toString()))
                    .map(v -> v.getPropertyPath() + ": " + v.getMessage())
                    .collect(Collectors.joining("; "));
            throw new AdminBadRequestException("Validation failed: " + message);
        }
        return request;
    }

    private static Algorithm parseAlgorithm(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        try {
            return Algorithm.valueOf(raw.trim());
        } catch (IllegalArgumentException e) {
            throw new AdminBadRequestException("Unknown signing algorithm");
        }
    }

    private static Instant parseActivation(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        String value = raw.trim();
        try {
            return Instant.parse(value);
        } catch (DateTimeParseException ignored) {
            // fall through to datetime-local
        }
        try {
            return LocalDateTime.parse(value).toInstant(ZoneOffset.UTC);
        } catch (DateTimeParseException e) {
            throw new AdminBadRequestException("Invalid activation time");
        }
    }

    private record SecretResult(String titleKey, String clientId, String secret, String noteKey) {
    }
}
