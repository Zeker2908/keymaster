package ru.zeker.keymaster.service;

import io.quarkus.hibernate.reactive.panache.Panache;
import io.smallrye.mutiny.Uni;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentMatchers;
import org.mockito.MockedStatic;
import ru.zeker.keymaster.config.UserCreationThrottleConfig;
import ru.zeker.keymaster.domain.PrincipalKind;
import ru.zeker.keymaster.domain.context.Actor;
import ru.zeker.keymaster.domain.entity.Principal;
import ru.zeker.keymaster.domain.entity.Role;
import ru.zeker.keymaster.dto.request.NewUserRequest;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyMasterException;
import ru.zeker.keymaster.exception.ServiceOverloadedException;
import ru.zeker.keymaster.mapper.PrincipalMapper;
import ru.zeker.keymaster.repository.CredentialRepository;
import ru.zeker.keymaster.repository.PrincipalRepository;
import ru.zeker.keymaster.repository.PrincipalRoleRepository;
import ru.zeker.keymaster.repository.RoleDelegationRepository;
import ru.zeker.keymaster.service.jwt.RefreshTokenService;
import ru.zeker.keymaster.service.password.PasswordHasher;
import ru.zeker.keymaster.service.throttle.UserCreationThrottle;

import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class PrincipalServiceCreationThrottleTest {

    private static final String PASSWORD = "P@ssWorD123!123";
    private static final String MANAGER_ROLE = "test.manager";
    private static final String ASSIGNABLE_ROLE = "test.assignable";

    private final UUID actorId = UUID.randomUUID();

    private PrincipalRepository principals;
    private RoleDelegationRepository delegations;
    private RoleService roles;
    private PasswordHasher hasher;
    private UserCreationThrottle throttle;
    private PrincipalService service;
    private MockedStatic<Panache> panache;

    @BeforeEach
    void setUp() {
        principals = mock(PrincipalRepository.class);
        delegations = mock(RoleDelegationRepository.class);
        roles = mock(RoleService.class);
        hasher = mock(PasswordHasher.class);

        UserCreationThrottleConfig config = mock(UserCreationThrottleConfig.class);
        UserCreationThrottleConfig.MinuteLimit minuteLimit = mock(UserCreationThrottleConfig.MinuteLimit.class);
        UserCreationThrottleConfig.DailyLimit dailyLimit = mock(UserCreationThrottleConfig.DailyLimit.class);
        when(config.minuteLimit()).thenReturn(minuteLimit);
        when(config.dailyLimit()).thenReturn(dailyLimit);
        when(minuteLimit.maxAttempts()).thenReturn(1);
        when(minuteLimit.window()).thenReturn(Duration.ofMinutes(1));
        when(dailyLimit.maxAttempts()).thenReturn(100);
        when(dailyLimit.window()).thenReturn(Duration.ofDays(1));

        Clock clock = Clock.systemUTC();
        throttle = new UserCreationThrottle(config, clock);

        service = new PrincipalService(
                principals,
                mock(CredentialRepository.class),
                mock(PrincipalRoleRepository.class),
                delegations,
                roles,
                mock(AuditService.class),
                mock(PrincipalMapper.class),
                hasher,
                mock(RefreshTokenService.class),
                throttle,
                clock
        );

        Role assignable = new Role();
        assignable.setName(ASSIGNABLE_ROLE);
        when(delegations.findAssignableRolesByManagerNames(any()))
                .thenReturn(Uni.createFrom().item(List.of(assignable)));

        panache = org.mockito.Mockito.mockStatic(Panache.class);
        panache.when(() -> Panache.withSession(ArgumentMatchers.<Supplier<Uni<Object>>>any()))
                .thenAnswer(invocation -> ((Supplier<?>) invocation.getArgument(0)).get());
        panache.when(() -> Panache.withTransaction(ArgumentMatchers.<Supplier<Uni<Object>>>any()))
                .thenAnswer(invocation -> ((Supplier<?>) invocation.getArgument(0)).get());
    }

    @AfterEach
    void tearDown() {
        panache.close();
    }

    @Test
    void serviceOverloadRefundsReservedUnits() {
        when(hasher.hash(any(char[].class)))
                .thenReturn(Uni.createFrom().failure(new ServiceOverloadedException(
                        new IllegalStateException("executor is full"))));

        assertFailureCode(ErrorCode.SERVICE_OVERLOADED, PASSWORD);
        assertFailureCode(ErrorCode.SERVICE_OVERLOADED, PASSWORD);

        verify(hasher, times(2)).hash(any(char[].class));
    }

    @Test
    void passwordPolicyViolationConsumesReservedUnits() {
        assertFailureCode(ErrorCode.PASSWORD_POLICY_VIOLATION, "short");

        KeyMasterException second = assertFailureCode(ErrorCode.TOO_MANY_REQUESTS, PASSWORD);
        assertEquals(ErrorCode.TOO_MANY_REQUESTS, second.getCode());

        verify(hasher, never()).hash(any(char[].class));
    }

    @Test
    void loginConflictConsumesReservedUnitsAndIsMapped() {
        when(hasher.hash(any(char[].class))).thenReturn(Uni.createFrom().item("$argon2id$hash"));
        when(roles.resolve(any())).thenReturn(Uni.createFrom().item(List.of(role("account"), role(ASSIGNABLE_ROLE))));
        when(principals.create(any())).thenReturn(Uni.createFrom().failure(
                new KeyMasterException(ErrorCode.PRINCIPAL_ALREADY_EXISTS)));

        assertFailureCode(ErrorCode.LOGIN_ALREADY_EXISTS, PASSWORD);
        assertFailureCode(ErrorCode.TOO_MANY_REQUESTS, PASSWORD);

        verify(hasher, times(1)).hash(any(char[].class));
    }

    private KeyMasterException assertFailureCode(ErrorCode expected, String password) {
        KeyMasterException exception = assertThrows(
                KeyMasterException.class,
                () -> service.create(actor(), List.of(MANAGER_ROLE), request(password.toCharArray()))
                        .await().indefinitely()
        );
        assertEquals(expected, exception.getCode());
        return exception;
    }

    private NewUserRequest request(char[] password) {
        return new NewUserRequest("test-user", password, List.of(ASSIGNABLE_ROLE));
    }

    private Actor actor() {
        return new Actor(actorId, "test-request", null);
    }

    private static Role role(String name) {
        Role role = new Role();
        role.setName(name);
        return role;
    }
}
