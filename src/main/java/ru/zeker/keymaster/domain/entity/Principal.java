package ru.zeker.keymaster.domain.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Getter;
import lombok.Setter;
import org.hibernate.annotations.CreationTimestamp;
import org.hibernate.annotations.UpdateTimestamp;
import ru.zeker.keymaster.domain.Patterns;
import ru.zeker.keymaster.domain.PrincipalKind;
import ru.zeker.keymaster.domain.PrincipalStatus;

import java.time.Instant;

@Getter
@Setter
@Entity
@Table(name = "principal",
        uniqueConstraints = @UniqueConstraint(name = Principal.LOGIN_UQ, columnNames = "login"))
public class Principal extends UuidV4Entity {

    public static final String LOGIN_UQ = "principal_login_uq";

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private PrincipalKind kind;

    @Size(min = 3, max = 32)
    @Pattern(regexp = Patterns.LOGIN)
    @Column(nullable = false, length = 32)
    private String login;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private PrincipalStatus status = PrincipalStatus.ACTIVE;

    @CreationTimestamp
    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @UpdateTimestamp
    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;
}
