package ru.zeker.keymaster.domain.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;
import jakarta.validation.constraints.Pattern;
import lombok.Getter;
import lombok.Setter;
import org.hibernate.annotations.CreationTimestamp;
import ru.zeker.keymaster.domain.Patterns;

import java.time.Instant;

@Getter
@Setter
@Entity
@Table(name = "role",
        uniqueConstraints = @UniqueConstraint(name = Role.ROLE_UQ, columnNames = "name"))
public class Role extends UuidV7Entity {

    public static final String ROLE_UQ = "role_name_uq";

    public static final String ADMIN_ROLE = "admin";
    public static final String ACCOUNT_ROLE = "account";

    @Pattern(regexp = Patterns.ROLE_NAME)
    @Column(nullable = false, length = 64)
    private String name;

    private String description;

    @CreationTimestamp
    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;
}
