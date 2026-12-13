package ru.zeker.keymaster.domain.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Getter;
import lombok.Setter;
import org.hibernate.annotations.CreationTimestamp;
import ru.zeker.keymaster.domain.Patterns;

import java.time.Instant;

@Getter
@Setter
@Entity
@Table(name = "role_rule",
        uniqueConstraints = @UniqueConstraint(name = RoleRule.ROLE_RULE_UQ,
                columnNames = {"role_id", "method", "path"}))
public class RoleRule extends UuidV7Entity {

    public static final String ROLE_RULE_UQ = "role_rule_uq";

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "role_id", nullable = false)
    private Role role;

    @Pattern(regexp = Patterns.RULE_METHOD)
    @Column(nullable = false)
    private String method;

    @Size(max = 256)
    @Pattern(regexp = Patterns.RULE_PATH)
    @Column(nullable = false)
    private String path;

    @Column(nullable = false)
    private boolean system;

    @CreationTimestamp
    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

}
