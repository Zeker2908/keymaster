package ru.zeker.keymaster.domain.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;
import lombok.Getter;
import lombok.Setter;
import org.hibernate.annotations.CreationTimestamp;

import java.time.Instant;

@Getter
@Setter
@Entity
@Table(name = "public_rule",
        uniqueConstraints = @UniqueConstraint(name = PublicRule.PUBLIC_RULE_UQ,
                columnNames = {"service", "method", "path"}))
public class PublicRule extends UuidV7Entity {

    public static final String PUBLIC_RULE_UQ = "public_rule_uq";

    @Column(nullable = false)
    private String service;

    @Column(nullable = false)
    private String method;

    @Column(nullable = false)
    private String path;

    @Column(nullable = false)
    private boolean system;

    @CreationTimestamp
    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

}
