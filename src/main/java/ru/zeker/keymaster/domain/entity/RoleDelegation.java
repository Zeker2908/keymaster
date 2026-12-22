package ru.zeker.keymaster.domain.entity;

import jakarta.persistence.Column;
import jakarta.persistence.EmbeddedId;
import jakarta.persistence.Entity;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.MapsId;
import jakarta.persistence.Table;
import lombok.Getter;
import lombok.Setter;
import org.hibernate.annotations.CreationTimestamp;

import java.time.Instant;

@Getter
@Setter
@Entity
@Table(name = "role_delegation")
public class RoleDelegation extends AbstractEntity {

    @EmbeddedId
    private RoleDelegationId id;

    @MapsId("managerRoleId")
    @ManyToOne(optional = false)
    @JoinColumn(name = "manager_role_id", nullable = false)
    private Role managerRole;

    @MapsId("assignableRoleId")
    @ManyToOne(optional = false)
    @JoinColumn(name = "assignable_role_id", nullable = false)
    private Role assignableRole;

    @CreationTimestamp
    @Column(name = "created_at", nullable = false)
    private Instant createdAt;
}
