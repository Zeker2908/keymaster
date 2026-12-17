package ru.zeker.keymaster.domain.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Embeddable;
import lombok.EqualsAndHashCode;
import lombok.Getter;
import lombok.Setter;

import java.io.Serializable;
import java.util.UUID;

@Getter
@Setter
@EqualsAndHashCode
@Embeddable
public class RoleDelegationId implements Serializable {

    @Column(name = "manager_role_id", nullable = false)
    private UUID managerRoleId;

    @Column(name = "assignable_role_id", nullable = false)
    private UUID assignableRoleId;
}
