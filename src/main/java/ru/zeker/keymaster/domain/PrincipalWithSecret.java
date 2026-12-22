package ru.zeker.keymaster.domain;

import ru.zeker.keymaster.domain.entity.Principal;

public record PrincipalWithSecret(Principal principal, String secretHash) {

    @Override
    public String toString() {
        return "PrincipalWithSecret[principal=" + principal + ", secretHash=***]";
    }
}
