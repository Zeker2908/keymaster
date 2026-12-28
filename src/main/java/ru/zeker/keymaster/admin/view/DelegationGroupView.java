package ru.zeker.keymaster.admin.view;

import io.quarkus.runtime.annotations.RegisterForReflection;

import java.util.List;

@RegisterForReflection
public record DelegationGroupView(String manager, List<String> assignables) {
}
