package ru.zeker.keymaster.dto.response;

import io.quarkus.runtime.annotations.RegisterForReflection;

@RegisterForReflection
public record WebTokenResponse(
        String accessToken,
        String tokenType,
        long expiresIn
) {

    public static WebTokenResponse of(TokensResponse tokensResponse) {
        return new WebTokenResponse(
                tokensResponse.accessToken(),
                tokensResponse.tokenType(),
                tokensResponse.expiresIn()
        );
    }

}
