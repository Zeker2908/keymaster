package ru.zeker.keymaster.domain.oauth;

public record TokenRequest(ClientCredentials credentials) {

    @Override
    public String toString() {
        return "TokenRequest[credentials=" + credentials + "]";
    }
}
