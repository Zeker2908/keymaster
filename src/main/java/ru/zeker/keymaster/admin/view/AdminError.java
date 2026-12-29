package ru.zeker.keymaster.admin.view;

import io.quarkus.runtime.annotations.RegisterForReflection;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyMasterException;

@RegisterForReflection
public record AdminError(int status, String message, Long retryAfterSeconds) {

    public static AdminError from(Throwable failure) {
        if (failure instanceof AdminBadRequestException badRequest) {
            return new AdminError(400, badRequest.getMessage(), null);
        }
        if (failure instanceof KeyMasterException keyMaster) {
            int status = keyMaster.getCode().getStatus();
            String message;
            if (status >= 500) {
                message = status == 503
                        ? "Service is temporarily unavailable. Please try again."
                        : "Internal server error";
            } else {
                message = keyMaster.getMessage();
                if (keyMaster.hasCode(ErrorCode.PASSWORD_POLICY_VIOLATION)) {
                    message = "Password does not meet the policy";
                    if (!keyMaster.getDetails().isEmpty()) {
                        String details = keyMaster.getDetails().stream()
                                .map(detail -> detail.field() + ": " + detail.message())
                                .reduce((a, b) -> a + "; " + b)
                                .orElse("");
                        if (!details.isBlank()) {
                            message = message + " (" + details + ")";
                        }
                    }
                }
            }
            Long retryAfter = keyMaster.getRetryAfter() == null
                    ? null
                    : Math.max(1, (keyMaster.getRetryAfter().toMillis() + 999) / 1000);
            return new AdminError(status, message, retryAfter);
        }
        return new AdminError(500, "Internal server error", null);
    }
}
