package com.mcode.common;

import org.springframework.http.HttpStatus;

/**
 * An error whose message is safe to show to the user.
 * Anything else that goes wrong becomes a generic message (see GlobalExceptionHandler),
 * so internal details such as SQL errors never reach the browser.
 */
public class ApiException extends RuntimeException {

    private final HttpStatus status;
    private final Long retryAfterSeconds;

    public ApiException(HttpStatus status, String userMessage) {
        this(status, userMessage, null);
    }

    public ApiException(HttpStatus status, String userMessage, Long retryAfterSeconds) {
        super(userMessage);
        this.status = status;
        this.retryAfterSeconds = retryAfterSeconds;
    }

    public HttpStatus getStatus() {
        return status;
    }

    public Long getRetryAfterSeconds() {
        return retryAfterSeconds;
    }
}
