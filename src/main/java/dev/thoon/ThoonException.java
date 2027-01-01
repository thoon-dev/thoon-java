package dev.thoon;

/**
 * Unchecked exception thrown by {@link ThoonClient} for network, protocol,
 * JSON parsing, validation, and integrity verification errors.
 */
public class ThoonException extends RuntimeException {
    private final Integer statusCode;
    private final Long retryAfterSeconds;

    public ThoonException(String message) {
        super(message);
        this.statusCode = null;
        this.retryAfterSeconds = null;
    }

    public ThoonException(String message, Throwable cause) {
        super(message, cause);
        this.statusCode = null;
        this.retryAfterSeconds = null;
    }

    public ThoonException(String message, int statusCode) {
        this(message, statusCode, null);
    }

    public ThoonException(String message, int statusCode, Long retryAfterSeconds) {
        super(message);
        this.statusCode = statusCode;
        this.retryAfterSeconds = retryAfterSeconds;
    }

    public Integer statusCode() {
        return statusCode;
    }

    public Long retryAfterSeconds() {
        return retryAfterSeconds;
    }
}
