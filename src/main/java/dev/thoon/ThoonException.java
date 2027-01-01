package dev.thoon;

/**
 * Unchecked exception thrown by {@link ThoonClient} for network, protocol,
 * JSON parsing, validation, and integrity verification errors.
 */
public class ThoonException extends RuntimeException {
    private final Integer statusCode;

    public ThoonException(String message) {
        super(message);
        this.statusCode = null;
    }

    public ThoonException(String message, Throwable cause) {
        super(message, cause);
        this.statusCode = null;
    }

    public ThoonException(String message, int statusCode) {
        super(message);
        this.statusCode = statusCode;
    }

    public Integer statusCode() {
        return statusCode;
    }
}
