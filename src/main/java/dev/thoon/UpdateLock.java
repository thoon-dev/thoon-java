package dev.thoon;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Atomic {@code CREATE_NEW} PID+timestamp update lockfile with stale-lock recovery.
 * Zero external dependencies.
 */
public final class UpdateLock implements AutoCloseable {
    public static final Duration DEFAULT_STALE_AFTER = Duration.ofMinutes(10);

    private final Path lockPath;
    private boolean released;

    private UpdateLock(Path lockPath) {
        this.lockPath = lockPath;
    }

    public Path lockPath() {
        return lockPath;
    }

    public static UpdateLock acquire(Path lockPath) {
        return acquire(lockPath, DEFAULT_STALE_AFTER, ProcessHandle.current().pid(), System.currentTimeMillis());
    }

    public static UpdateLock acquire(Path lockPath, Duration staleAfter) {
        return acquire(lockPath, staleAfter, ProcessHandle.current().pid(), System.currentTimeMillis());
    }

    public static UpdateLock acquire(Path lockPath, Duration staleAfter, long pid, long nowMs) {
        Objects.requireNonNull(lockPath, "lockPath");
        Duration effectiveStale = staleAfter != null ? staleAfter : DEFAULT_STALE_AFTER;
        long staleMs = effectiveStale.toMillis();

        try {
            Path parent = lockPath.toAbsolutePath().getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
        } catch (IOException ex) {
            throw new ThoonException("Could not create lock directory for " + lockPath, ex);
        }

        String payload = Json.stringifyObject(buildRecord(pid, nowMs));
        byte[] bytes = payload.getBytes(StandardCharsets.UTF_8);

        for (int attempt = 0; attempt < 3; attempt++) {
            try {
                Files.write(lockPath, bytes, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
                return new UpdateLock(lockPath);
            } catch (FileAlreadyExistsException ex) {
                if (isStale(lockPath, nowMs, staleMs)) {
                    try {
                        Files.deleteIfExists(lockPath);
                    } catch (IOException ignored) {
                        // Another process may have removed or replaced it.
                    }
                    continue;
                }
                throw new ThoonException("Update lock is already held at " + lockPath);
            } catch (IOException ex) {
                throw new ThoonException("Could not acquire update lock at " + lockPath, ex);
            }
        }
        throw new ThoonException("Could not acquire update lock at " + lockPath);
    }

    private static Map<String, Object> buildRecord(long pid, long createdAtMs) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("pid", pid);
        map.put("createdAtMs", createdAtMs);
        return map;
    }

    private static boolean isStale(Path lockPath, long nowMs, long staleMs) {
        try {
            String raw = Files.readString(lockPath, StandardCharsets.UTF_8);
            Map<String, Object> obj = Json.asObject(Json.parse(raw));
            if (obj == null) {
                return true;
            }
            Long createdAtMs = Json.longVal(obj, "createdAtMs");
            if (createdAtMs == null) {
                return true;
            }
            if (nowMs - createdAtMs >= staleMs) {
                return true;
            }
            Long pid = Json.longVal(obj, "pid");
            if (pid != null && pid > 0) {
                Optional<ProcessHandle> handle = ProcessHandle.of(pid);
                if (handle.isEmpty() || !handle.get().isAlive()) {
                    return true;
                }
            }
            return false;
        } catch (Exception ex) {
            return true;
        }
    }

    @Override
    public void close() {
        if (released) {
            return;
        }
        released = true;
        try {
            Files.deleteIfExists(lockPath);
        } catch (IOException ignored) {
            // Best-effort cleanup.
        }
    }
}
