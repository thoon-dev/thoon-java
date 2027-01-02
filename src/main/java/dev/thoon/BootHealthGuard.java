package dev.thoon;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Consumer;
import java.util.function.LongSupplier;

/**
 * Tracks pending self-updates in {@code update-state.json} and triggers auto-rollback
 * plus {@code skippedVersions} recording when a newly installed version crashes repeatedly
 * before {@link #confirmHealthy()} is called. Zero external dependencies.
 */
public final class BootHealthGuard {
    public static final String STATE_FILE_NAME = "update-state.json";
    public static final int DEFAULT_MAX_BOOT_ATTEMPTS = 3;

    public record PendingUpdate(
            String fromVersion,
            String toVersion,
            String backupPath,
            int attempts,
            long startedAtMs
    ) {}

    public record RollbackRecord(String fromVersion, String toVersion, long atMs) {}

    public record BootState(
            PendingUpdate pendingUpdate,
            List<String> skippedVersions,
            RollbackRecord lastRollback
    ) {}

    public record RollbackContext(String fromVersion, String toVersion, String backupPath) {}

    public record BootCheckResult(
            boolean rolledBack,
            String rollbackFromVersion,
            String targetVersion,
            int attempts
    ) {}

    private final Path statePath;
    private final String currentVersion;
    private final int maxBootAttempts;
    private final Consumer<RollbackContext> onRollback;
    private final LongSupplier clock;

    public BootHealthGuard(Path stateDir, String currentVersion) {
        this(stateDir, currentVersion, DEFAULT_MAX_BOOT_ATTEMPTS, null, System::currentTimeMillis);
    }

    public BootHealthGuard(
            Path stateDir,
            String currentVersion,
            int maxBootAttempts,
            Consumer<RollbackContext> onRollback
    ) {
        this(stateDir, currentVersion, maxBootAttempts, onRollback, System::currentTimeMillis);
    }

    public BootHealthGuard(
            Path stateDir,
            String currentVersion,
            int maxBootAttempts,
            Consumer<RollbackContext> onRollback,
            LongSupplier clock
    ) {
        Objects.requireNonNull(stateDir, "stateDir");
        if (currentVersion == null || currentVersion.isBlank()) {
            throw new IllegalArgumentException("currentVersion is required");
        }
        this.statePath = stateDir.resolve(STATE_FILE_NAME);
        this.currentVersion = currentVersion.trim();
        this.maxBootAttempts = Math.max(1, maxBootAttempts);
        this.onRollback = onRollback;
        this.clock = clock != null ? clock : System::currentTimeMillis;
    }

    public Path statePath() {
        return statePath;
    }

    public BootState getState() {
        return readState();
    }

    public void recordUpdatePending(String toVersion) {
        recordUpdatePending(toVersion, null);
    }

    public void recordUpdatePending(String toVersion, String backupPath) {
        if (toVersion == null || toVersion.isBlank()) {
            throw new IllegalArgumentException("toVersion is required");
        }
        BootState state = readState();
        PendingUpdate pending = new PendingUpdate(
                currentVersion,
                toVersion.trim(),
                (backupPath == null || backupPath.isBlank()) ? null : backupPath,
                0,
                clock.getAsLong()
        );
        writeState(new BootState(pending, state.skippedVersions(), state.lastRollback()));
    }

    public BootCheckResult checkOnBoot() {
        BootState state = readState();
        PendingUpdate pending = state.pendingUpdate();
        if (pending == null) {
            return new BootCheckResult(false, null, null, 0);
        }
        if (!currentVersion.equals(pending.toVersion())) {
            writeState(new BootState(null, state.skippedVersions(), state.lastRollback()));
            return new BootCheckResult(false, null, null, 0);
        }

        int attempts = pending.attempts() + 1;
        if (attempts >= maxBootAttempts) {
            List<String> skipped = new ArrayList<>(state.skippedVersions());
            if (!skipped.contains(pending.toVersion())) {
                skipped.add(pending.toVersion());
            }
            RollbackRecord lastRollback = new RollbackRecord(
                    pending.toVersion(),
                    pending.fromVersion(),
                    clock.getAsLong()
            );
            writeState(new BootState(null, List.copyOf(skipped), lastRollback));
            if (onRollback != null) {
                onRollback.accept(new RollbackContext(
                        pending.toVersion(),
                        pending.fromVersion(),
                        pending.backupPath()
                ));
            }
            return new BootCheckResult(true, pending.toVersion(), pending.fromVersion(), attempts);
        }

        PendingUpdate updated = new PendingUpdate(
                pending.fromVersion(),
                pending.toVersion(),
                pending.backupPath(),
                attempts,
                pending.startedAtMs()
        );
        writeState(new BootState(updated, state.skippedVersions(), state.lastRollback()));
        return new BootCheckResult(false, null, null, attempts);
    }

    public void confirmHealthy() {
        BootState state = readState();
        if (state.pendingUpdate() == null) {
            return;
        }
        writeState(new BootState(null, state.skippedVersions(), state.lastRollback()));
    }

    public boolean isVersionSkipped(String version) {
        if (version == null || version.isBlank()) {
            return false;
        }
        return readState().skippedVersions().contains(version.trim());
    }

    private BootState readState() {
        if (!Files.exists(statePath)) {
            return new BootState(null, List.of(), null);
        }
        try {
            String raw = Files.readString(statePath, StandardCharsets.UTF_8);
            Map<String, Object> obj = Json.asObject(Json.parse(raw));
            if (obj == null) {
                return new BootState(null, List.of(), null);
            }
            List<String> skipped = new ArrayList<>();
            List<Object> rawSkipped = Json.asArray(obj.get("skippedVersions"));
            if (rawSkipped != null) {
                for (Object v : rawSkipped) {
                    if (v instanceof String s && !s.isBlank()) {
                        skipped.add(s);
                    }
                }
            }
            PendingUpdate pending = null;
            Map<String, Object> rawPending = Json.asObject(obj.get("pendingUpdate"));
            if (rawPending != null) {
                String from = Json.str(rawPending, "fromVersion");
                String to = Json.str(rawPending, "toVersion");
                Long attempts = Json.longVal(rawPending, "attempts");
                Long startedAtMs = Json.longVal(rawPending, "startedAtMs");
                if (from != null && to != null && attempts != null && startedAtMs != null) {
                    pending = new PendingUpdate(
                            from,
                            to,
                            Json.str(rawPending, "backupPath"),
                            attempts.intValue(),
                            startedAtMs
                    );
                }
            }
            RollbackRecord lastRollback = null;
            Map<String, Object> rawRollback = Json.asObject(obj.get("lastRollback"));
            if (rawRollback != null) {
                String from = Json.str(rawRollback, "fromVersion");
                String to = Json.str(rawRollback, "toVersion");
                Long atMs = Json.longVal(rawRollback, "atMs");
                if (from != null && to != null && atMs != null) {
                    lastRollback = new RollbackRecord(from, to, atMs);
                }
            }
            return new BootState(pending, List.copyOf(skipped), lastRollback);
        } catch (Exception ex) {
            return new BootState(null, List.of(), null);
        }
    }

    private void writeState(BootState state) {
        String json = serializeState(state);
        Path parent = statePath.toAbsolutePath().getParent();
        Path tmp = null;
        try {
            if (parent != null) {
                Files.createDirectories(parent);
            }
            tmp = Files.createTempFile(parent, ".update-state-", ".tmp");
            Files.writeString(tmp, json, StandardCharsets.UTF_8);
            try {
                Files.move(tmp, statePath, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException ex) {
                Files.move(tmp, statePath, StandardCopyOption.REPLACE_EXISTING);
            }
            tmp = null;
        } catch (IOException ex) {
            throw new ThoonException("Failed to write boot health state to " + statePath, ex);
        } finally {
            if (tmp != null) {
                try {
                    Files.deleteIfExists(tmp);
                } catch (IOException ignored) {
                    // Best-effort cleanup.
                }
            }
        }
    }

    private static String serializeState(BootState state) {
        StringBuilder sb = new StringBuilder();
        sb.append('{');
        boolean first = true;
        if (state.pendingUpdate() != null) {
            PendingUpdate p = state.pendingUpdate();
            Map<String, Object> pm = new LinkedHashMap<>();
            pm.put("fromVersion", p.fromVersion());
            pm.put("toVersion", p.toVersion());
            if (p.backupPath() != null) {
                pm.put("backupPath", p.backupPath());
            }
            pm.put("attempts", p.attempts());
            pm.put("startedAtMs", p.startedAtMs());
            sb.append("\"pendingUpdate\":").append(Json.stringifyObject(pm));
            first = false;
        }
        if (!first) {
            sb.append(',');
        }
        sb.append("\"skippedVersions\":[");
        for (int i = 0; i < state.skippedVersions().size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append('"').append(Json.escape(state.skippedVersions().get(i))).append('"');
        }
        sb.append(']');
        if (state.lastRollback() != null) {
            RollbackRecord r = state.lastRollback();
            Map<String, Object> rm = new LinkedHashMap<>();
            rm.put("fromVersion", r.fromVersion());
            rm.put("toVersion", r.toVersion());
            rm.put("atMs", r.atMs());
            sb.append(",\"lastRollback\":").append(Json.stringifyObject(rm));
        }
        sb.append('}');
        return sb.toString();
    }
}
