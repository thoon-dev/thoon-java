package dev.thoon;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;

/**
 * Package manager / distribution channel owning the running installation,
 * plus update and rollback planning guardrails. Zero external dependencies.
 */
public enum InstallSource {
    HOMEBREW("homebrew"),
    HOMEBREW_CASK("homebrew-cask"),
    WINGET("winget"),
    SCOOP("scoop"),
    CHOCOLATEY("chocolatey"),
    CARGO("cargo"),
    APT("apt"),
    RPM("rpm"),
    AUR("aur"),
    FLATPAK("flatpak"),
    SNAP("snap"),
    NIX("nix"),
    MAC_APP_STORE("mac-app-store"),
    MICROSOFT_STORE("microsoft-store"),
    APP_IMAGE("appimage"),
    DIRECT("direct"),
    UNKNOWN("unknown");

    private final String id;

    InstallSource(String id) {
        this.id = id;
    }

    public String id() {
        return id;
    }

    /**
     * Returns {@code true} for immutable/sandboxed package managers and stores
     * where in-place self-updating must not overwrite the installed binary.
     */
    public boolean isReadOnly() {
        return switch (this) {
            case NIX, FLATPAK, SNAP, MAC_APP_STORE, MICROSOFT_STORE -> true;
            default -> false;
        };
    }

    /**
     * Returns {@code true} when managed by an external package manager
     * (excluding {@link #DIRECT}, {@link #APP_IMAGE}, and {@link #UNKNOWN}).
     */
    public boolean isPackageManager() {
        return switch (this) {
            case DIRECT, APP_IMAGE, UNKNOWN -> false;
            default -> true;
        };
    }

    /**
     * Returns the shell command to upgrade {@code packageId} using this install source,
     * or {@code null} when not applicable or {@code packageId} is blank.
     */
    public String upgradeCommand(String packageId) {
        if (packageId == null || packageId.isBlank()) {
            return null;
        }
        String pkg = packageId.trim();
        return switch (this) {
            case HOMEBREW -> "brew upgrade " + pkg;
            case HOMEBREW_CASK -> "brew upgrade --cask " + pkg;
            case WINGET -> "winget upgrade --id " + pkg;
            case SCOOP -> "scoop update " + pkg;
            case CHOCOLATEY -> "choco upgrade " + pkg + " -y";
            case CARGO -> "cargo install " + pkg;
            case APT -> "sudo apt update && sudo apt install --only-upgrade " + pkg;
            case RPM -> "sudo dnf upgrade " + pkg;
            case AUR -> "yay -S " + pkg;
            case FLATPAK -> "flatpak update " + pkg;
            case SNAP -> "sudo snap refresh " + pkg;
            case NIX -> "nix profile upgrade " + pkg;
            case MAC_APP_STORE -> "mas upgrade " + pkg;
            case MICROSOFT_STORE, APP_IMAGE, DIRECT, UNKNOWN -> null;
        };
    }

    /**
     * Returns {@code true} when this install source matches a {@code DistributionStatus.ecosystem} value.
     */
    public boolean matchesEcosystem(String ecosystem) {
        if (ecosystem == null || ecosystem.isBlank()) {
            return false;
        }
        String eco = ecosystem.trim().toLowerCase(Locale.ROOT);
        return switch (this) {
            case HOMEBREW, HOMEBREW_CASK ->
                    eco.equals("homebrew") || eco.equals("brew") || eco.equals("homebrew-cask") || eco.equals("brew-cask");
            case WINGET -> eco.equals("winget");
            case SCOOP -> eco.equals("scoop");
            case CHOCOLATEY -> eco.equals("chocolatey") || eco.equals("choco");
            case CARGO -> eco.equals("cargo") || eco.equals("crates.io") || eco.equals("crates");
            case APT -> eco.equals("apt") || eco.equals("deb") || eco.equals("debian") || eco.equals("ubuntu");
            case RPM -> eco.equals("rpm") || eco.equals("dnf") || eco.equals("yum") || eco.equals("fedora");
            case AUR -> eco.equals("aur") || eco.equals("arch") || eco.equals("pacman");
            case FLATPAK -> eco.equals("flatpak");
            case SNAP -> eco.equals("snap");
            case NIX -> eco.equals("nix");
            case MAC_APP_STORE -> eco.equals("mac-app-store") || eco.equals("mas") || eco.equals("appstore");
            case MICROSOFT_STORE -> eco.equals("microsoft-store") || eco.equals("msstore");
            case APP_IMAGE -> eco.equals("appimage");
            case DIRECT -> eco.equals("direct");
            case UNKNOWN -> false;
        };
    }

    /** Detects the install source from environment variables or the current JVM path. */
    public static InstallSource detectInstallSource() {
        if (System.getenv("APPIMAGE") != null && !System.getenv("APPIMAGE").isBlank()) {
            return APP_IMAGE;
        }
        if (System.getenv("FLATPAK_ID") != null && !System.getenv("FLATPAK_ID").isBlank()) {
            return FLATPAK;
        }
        if (System.getenv("SNAP") != null && !System.getenv("SNAP").isBlank()) {
            return SNAP;
        }
        String jpackagePath = System.getProperty("jpackage.app-path");
        if (jpackagePath != null && !jpackagePath.isBlank()) {
            return detectInstallSource(jpackagePath);
        }
        return detectInstallSource(System.getProperty("java.home", ""));
    }

    /** Detects the install source from an executable path. */
    public static InstallSource detectInstallSource(String exePath) {
        if (exePath == null || exePath.isBlank()) {
            return UNKNOWN;
        }
        String normalized = exePath.replace('\\', '/').toLowerCase(Locale.ROOT);
        if (normalized.startsWith("/nix/store/") || normalized.contains("/.nix-profile/")) {
            return NIX;
        }
        if (normalized.startsWith("/app/") && !normalized.startsWith("/applications/")) {
            return FLATPAK;
        }
        if (normalized.startsWith("/snap/")) {
            return SNAP;
        }
        if (normalized.contains("/caskroom/")) {
            return HOMEBREW_CASK;
        }
        if (normalized.contains("/cellar/") || normalized.contains("/homebrew/") || normalized.contains("/linuxbrew/")) {
            return HOMEBREW;
        }
        if (normalized.contains("/windowsapps/")) {
            return MICROSOFT_STORE;
        }
        if (normalized.contains("/microsoft/winget/")) {
            return WINGET;
        }
        if (normalized.contains("/scoop/apps/") || normalized.contains("/scoop/shims/")) {
            return SCOOP;
        }
        if (normalized.contains("/chocolatey/")) {
            return CHOCOLATEY;
        }
        if (normalized.contains("/.cargo/bin/")) {
            return CARGO;
        }
        if (normalized.endsWith(".appimage")) {
            return APP_IMAGE;
        }
        if (normalized.contains("/contents/_masreceipt/")) {
            return MAC_APP_STORE;
        }
        if (normalized.contains(".app/contents/macos/") && normalized.contains("/applications/")) {
            String receiptPath = exePath.replace("/MacOS/", "/_MASReceipt/receipt");
            if (!receiptPath.equals(exePath) && Files.exists(Path.of(receiptPath))) {
                return MAC_APP_STORE;
            }
        }
        if (normalized.startsWith("/usr/bin/") || normalized.startsWith("/usr/sbin/")) {
            if (Files.exists(Path.of("/var/lib/dpkg/status"))) {
                return APT;
            }
            if (Files.exists(Path.of("/var/lib/pacman"))) {
                return AUR;
            }
            if (Files.exists(Path.of("/var/lib/rpm"))) {
                return RPM;
            }
        }
        return DIRECT;
    }

    /** Policy controlling how {@link #planUpdate} handles package-manager installations. */
    public record UpdatePolicy(
            boolean allowCriticalBypass,
            boolean preferSelfUpdate,
            boolean requirePmAvailability
    ) {
        public static UpdatePolicy defaults() {
            return new UpdatePolicy(true, false, true);
        }
    }

    /** Action recommended by {@link #planUpdate} or {@link #planRollback}. */
    public sealed interface UpdatePlan
            permits UpdatePlan.None,
                    UpdatePlan.SelfUpdate,
                    UpdatePlan.PackageManager,
                    UpdatePlan.Manual,
                    UpdatePlan.Rollback {
        record None() implements UpdatePlan {}

        record SelfUpdate(String version, boolean critical, boolean bypassedPm, String reason)
                implements UpdatePlan {}

        record PackageManager(InstallSource source, String version, String command, boolean available, String reason)
                implements UpdatePlan {}

        record Manual(InstallSource source, String version, String reason)
                implements UpdatePlan {}

        record Rollback(String fromVersion, String toVersion, boolean critical, String reason, String command)
                implements UpdatePlan {}
    }

    private static ThoonClient.DistributionStatus findDistribution(
            List<ThoonClient.DistributionStatus> distributions,
            InstallSource source,
            String packageId
    ) {
        if (distributions == null || distributions.isEmpty()) {
            return null;
        }
        if (packageId != null && !packageId.isBlank()) {
            String pkg = packageId.trim();
            for (ThoonClient.DistributionStatus d : distributions) {
                if (source.matchesEcosystem(d.ecosystem()) && d.packageId().equalsIgnoreCase(pkg)) {
                    return d;
                }
            }
        }
        for (ThoonClient.DistributionStatus d : distributions) {
            if (source.matchesEcosystem(d.ecosystem())) {
                return d;
            }
        }
        return null;
    }

    private static boolean isDistributionAvailable(ThoonClient.DistributionStatus dist, String targetVersion) {
        String st = dist.status() == null ? "" : dist.status().trim().toLowerCase(Locale.ROOT);
        boolean okStatus = switch (st) {
            case "available", "published", "ok", "ready", "up_to_date", "synced" -> true;
            default -> false;
        };
        if (!okStatus) {
            return false;
        }
        return dist.version() == null || dist.version().trim().equals(targetVersion);
    }

    /**
     * Computes the safest update action given an {@link ThoonClient.UpdateResult},
     * {@link InstallSource}, optional {@code packageId}, and {@link UpdatePolicy}.
     */
    public static UpdatePlan planUpdate(
            ThoonClient.UpdateResult check,
            InstallSource source,
            String packageId,
            UpdatePolicy policy
    ) {
        InstallSource effectiveSource = source != null ? source : UNKNOWN;
        UpdatePolicy effectivePolicy = policy != null ? policy : UpdatePolicy.defaults();

        if (check == null
                || check instanceof ThoonClient.UpdateResult.Current
                || check instanceof ThoonClient.UpdateResult.NotModified) {
            return new UpdatePlan.None();
        }

        if (check instanceof ThoonClient.UpdateResult.ManualUpdateRequired manual) {
            if (effectiveSource.isPackageManager() && !effectiveSource.isReadOnly() && manual.latestVersion() != null) {
                String cmd = effectiveSource.upgradeCommand(packageId);
                if (cmd != null) {
                    String reason = manual.notes() != null && !manual.notes().isBlank()
                            ? manual.notes()
                            : "manual update required via package manager";
                    return new UpdatePlan.PackageManager(effectiveSource, manual.latestVersion(), cmd, true, reason);
                }
            }
            String reason = manual.notes() != null && !manual.notes().isBlank()
                    ? manual.notes()
                    : "manual update required";
            return new UpdatePlan.Manual(effectiveSource, manual.latestVersion(), reason);
        }

        if (check instanceof ThoonClient.UpdateResult.Available avail) {
            ThoonClient.Release release = avail.release();
            boolean critical = Boolean.TRUE.equals(release.critical());
            List<ThoonClient.DistributionStatus> distributions = release.distributions();

            if (effectiveSource.isReadOnly()) {
                String cmd = effectiveSource.upgradeCommand(packageId);
                ThoonClient.DistributionStatus dist = findDistribution(distributions, effectiveSource, packageId);
                boolean available = dist == null || isDistributionAvailable(dist, release.version());
                return new UpdatePlan.PackageManager(
                        effectiveSource,
                        release.version(),
                        cmd,
                        available,
                        effectiveSource.id() + " installs are read-only; self-update disabled"
                );
            }

            if (!effectiveSource.isPackageManager() || effectivePolicy.preferSelfUpdate()) {
                return new UpdatePlan.SelfUpdate(
                        release.version(),
                        critical,
                        effectiveSource.isPackageManager() && effectivePolicy.preferSelfUpdate(),
                        "direct self-update"
                );
            }

            if (critical && effectivePolicy.allowCriticalBypass()) {
                return new UpdatePlan.SelfUpdate(
                        release.version(),
                        true,
                        true,
                        "critical release bypassed " + effectiveSource.id() + " package manager"
                );
            }

            ThoonClient.DistributionStatus dist = findDistribution(distributions, effectiveSource, packageId);
            boolean available = dist != null
                    ? isDistributionAvailable(dist, release.version())
                    : !effectivePolicy.requirePmAvailability();
            String cmd = effectiveSource.upgradeCommand(packageId);
            String reason = available
                    ? "update available via " + effectiveSource.id()
                    : "waiting for " + effectiveSource.id() + " package to publish " + release.version();
            return new UpdatePlan.PackageManager(effectiveSource, release.version(), cmd, available, reason);
        }

        return new UpdatePlan.None();
    }

    /** Computes a rollback plan from a server {@link ThoonClient.RollbackDirective}. */
    public static UpdatePlan planRollback(
            ThoonClient.RollbackDirective directive,
            InstallSource source,
            String packageId
    ) {
        if (directive == null || !directive.recommended()) {
            return new UpdatePlan.None();
        }
        InstallSource effectiveSource = source != null ? source : UNKNOWN;
        if (effectiveSource.isReadOnly()) {
            String cmd = effectiveSource.upgradeCommand(packageId);
            String suffix = cmd != null ? " via `" + cmd + "`" : "";
            return new UpdatePlan.Manual(
                    effectiveSource,
                    directive.toVersion(),
                    effectiveSource.id() + " is read-only; roll back manually to "
                            + directive.toVersion() + " (" + directive.reason() + ")" + suffix
            );
        }
        String cmd = effectiveSource.isPackageManager() ? effectiveSource.upgradeCommand(packageId) : null;
        return new UpdatePlan.Rollback(
                directive.fromVersion(),
                directive.toVersion(),
                directive.critical(),
                directive.reason(),
                cmd
        );
    }
}
