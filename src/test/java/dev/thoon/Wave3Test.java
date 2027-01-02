package dev.thoon;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class Wave3Test {

    @Test
    void parsesDistributionsRollbackAndHeader() throws Exception {
        HttpServer server = startServer();
        try {
            String base = "http://127.0.0.1:" + server.getAddress().getPort();
            AtomicInteger step = new AtomicInteger();

            server.createContext("/u/acme/desktop/ch/stable/generic.json", ex -> {
                int n = step.incrementAndGet();
                if (n == 1) {
                    String json = "{"
                            + "\"version\":\"2.0.0\","
                            + "\"critical\":false,"
                            + "\"assets\":[],"
                            + "\"distributions\":[{\"ecosystem\":\"homebrew\",\"packageId\":\"acme/app\",\"version\":\"2.0.0\",\"status\":\"synced\",\"checkedAtMs\":1700000000000}],"
                            + "\"rollback\":{\"recommended\":true,\"fromVersion\":\"2.0.0\",\"toVersion\":\"1.9.0\",\"reason\":\"halted\",\"critical\":true}"
                            + "}";
                    sendJson(ex, 200, json);
                } else {
                    ex.getResponseHeaders().add("X-Thoon-Rollback-To", "1.8.0");
                    ex.sendResponseHeaders(204, -1);
                    ex.close();
                }
            });

            ThoonClient client = new ThoonClient(ThoonClient.Options.builder("acme", "desktop", "2.0.0")
                    .baseUrl(base).build());

            var r1 = (ThoonClient.UpdateResult.Available) client.checkUpdate();
            assertEquals(1, r1.distributions().size());
            assertEquals("homebrew", r1.distributions().get(0).ecosystem());
            assertEquals("synced", r1.distributions().get(0).status());
            assertNotNull(r1.rollback());
            assertTrue(r1.rollback().recommended());
            assertEquals("1.9.0", r1.rollback().toVersion());
            assertEquals("halted", r1.rollback().reason());
            assertTrue(r1.rollback().critical());
            assertEquals(r1.release().distributions(), r1.distributions());
            assertEquals(r1.release().rollback(), r1.rollback());

            var r2 = (ThoonClient.UpdateResult.Current) client.checkUpdate();
            assertNotNull(r2.rollback());
            assertEquals("1.8.0", r2.rollback().toVersion());
            assertEquals("2.0.0", r2.rollback().fromVersion());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void verifyLicenseSetLicenseKeyClearsEtagAndArtifactVerifierRuns() throws Exception {
        HttpServer server = startServer();
        Path tmpDir = Files.createTempDirectory("thoon-java-wave3-");
        try {
            String base = "http://127.0.0.1:" + server.getAddress().getPort();
            byte[] payload = "signed-binary".getBytes(StandardCharsets.UTF_8);
            String hex = sha256Hex(payload);

            AtomicReference<String> seenInm = new AtomicReference<>();
            AtomicReference<String> seenLicense = new AtomicReference<>();

            server.createContext("/u/acme/desktop/ch/stable/generic.json", ex -> {
                seenInm.set(ex.getRequestHeaders().getFirst("If-None-Match"));
                ex.getResponseHeaders().add("ETag", "\"etag-1\"");
                sendJson(ex, 200, "{\"version\":\"1.1.0\",\"assets\":[]}");
            });
            server.createContext("/u/acme/desktop/access/verify", ex -> {
                seenLicense.set(ex.getRequestHeaders().getFirst("X-License-Key"));
                String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                if (body.contains("good-key")) {
                    sendJson(ex, 200, "{\"valid\":true,\"accessMode\":\"licensed\",\"maxPublishedAtMs\":999,\"subject\":\"alice\"}");
                } else {
                    sendJson(ex, 403, "{\"valid\":false,\"accessMode\":\"denied\",\"error\":{\"code\":\"EXPIRED\",\"message\":\"Expired\"}}");
                }
            });
            server.createContext("/r/ast_1", ex -> {
                ex.sendResponseHeaders(200, payload.length);
                ex.getResponseBody().write(payload);
                ex.close();
            });

            AtomicBoolean allowArtifact = new AtomicBoolean(false);
            ThoonClient client = new ThoonClient(ThoonClient.Options.builder("acme", "desktop", "1.0.0")
                    .baseUrl(base)
                    .licenseKey("initial-key")
                    .artifactVerifier((bytes, asset) -> allowArtifact.get())
                    .build());

            // Populate ETag cache then clear via setLicenseKey
            client.checkUpdate();
            client.setLicenseKey("good-key");
            client.checkUpdate();
            assertNull(seenInm.get());

            var ok = client.verifyLicense("good-key");
            assertTrue(ok.valid());
            assertEquals("licensed", ok.accessMode());
            assertEquals(999L, ok.maxPublishedAtMs());
            assertEquals("alice", ok.subject());
            assertEquals("good-key", seenLicense.get());

            var denied = client.verifyLicense("bad-key");
            assertFalse(denied.valid());
            assertEquals("denied", denied.accessMode());
            assertEquals("EXPIRED", denied.errorCode());

            // ArtifactVerifier rejects then accepts
            ThoonClient.Asset asset = new ThoonClient.Asset(
                    "ast_1", "darwin", "aarch64", "full", "main", "app.bin",
                    (long) payload.length, hex, base + "/r/ast_1"
            );
            assertThrows(ThoonException.class, () -> client.downloadVerified(asset));
            Path dest = tmpDir.resolve("app.bin");
            assertThrows(ThoonException.class, () -> client.downloadVerifiedToFile(asset, dest));
            assertFalse(Files.exists(dest));

            allowArtifact.set(true);
            assertArrayEquals(payload, client.downloadVerified(asset));
            client.downloadVerifiedToFile(asset, dest);
            assertArrayEquals(payload, Files.readAllBytes(dest));
        } finally {
            server.stop(0);
            Files.deleteIfExists(tmpDir.resolve("app.bin"));
            Files.deleteIfExists(tmpDir);
        }
    }

    @Test
    void installSourceAndPlanningGuardrails() {
        assertEquals(InstallSource.HOMEBREW, InstallSource.detectInstallSource("/opt/homebrew/Cellar/app/1.0/bin/app"));
        assertEquals(InstallSource.HOMEBREW_CASK, InstallSource.detectInstallSource("/opt/homebrew/Caskroom/app/1.0/App.app"));
        assertEquals(InstallSource.NIX, InstallSource.detectInstallSource("/nix/store/abc-app/bin/app"));
        assertEquals(InstallSource.FLATPAK, InstallSource.detectInstallSource("/app/bin/my-app"));
        assertEquals(InstallSource.SNAP, InstallSource.detectInstallSource("/snap/my-app/1/bin/my-app"));
        assertEquals(InstallSource.WINGET, InstallSource.detectInstallSource("C:\\Users\\u\\AppData\\Local\\Microsoft\\WinGet\\Packages\\a\\a.exe"));
        assertEquals(InstallSource.DIRECT, InstallSource.detectInstallSource("/opt/my-app/my-app"));

        assertTrue(InstallSource.NIX.isReadOnly());
        assertTrue(InstallSource.FLATPAK.isReadOnly());
        assertFalse(InstallSource.HOMEBREW.isReadOnly());
        assertEquals("brew upgrade acme/tap/app", InstallSource.HOMEBREW.upgradeCommand("acme/tap/app"));

        var synced = new ThoonClient.DistributionStatus("homebrew", "acme/tap/app", "2.0.0", "synced", 1L);
        var lagging = new ThoonClient.DistributionStatus("homebrew", "acme/tap/app", "1.9.0", "lagging", 1L);

        var relNormalSynced = new ThoonClient.Release("2.0.0", "r1", null, null, false, List.of(), List.of(synced), null);
        var relNormalLagging = new ThoonClient.Release("2.0.0", "r1", null, null, false, List.of(), List.of(lagging), null);
        var relCritical = new ThoonClient.Release("2.0.1", "r2", null, null, true, List.of(), List.of(lagging), null);

        var pSynced = InstallSource.planUpdate(
                new ThoonClient.UpdateResult.Available(relNormalSynced, null, null, null),
                InstallSource.HOMEBREW, "acme/tap/app", InstallSource.UpdatePolicy.defaults());
        assertInstanceOf(InstallSource.UpdatePlan.PackageManager.class, pSynced);
        assertTrue(((InstallSource.UpdatePlan.PackageManager) pSynced).available());

        var pLagging = InstallSource.planUpdate(
                new ThoonClient.UpdateResult.Available(relNormalLagging, null, null, null),
                InstallSource.HOMEBREW, "acme/tap/app", InstallSource.UpdatePolicy.defaults());
        assertFalse(((InstallSource.UpdatePlan.PackageManager) pLagging).available());

        var pCriticalBypass = InstallSource.planUpdate(
                new ThoonClient.UpdateResult.Available(relCritical, null, null, null),
                InstallSource.HOMEBREW, "acme/tap/app", InstallSource.UpdatePolicy.defaults());
        assertInstanceOf(InstallSource.UpdatePlan.SelfUpdate.class, pCriticalBypass);
        assertTrue(((InstallSource.UpdatePlan.SelfUpdate) pCriticalBypass).bypassedPm());

        var pReadOnly = InstallSource.planUpdate(
                new ThoonClient.UpdateResult.Available(relCritical, null, null, null),
                InstallSource.NIX, "nixpkgs#app", InstallSource.UpdatePolicy.defaults());
        assertInstanceOf(InstallSource.UpdatePlan.PackageManager.class, pReadOnly);

        var dir = new ThoonClient.RollbackDirective(true, "2.0.0", "1.9.0", "halted", true);
        var rbDirect = InstallSource.planRollback(dir, InstallSource.DIRECT, null);
        assertInstanceOf(InstallSource.UpdatePlan.Rollback.class, rbDirect);
        var rbReadOnly = InstallSource.planRollback(dir, InstallSource.FLATPAK, "dev.acme.App");
        assertInstanceOf(InstallSource.UpdatePlan.Manual.class, rbReadOnly);
    }

    @Test
    void updateLockAndBootHealthGuardAndEnvHelpers() throws Exception {
        Path tmpDir = Files.createTempDirectory("thoon-java-guard-");
        try {
            Path lockPath = tmpDir.resolve("update.lock");
            try (UpdateLock lock = UpdateLock.acquire(lockPath, Duration.ofMinutes(10), ProcessHandle.current().pid(), 1000L)) {
                assertTrue(Files.exists(lockPath));
                assertThrows(ThoonException.class, () -> UpdateLock.acquire(lockPath, Duration.ofMinutes(10), ProcessHandle.current().pid(), 1000L));
            }
            assertFalse(Files.exists(lockPath));

            // Stale lock recovery
            Files.writeString(lockPath, "{\"pid\":999999,\"createdAtMs\":1}");
            try (UpdateLock recovered = UpdateLock.acquire(lockPath, Duration.ofMinutes(10), ProcessHandle.current().pid(), 1000L)) {
                assertTrue(Files.exists(lockPath));
            }
            assertFalse(Files.exists(lockPath));

            // BootHealthGuard crash-loop auto-rollback
            AtomicBoolean rolledBack = new AtomicBoolean(false);
            BootHealthGuard g1 = new BootHealthGuard(tmpDir, "1.0.0", 2, ctx -> rolledBack.set(true));
            g1.recordUpdatePending("1.1.0", tmpDir.resolve("app.prev").toString());

            BootHealthGuard g2 = new BootHealthGuard(tmpDir, "1.1.0", 2, ctx -> rolledBack.set(true));
            assertFalse(g2.checkOnBoot().rolledBack());
            assertTrue(g2.checkOnBoot().rolledBack());
            assertTrue(rolledBack.get());
            assertTrue(g2.isVersionSkipped("1.1.0"));

            // Env helpers
            assertTrue(ThoonClient.isUpdateCheckDisabled(Map.of("THOON_NO_UPDATE_CHECK", "1")));
            assertFalse(ThoonClient.isUpdateCheckDisabled(Map.of("THOON_NO_UPDATE_CHECK", "0")));
            var env = ThoonClient.EnvOptions.read(Map.of(
                    "THOON_CHANNEL", "beta",
                    "THOON_LICENSE_KEY", "k1",
                    "CI", "true",
                    "NO_COLOR", "1"
            ));
            assertEquals("beta", env.channel());
            assertEquals("k1", env.licenseKey());
            assertTrue(env.ci());
            assertTrue(env.noColor());
        } finally {
            Files.deleteIfExists(tmpDir.resolve("update.lock"));
            Files.deleteIfExists(tmpDir.resolve(BootHealthGuard.STATE_FILE_NAME));
            Files.deleteIfExists(tmpDir);
        }
    }

    @Test
    void reportStartIncludesEnrichedFieldsAndUncaughtHandlerInstalls() throws Exception {
        HttpServer server = startServer();
        try {
            String base = "http://127.0.0.1:" + server.getAddress().getPort();
            AtomicReference<String> bootBody = new AtomicReference<>();
            server.createContext("/c/desktop/boot-ok", ex -> {
                bootBody.set(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                sendJson(ex, 202, "{\"accepted\":true}");
            });

            ThoonClient client = new ThoonClient(ThoonClient.Options.builder("acme", "desktop", "1.0.0")
                    .baseUrl(base).build());
            client.reportStart(ThoonClient.ReportStartOptions.builder()
                    .installSource("homebrew")
                    .packagingFormat("tar.gz")
                    .bypassedPm(true)
                    .libc("glibc")
                    .emulatedArch(false)
                    .updateDurationMs(420L)
                    .build());

            String body = bootBody.get();
            assertNotNull(body);
            assertTrue(body.contains("\"installSource\":\"homebrew\""));
            assertTrue(body.contains("\"packagingFormat\":\"tar.gz\""));
            assertTrue(body.contains("\"bypassedPm\":true"));
            assertTrue(body.contains("\"libc\":\"glibc\""));
            assertTrue(body.contains("\"emulatedArch\":false"));
            assertTrue(body.contains("\"updateDurationMs\":420"));

            var prev = Thread.getDefaultUncaughtExceptionHandler();
            try {
                client.installUncaughtExceptionHandler();
                assertNotNull(Thread.getDefaultUncaughtExceptionHandler());
            } finally {
                Thread.setDefaultUncaughtExceptionHandler(prev);
            }
        } finally {
            server.stop(0);
        }
    }

    private static HttpServer startServer() throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.start();
        return server;
    }

    private static void sendJson(HttpExchange ex, int status, String json) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().add("Content-Type", "application/json");
        ex.sendResponseHeaders(status, bytes.length);
        ex.getResponseBody().write(bytes);
        ex.close();
    }

    private static String sha256Hex(byte[] bytes) throws Exception {
        byte[] hash = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder sb = new StringBuilder(hash.length * 2);
        for (byte b : hash) {
            sb.append(String.format(Locale.ROOT, "%02x", b));
        }
        return sb.toString();
    }
}
