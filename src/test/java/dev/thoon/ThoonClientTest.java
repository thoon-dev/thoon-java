package dev.thoon;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

class ThoonClientTest {

    @Test
    void jsonParserHandlesObjectsArraysEscapesSurrogatesAndRejectsMalformed() {
        @SuppressWarnings("unchecked")
        Map<String, Object> obj = (Map<String, Object>) Json.parse(
                "{\"str\":\"hi\\n\\\"\\\\\\u0041\\uD83D\\uDE00\",\"num\":42,\"neg\":-3.5e2,\"ok\":true,\"no\":false,\"nil\":null,\"arr\":[1,2]}"
        );
        assertEquals("hi\n\"\\A\uD83D\uDE00", obj.get("str"));
        assertEquals(42L, obj.get("num"));
        assertEquals(-350.0, obj.get("neg"));
        assertEquals(Boolean.TRUE, obj.get("ok"));
        assertEquals(Boolean.FALSE, obj.get("no"));
        assertNull(obj.get("nil"));
        assertEquals(List.of(1L, 2L), obj.get("arr"));

        assertThrows(ThoonException.class, () -> Json.parse("{bad}"));
        assertThrows(ThoonException.class, () -> Json.parse("[1,]"));
        assertThrows(ThoonException.class, () -> Json.parse("true extra"));
        assertThrows(ThoonException.class, () -> Json.parse("\"\\uD83D\""));
    }

    @Test
    void constructorTrimsValidatesAndNormalizes() {
        assertThrows(IllegalArgumentException.class,
                () -> new ThoonClient(ThoonClient.Options.builder("  ", "proj", "1.0.0").build()));
        assertThrows(IllegalArgumentException.class,
                () -> new ThoonClient(ThoonClient.Options.builder("org", "", "1.0.0").build()));
        assertThrows(IllegalArgumentException.class,
                () -> new ThoonClient(ThoonClient.Options.builder("org", "proj", " ").build()));
        assertThrows(IllegalArgumentException.class,
                () -> new ThoonClient(ThoonClient.Options.builder("org", "proj", "1.0.0")
                        .baseUrl("http://evil.example").build()));
        assertThrows(IllegalArgumentException.class,
                () -> new ThoonClient(
                        ThoonClient.Options.builder("org", "proj", "1.0.0").build(),
                        HttpClient.newBuilder().followRedirects(HttpClient.Redirect.ALWAYS).build()
                ));

        ThoonClient client = new ThoonClient(ThoonClient.Options.builder(" acme ", " desktop ", " 1.2.0+build.1 ")
                .channel(" ")
                .platform("MacOS")
                .arch("x64")
                .build());
        assertEquals("https://api.thoon.dev/u/acme/desktop/ch/stable/generic.json", client.urls().genericJson());
        assertEquals("https://api.thoon.dev/u/acme/desktop/ch/beta/update4j.xml", client.update4jUrl(" beta "));
        assertEquals("darwin", ThoonClient.normalizePlatform("osx"));
        assertEquals("windows", ThoonClient.normalizePlatform("win32"));
        assertEquals("aarch64", ThoonClient.normalizeArch("arm64"));
        assertEquals("x86_64", ThoonClient.normalizeArch("amd64"));
        assertEquals("x86", ThoonClient.normalizeArch("i686"));
        assertEquals("armv7", ThoonClient.normalizeArch("armv7l"));
    }

    @Test
    void checkUpdateHandles200_304_204_And426() throws Exception {
        HttpServer server = startServer();
        try {
            String base = "http://127.0.0.1:" + server.getAddress().getPort();
            AtomicInteger step = new AtomicInteger();
            AtomicReference<String> seenIfNoneMatch = new AtomicReference<>();
            AtomicReference<String> seenQuery = new AtomicReference<>();

            server.createContext("/u/acme/desktop/ch/stable/generic.json", ex -> {
                int n = step.incrementAndGet();
                if (n == 1) {
                    seenQuery.set(ex.getRequestURI().getRawQuery());
                    ex.getResponseHeaders().add("ETag", "\"v1\"");
                    ex.getResponseHeaders().add("X-Thoon-Min-Version", "1.0.0");
                    ex.getResponseHeaders().add("X-Thoon-Skew-Status", "behind");
                    ex.getResponseHeaders().add("X-Thoon-Offered", "1");
                    String json = "{\"version\":\"1.1.0\",\"notes\":\"Fix\",\"assets\":[{"
                            + "\"id\":\"ast_1\",\"platform\":\"osx\",\"arch\":\"arm64\",\"kind\":\"full\","
                            + "\"component\":\"main\",\"fileName\":\"app.zip\",\"sizeBytes\":123,"
                            + "\"sha256\":\"" + "a".repeat(64) + "\",\"url\":\"" + base + "/r/ast_1\"}]}";
                    sendJson(ex, 200, json);
                } else if (n == 2) {
                    seenIfNoneMatch.set(ex.getRequestHeaders().getFirst("If-None-Match"));
                    ex.sendResponseHeaders(304, -1);
                    ex.close();
                } else if (n == 3) {
                    ex.getResponseHeaders().add("X-Thoon-Offered", "0");
                    ex.sendResponseHeaders(204, -1);
                    ex.close();
                } else {
                    sendJson(ex, 426, "{\"error\":{\"code\":\"MANUAL_UPDATE_REQUIRED\",\"details\":{"
                            + "\"minimumVersion\":\"1.5.0\",\"latestVersion\":\"2.0.0\",\"notes\":\"Manual\"}}}");
                }
            });

            ThoonClient client = new ThoonClient(ThoonClient.Options.builder("acme", "desktop", "1.0.0+build.7")
                    .baseUrl(base)
                    .platform("macos")
                    .arch("arm64")
                    .deviceId("dev-1")
                    .licenseKey("lic-1")
                    .build());

            ThoonClient.UpdateResult r1 = client.checkUpdate();
            assertInstanceOf(ThoonClient.UpdateResult.Available.class, r1);
            var avail = (ThoonClient.UpdateResult.Available) r1;
            assertEquals("1.1.0", avail.release().version());
            assertNotNull(avail.asset());
            assertEquals("app.zip", avail.asset().fileName());
            assertEquals("\"v1\"", avail.etag());
            assertEquals(Boolean.TRUE, avail.skew().offered());
            assertTrue(seenQuery.get().contains("currentVersion=1.0.0%2Bbuild.7"));

            ThoonClient.UpdateResult r2 = client.checkUpdate();
            assertInstanceOf(ThoonClient.UpdateResult.NotModified.class, r2);
            assertEquals("\"v1\"", seenIfNoneMatch.get());
            assertEquals("1.1.0", ((ThoonClient.UpdateResult.NotModified) r2).release().version());

            ThoonClient.UpdateResult r3 = client.checkUpdate(null, "\"other\"");
            assertInstanceOf(ThoonClient.UpdateResult.Current.class, r3);
            assertEquals(Boolean.FALSE, r3.skew().offered());

            ThoonClient.UpdateResult r4 = client.checkUpdate(null, "\"other\"");
            assertInstanceOf(ThoonClient.UpdateResult.ManualUpdateRequired.class, r4);
            var manual = (ThoonClient.UpdateResult.ManualUpdateRequired) r4;
            assertEquals("1.5.0", manual.minimumVersion());
            assertEquals("2.0.0", manual.latestVersion());
            assertEquals("Manual", manual.notes());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void redirectStripsHeadersCrossOriginAndRejectsInvalidSchemes() throws Exception {
        HttpServer s1 = startServer();
        HttpServer s2 = startServer();
        try {
            String base1 = "http://127.0.0.1:" + s1.getAddress().getPort();
            String base2 = "http://127.0.0.1:" + s2.getAddress().getPort();
            AtomicReference<String> leakedLicense = new AtomicReference<>();
            AtomicReference<String> leakedDevice = new AtomicReference<>();

            s1.createContext("/u/acme/desktop/ch/stable/generic.json", ex -> {
                ex.getResponseHeaders().add("Location", base2 + "/target");
                ex.sendResponseHeaders(302, -1);
                ex.close();
            });
            s2.createContext("/target", ex -> {
                leakedLicense.set(ex.getRequestHeaders().getFirst("X-License-Key"));
                leakedDevice.set(ex.getRequestHeaders().getFirst("X-Device-Id"));
                ex.sendResponseHeaders(204, -1);
                ex.close();
            });

            ThoonClient client = new ThoonClient(ThoonClient.Options.builder("acme", "desktop", "1.0.0")
                    .baseUrl(base1)
                    .deviceId("dev-1")
                    .licenseKey("lic-1")
                    .build());

            ThoonClient.UpdateResult res = client.checkUpdate();
            assertInstanceOf(ThoonClient.UpdateResult.Current.class, res);
            assertNull(leakedLicense.get());
            assertNull(leakedDevice.get());

            s1.createContext("/u/acme/desktop/ch/bad/generic.json", ex -> {
                ex.getResponseHeaders().add("Location", "ftp://evil.example/file");
                ex.sendResponseHeaders(302, -1);
                ex.close();
            });
            assertThrows(ThoonException.class, () -> client.checkUpdate("bad"));
        } finally {
            s1.stop(0);
            s2.stop(0);
        }
    }

    @Test
    void downloadVerifiedSupportsPrefixAndAtomicFileCleanup() throws Exception {
        HttpServer server = startServer();
        Path tmpDir = Files.createTempDirectory("thoon-java-test-");
        try {
            byte[] payload = "verified installer bytes".getBytes(StandardCharsets.UTF_8);
            String hex = sha256Hex(payload);
            String base = "http://127.0.0.1:" + server.getAddress().getPort();
            AtomicReference<String> authHeader = new AtomicReference<>();

            server.createContext("/r/ast_1", ex -> {
                authHeader.set(ex.getRequestHeaders().getFirst("X-License-Key"));
                ex.sendResponseHeaders(200, payload.length);
                ex.getResponseBody().write(payload);
                ex.close();
            });

            ThoonClient client = new ThoonClient(ThoonClient.Options.builder("acme", "desktop", "1.0.0")
                    .baseUrl(base)
                    .licenseKey("secret")
                    .build());

            ThoonClient.Asset good = new ThoonClient.Asset(
                    "ast_1", "darwin", "aarch64", "full", "main", "app.bin",
                    (long) payload.length, "sha256:" + hex.toUpperCase(Locale.ROOT), base + "/r/ast_1"
            );
            assertArrayEquals(payload, client.downloadVerified(good));
            assertNull(authHeader.get());

            Path dest = tmpDir.resolve("app.bin");
            client.downloadVerifiedToFile(good, dest);
            assertArrayEquals(payload, Files.readAllBytes(dest));

            ThoonClient.Asset mismatch = new ThoonClient.Asset(
                    "ast_1", "darwin", "aarch64", "full", "main", "app.bin",
                    (long) payload.length, "0".repeat(64), base + "/r/ast_1"
            );
            Path badDest = tmpDir.resolve("bad.bin");
            assertThrows(ThoonException.class, () -> client.downloadVerifiedToFile(mismatch, badDest));
            assertFalse(Files.exists(badDest));
            try (Stream<Path> files = Files.list(tmpDir)) {
                assertTrue(files.noneMatch(p -> p.getFileName().toString().startsWith(".thoon-")));
            }
        } finally {
            server.stop(0);
            try (Stream<Path> files = Files.list(tmpDir)) {
                for (Path p : files.toList()) {
                    Files.deleteIfExists(p);
                }
            }
            Files.deleteIfExists(tmpDir);
        }
    }

    @Test
    void changelogAndTelemetryWorkEndToEnd() throws Exception {
        HttpServer server = startServer();
        try {
            String base = "http://127.0.0.1:" + server.getAddress().getPort();
            AtomicReference<String> clQuery = new AtomicReference<>();
            AtomicReference<String> bootBody = new AtomicReference<>();
            AtomicInteger crashCount = new AtomicInteger();

            server.createContext("/u/acme/desktop/ch/stable/changelog.json", ex -> {
                clQuery.set(ex.getRequestURI().getRawQuery());
                String json = "{\"channel\":\"stable\",\"releases\":["
                        + "{\"id\":\"r1\",\"version\":\"1.2.0\",\"notes\":\"Hi\",\"url\":\"http://evil.example/x\"},"
                        + "{\"id\":\"r2\",\"version\":\"1.1.0\",\"notes\":\"Ok\",\"url\":\"https://thoon.dev/r/2\"}"
                        + "],\"nextCursor\":\"cur_2\"}";
                sendJson(ex, 200, json);
            });
            server.createContext("/c/desktop/boot-ok", ex -> {
                bootBody.set(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                sendJson(ex, 202, "{\"accepted\":true}");
            });
            server.createContext("/c/desktop", ex -> {
                crashCount.incrementAndGet();
                ex.sendResponseHeaders(204, -1);
                ex.close();
            });

            ThoonClient client = new ThoonClient(ThoonClient.Options.builder("acme", "desktop", "1.0.0")
                    .baseUrl(base)
                    .build());

            ThoonClient.ChangelogPage page = client.getChangelog(ThoonClient.ChangelogOptions.builder()
                    .since("1.0.0").limit(5).cursor("cur_1").build());
            assertTrue(clQuery.get().contains("since=1.0.0"));
            assertTrue(clQuery.get().contains("limit=5"));
            assertTrue(clQuery.get().contains("cursor=cur_1"));
            assertEquals("cur_2", page.nextCursor());
            assertNull(page.releases().get(0).url());
            assertEquals("https://thoon.dev/r/2", page.releases().get(1).url());

            client.reportStart(ThoonClient.ReportStartOptions.builder()
                    .rollbackFromVersion("1.0.1").rebootReason("ota_rollback").build());
            assertTrue(bootBody.get().contains("\"rollbackFromVersion\":\"1.0.1\""));
            assertTrue(bootBody.get().contains("\"rebootReason\":\"ota_rollback\""));

            client.reportCrash(new ThoonClient.CrashReport("RuntimeException", "boom"));
            client.reportCrash(new ThoonClient.CrashReport("RuntimeException", "ignored after 204"));
            assertEquals(1, crashCount.get());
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
