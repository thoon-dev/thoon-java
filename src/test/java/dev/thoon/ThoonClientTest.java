package dev.thoon;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.Authenticator;
import java.net.CookieHandler;
import java.net.InetSocketAddress;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;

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

    @Test
    void jsonRejectsDeepNestingOverflowAndLeadingZero() {
        String deep = "[".repeat(Json.MAX_DEPTH + 2) + "]".repeat(Json.MAX_DEPTH + 2);
        assertThrows(ThoonException.class, () -> Json.parse(deep));
        assertThrows(ThoonException.class, () -> Json.parse("1e999"));
        assertThrows(ThoonException.class, () -> Json.parse("01"));
    }

    @Test
    void httpsToHttpDowngradeRefused() {
        HttpClient stub = new StubHttpClient(req -> new StubResponse(
                302,
                HttpHeaders.of(Map.of("Location", List.of("http://127.0.0.1/downgrade")), (a, b) -> true),
                new byte[0],
                req
        ));
        ThoonClient client = new ThoonClient(
                ThoonClient.Options.builder("acme", "desktop", "1.0.0").build(),
                stub
        );
        assertThrows(ThoonException.class, client::checkUpdate);
    }

    @Test
    void redirectHopLimitEdgeLocationsAndPostMethods() throws Exception {
        HttpServer server = startServer();
        try {
            String base = "http://127.0.0.1:" + server.getAddress().getPort();

            // 5 hops succeed
            server.createContext("/u/acme/desktop/ch/five/generic.json", ex -> {
                ex.getResponseHeaders().add("Location", "/hop5/1");
                ex.sendResponseHeaders(302, -1);
                ex.close();
            });
            server.createContext("/hop5/", ex -> {
                int n = Integer.parseInt(ex.getRequestURI().getPath().substring("/hop5/".length()));
                if (n < 5) {
                    ex.getResponseHeaders().add("Location", "/hop5/" + (n + 1));
                    ex.sendResponseHeaders(302, -1);
                } else {
                    ex.sendResponseHeaders(204, -1);
                }
                ex.close();
            });

            // 6 hops fail
            server.createContext("/u/acme/desktop/ch/six/generic.json", ex -> {
                ex.getResponseHeaders().add("Location", "/hop6/1");
                ex.sendResponseHeaders(302, -1);
                ex.close();
            });
            server.createContext("/hop6/", ex -> {
                int n = Integer.parseInt(ex.getRequestURI().getPath().substring("/hop6/".length()));
                if (n < 6) {
                    ex.getResponseHeaders().add("Location", "/hop6/" + (n + 1));
                    ex.sendResponseHeaders(302, -1);
                } else {
                    ex.sendResponseHeaders(204, -1);
                }
                ex.close();
            });

            // Malformed Location, userinfo, and loopback -> remote HTTP
            server.createContext("/u/acme/desktop/ch/malformed/generic.json", ex -> {
                ex.getResponseHeaders().add("Location", "http://[invalid");
                ex.sendResponseHeaders(302, -1);
                ex.close();
            });
            server.createContext("/u/acme/desktop/ch/userinfo/generic.json", ex -> {
                ex.getResponseHeaders().add("Location", "https://user:pass@cdn.example.com/a");
                ex.sendResponseHeaders(302, -1);
                ex.close();
            });
            server.createContext("/u/acme/desktop/ch/remotehttp/generic.json", ex -> {
                ex.getResponseHeaders().add("Location", "http://evil.example/a");
                ex.sendResponseHeaders(302, -1);
                ex.close();
            });

            // POST 302 -> GET, POST 307 -> POST
            List<String> methods302 = new ArrayList<>();
            List<String> bodies302 = new ArrayList<>();
            server.createContext("/c/p302/boot-ok", ex -> {
                methods302.add(ex.getRequestMethod());
                bodies302.add(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                ex.getResponseHeaders().add("Location", "/final302");
                ex.sendResponseHeaders(302, -1);
                ex.close();
            });
            server.createContext("/final302", ex -> {
                methods302.add(ex.getRequestMethod());
                bodies302.add(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                sendJson(ex, 202, "{\"accepted\":true}");
            });

            List<String> methods307 = new ArrayList<>();
            List<String> bodies307 = new ArrayList<>();
            server.createContext("/c/p307/boot-ok", ex -> {
                methods307.add(ex.getRequestMethod());
                bodies307.add(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                ex.getResponseHeaders().add("Location", "/final307");
                ex.sendResponseHeaders(307, -1);
                ex.close();
            });
            server.createContext("/final307", ex -> {
                methods307.add(ex.getRequestMethod());
                bodies307.add(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                sendJson(ex, 202, "{\"accepted\":true}");
            });

            ThoonClient client = new ThoonClient(ThoonClient.Options.builder("acme", "desktop", "1.0.0")
                    .baseUrl(base).build());
            assertInstanceOf(ThoonClient.UpdateResult.Current.class, client.checkUpdate("five"));
            assertThrows(ThoonException.class, () -> client.checkUpdate("six"));
            assertThrows(ThoonException.class, () -> client.checkUpdate("malformed"));
            assertThrows(ThoonException.class, () -> client.checkUpdate("userinfo"));
            assertThrows(ThoonException.class, () -> client.checkUpdate("remotehttp"));

            ThoonClient c302 = new ThoonClient(ThoonClient.Options.builder("acme", "p302", "1.0.0")
                    .baseUrl(base).build());
            c302.reportStart();
            assertEquals(List.of("POST", "GET"), methods302);
            assertEquals("", bodies302.get(1));

            ThoonClient c307 = new ThoonClient(ThoonClient.Options.builder("acme", "p307", "1.0.0")
                    .baseUrl(base).build());
            c307.reportStart();
            assertEquals(List.of("POST", "POST"), methods307);
            assertEquals(bodies307.get(0), bodies307.get(1));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void retryAfter5xxOversizedZeroTelemetryChangelog304FoldedSkewAndPiiScrubbing() throws Exception {
        HttpServer server = startServer();
        try {
            String base = "http://127.0.0.1:" + server.getAddress().getPort();
            String futureDate = DateTimeFormatter.RFC_1123_DATE_TIME
                    .format(ZonedDateTime.now(ZoneOffset.UTC).plusSeconds(120));

            server.createContext("/u/acme/desktop/ch/r429sec/generic.json", ex -> {
                ex.getResponseHeaders().add("Retry-After", "25");
                sendJson(ex, 429, "slow down");
            });
            server.createContext("/u/acme/desktop/ch/r429date/generic.json", ex -> {
                ex.getResponseHeaders().add("Retry-After", futureDate);
                sendJson(ex, 429, "wait");
            });
            server.createContext("/u/acme/desktop/ch/r503/generic.json", ex -> sendJson(ex, 503, "down"));
            server.createContext("/u/acme/desktop/ch/big/generic.json", ex -> {
                byte[] big = new byte[(1024 * 1024) + 64];
                ex.sendResponseHeaders(200, big.length);
                ex.getResponseBody().write(big);
                ex.close();
            });
            server.createContext("/u/acme/desktop/ch/folded/generic.json", ex -> {
                ex.getResponseHeaders().add("X-Thoon-Min-Version", "1.2.0, 1.2.0");
                ex.getResponseHeaders().add("X-Thoon-Skew-Status", "behind, behind");
                ex.getResponseHeaders().add("X-Thoon-Offered", "1, 1");
                ex.sendResponseHeaders(204, -1);
                ex.close();
            });

            AtomicReference<String> seenClQuery = new AtomicReference<>();
            AtomicInteger clStep = new AtomicInteger();
            server.createContext("/u/acme/desktop/ch/stable/changelog.json", ex -> {
                seenClQuery.set(ex.getRequestURI().getRawQuery());
                if (clStep.incrementAndGet() == 2) {
                    ex.sendResponseHeaders(304, -1);
                    ex.close();
                    return;
                }
                ex.getResponseHeaders().add("ETag", "\"cl-1\"");
                sendJson(ex, 200, "{\"channel\":\"stable\",\"releases\":[],\"nextCursor\":null}");
            });

            AtomicInteger ztCalls = new AtomicInteger();
            server.createContext("/c/zt/boot-ok", ex -> {
                ztCalls.incrementAndGet();
                sendJson(ex, 202, "{\"accepted\":false,\"reason\":\"zero_telemetry\"}");
            });

            AtomicReference<String> crashBody = new AtomicReference<>();
            server.createContext("/c/desktop", ex -> {
                crashBody.set(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                sendJson(ex, 202, "{\"accepted\":true}");
            });

            ThoonClient client = new ThoonClient(ThoonClient.Options.builder("acme", "desktop", "1.0.0")
                    .baseUrl(base).build());

            ThoonException ex429 = assertThrows(ThoonException.class, () -> client.checkUpdate("r429sec"));
            assertEquals(429, ex429.statusCode());
            assertEquals(25L, ex429.retryAfterSeconds());

            ThoonException ex429Date = assertThrows(ThoonException.class, () -> client.checkUpdate("r429date"));
            assertEquals(429, ex429Date.statusCode());
            assertNotNull(ex429Date.retryAfterSeconds());
            assertTrue(ex429Date.retryAfterSeconds() > 100L);

            ThoonException ex503 = assertThrows(ThoonException.class, () -> client.checkUpdate("r503"));
            assertEquals(503, ex503.statusCode());

            assertThrows(ThoonException.class, () -> client.checkUpdate("big"));

            ThoonClient.UpdateResult folded = client.checkUpdate("folded");
            assertEquals("1.2.0", folded.skew().minVersion());
            assertEquals("behind", folded.skew().status());
            assertEquals(Boolean.TRUE, folded.skew().offered());

            // Changelog 304 and space/% encoding (%20, not +)
            ThoonClient.ChangelogPage p1 = client.getChangelog(ThoonClient.ChangelogOptions.builder()
                    .cursor("a b%c").build());
            assertFalse(p1.notModified());
            assertTrue(seenClQuery.get().contains("cursor=a%20b%25c"));
            ThoonClient.ChangelogPage p2 = client.getChangelog(ThoonClient.ChangelogOptions.builder()
                    .cursor("a b%c").build());
            assertTrue(p2.notModified());
            assertEquals("\"cl-1\"", p2.etag());

            // Download preflight checks
            ThoonClient.Asset untrusted = new ThoonClient.Asset("1", "linux", "x86_64", "full", "main", "a", null, "a".repeat(64), "http://evil.example/a");
            assertThrows(ThoonException.class, () -> client.downloadVerified(untrusted));
            ThoonClient.Asset badHash = new ThoonClient.Asset("1", "linux", "x86_64", "full", "main", "a", null, "not-hex", base + "/r/1");
            assertThrows(ThoonException.class, () -> client.downloadVerified(badHash));

            // 202 zero_telemetry disables both start and crash
            ThoonClient ztClient = new ThoonClient(ThoonClient.Options.builder("acme", "zt", "1.0.0")
                    .baseUrl(base).build());
            ztClient.reportStart();
            ztClient.reportCrash(new ThoonClient.CrashReport("Err", "boom"));
            assertEquals(1, ztCalls.get());

            // Crash PII scrubbing
            client.reportCrash(new ThoonClient.CrashReport(
                    "IllegalStateException",
                    "User alice@example.com with Bearer tok_secret at /Users/alice/app.java",
                    "sig:/home/bob/main.java",
                    "at C:\\Users\\carol\\App.java:10"
            ));
            String sent = crashBody.get();
            assertNotNull(sent);
            assertFalse(sent.contains("alice@example.com"));
            assertFalse(sent.contains("tok_secret"));
            assertFalse(sent.contains("/Users/alice/"));
            assertFalse(sent.contains("/home/bob/"));
            assertFalse(sent.contains("carol"));
            assertTrue(sent.contains("[REDACTED_EMAIL]"));
            assertTrue(sent.contains("Bearer [REDACTED]"));
        } finally {
            server.stop(0);
        }
    }

    private interface StubResponder {
        HttpResponse<InputStream> respond(HttpRequest request);
    }

    private static final class StubHttpClient extends HttpClient {
        private final StubResponder responder;

        StubHttpClient(StubResponder responder) {
            this.responder = responder;
        }

        @Override public Optional<CookieHandler> cookieHandler() { return Optional.empty(); }
        @Override public Optional<Duration> connectTimeout() { return Optional.empty(); }
        @Override public Redirect followRedirects() { return Redirect.NEVER; }
        @Override public Optional<ProxySelector> proxy() { return Optional.empty(); }
        @Override public SSLContext sslContext() { return null; }
        @Override public SSLParameters sslParameters() { return null; }
        @Override public Optional<Authenticator> authenticator() { return Optional.empty(); }
        @Override public Version version() { return Version.HTTP_1_1; }
        @Override public Optional<Executor> executor() { return Optional.empty(); }

        @Override
        @SuppressWarnings("unchecked")
        public <T> HttpResponse<T> send(HttpRequest request, HttpResponse.BodyHandler<T> handler) {
            return (HttpResponse<T>) responder.respond(request);
        }

        @Override
        public <T> CompletableFuture<HttpResponse<T>> sendAsync(HttpRequest request, HttpResponse.BodyHandler<T> handler) {
            throw new UnsupportedOperationException();
        }

        @Override
        public <T> CompletableFuture<HttpResponse<T>> sendAsync(
                HttpRequest request, HttpResponse.BodyHandler<T> handler, HttpResponse.PushPromiseHandler<T> push) {
            throw new UnsupportedOperationException();
        }
    }

    private static final class StubResponse implements HttpResponse<InputStream> {
        private final int status;
        private final HttpHeaders headers;
        private final byte[] body;
        private final HttpRequest request;

        StubResponse(int status, HttpHeaders headers, byte[] body, HttpRequest request) {
            this.status = status;
            this.headers = headers;
            this.body = body;
            this.request = request;
        }

        @Override public int statusCode() { return status; }
        @Override public HttpRequest request() { return request; }
        @Override public Optional<HttpResponse<InputStream>> previousResponse() { return Optional.empty(); }
        @Override public HttpHeaders headers() { return headers; }
        @Override public InputStream body() { return new ByteArrayInputStream(body); }
        @Override public Optional<SSLSession> sslSession() { return Optional.empty(); }
        @Override public URI uri() { return request.uri(); }
        @Override public HttpClient.Version version() { return HttpClient.Version.HTTP_1_1; }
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
