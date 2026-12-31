package dev.thoon;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Locale;
import java.util.Objects;

/**
 * Minimal zero-dependency Java 17 client for Thoon using {@link HttpClient}.
 * Builds {@code update4j.xml} and {@code generic.json} feed URLs and sends
 * {@code boot-ok} and Crash Guard reports.
 */
public final class ThoonClient {
    public static final String DEFAULT_BASE_URL = "https://api.thoon.dev";

    public record Options(
            String org,
            String project,
            String channel,
            String currentVersion,
            String platform,
            String arch,
            String deviceId,
            String licenseKey,
            String baseUrl,
            String feedBaseUrl
    ) {
        public Options(String org, String project, String channel, String currentVersion) {
            this(org, project, channel, currentVersion, null, null, null, null, DEFAULT_BASE_URL, null);
        }
    }

    public record CrashReport(String errorType, String message, String signature) {}

    public record UpdateResponse(int statusCode, String body, String minVersion, String skewStatus) {
        public boolean isAvailable() {
            return statusCode >= 200 && statusCode < 300 && statusCode != 204;
        }

        public boolean isCurrent() {
            return statusCode == 204;
        }

        public boolean isManualUpdateRequired() {
            return statusCode == 426;
        }
    }

    private static final int MAX_REDIRECTS = 5;

    private final Options options;
    private final HttpClient http;
    private final String baseUrl;
    private final String feedBaseUrl;
    private final String channel;
    private final String platform;
    private final String arch;

    public ThoonClient(Options options) {
        this(
                options,
                HttpClient.newBuilder()
                        .connectTimeout(Duration.ofSeconds(10))
                        .followRedirects(HttpClient.Redirect.NEVER)
                        .build()
        );
    }

    public ThoonClient(Options options, HttpClient http) {
        if (options == null || isBlank(options.org()) || isBlank(options.project())) {
            throw new IllegalArgumentException("org and project are required");
        }
        this.options = options;
        this.http = http;
        this.baseUrl = trimTrailingSlashes(isBlank(options.baseUrl()) ? DEFAULT_BASE_URL : options.baseUrl());
        this.feedBaseUrl = isBlank(options.feedBaseUrl()) ? null : trimTrailingSlashes(options.feedBaseUrl());
        this.channel = isBlank(options.channel()) ? "stable" : options.channel();
        this.platform = isBlank(options.platform()) ? detectPlatform() : options.platform();
        this.arch = isBlank(options.arch()) ? detectArch() : options.arch();
    }

    public String update4jUrl() {
        return update4jUrl(null);
    }

    public String update4jUrl(String overrideChannel) {
        return feedBase(overrideChannel) + "/update4j.xml";
    }

    public String genericManifestUrl() {
        return genericManifestUrl(null);
    }

    public String genericManifestUrl(String overrideChannel) {
        return feedBase(overrideChannel) + "/generic.json";
    }

    public String genericCheckUrl() {
        return genericCheckUrl(null);
    }

    public String genericCheckUrl(String overrideChannel) {
        return genericManifestUrl(overrideChannel)
                + "?platform=" + encodeQuery(platform)
                + "&arch=" + encodeQuery(arch)
                + "&currentVersion=" + encodeQuery(nullToEmpty(options.currentVersion()));
    }

    public UpdateResponse checkUpdate() throws IOException, InterruptedException {
        return checkUpdate(null);
    }

    public UpdateResponse checkUpdate(String overrideChannel) throws IOException, InterruptedException {
        HttpResponse<String> res = sendFollowingRedirects(
                URI.create(genericCheckUrl(overrideChannel)),
                "GET",
                null,
                true
        );
        String minVersion = res.headers().firstValue("X-Thoon-Min-Version").orElse(null);
        String skewStatus = res.headers().firstValue("X-Thoon-Skew-Status").orElse(null);
        if (res.statusCode() != 204 && res.statusCode() != 426 && (res.statusCode() < 200 || res.statusCode() >= 300)) {
            throw new IOException("thoon: update check returned status " + res.statusCode() + ": " + res.body());
        }
        return new UpdateResponse(res.statusCode(), res.body(), minVersion, skewStatus);
    }

    public void reportBootOk() throws IOException, InterruptedException {
        String body = "{\"version\":\"" + jsonEscape(options.currentVersion())
                + "\",\"channel\":\"" + jsonEscape(channel)
                + "\",\"platform\":\"" + jsonEscape(platform)
                + "\",\"arch\":\"" + jsonEscape(arch) + "\"}";
        postReport("boot-ok", body);
    }

    public void reportCrash(CrashReport report) throws IOException, InterruptedException {
        Objects.requireNonNull(report, "report");
        String body = "{\"version\":\"" + jsonEscape(options.currentVersion())
                + "\",\"channel\":\"" + jsonEscape(channel)
                + "\",\"platform\":\"" + jsonEscape(platform)
                + "\",\"arch\":\"" + jsonEscape(arch)
                + "\",\"errorType\":\"" + jsonEscape(report.errorType())
                + "\",\"message\":\"" + jsonEscape(report.message())
                + "\",\"signature\":\"" + jsonEscape(report.signature()) + "\"}";
        postReport(null, body);
    }

    private void postReport(String suffix, String jsonBody) throws IOException, InterruptedException {
        String project = encodePath(options.project());
        String org = encodeQuery(options.org());
        String path = suffix == null
                ? "/c/" + project + "?org=" + org
                : "/c/" + project + "/" + suffix + "?org=" + org;
        HttpResponse<String> res = sendFollowingRedirects(
                URI.create(baseUrl + path),
                "POST",
                jsonBody,
                false
        );
        if (res.statusCode() < 200 || res.statusCode() >= 300) {
            throw new IOException("thoon: report returned status " + res.statusCode() + ": " + res.body());
        }
    }

    private HttpResponse<String> sendFollowingRedirects(
            URI initialUri,
            String initialMethod,
            String jsonBody,
            boolean includeLicense
    ) throws IOException, InterruptedException {
        URI currentUri = initialUri;
        String method = initialMethod;
        String body = jsonBody;
        boolean sendCustomHeaders = true;

        for (int hops = 0; hops <= MAX_REDIRECTS; hops++) {
            HttpRequest.Builder req = HttpRequest.newBuilder()
                    .uri(currentUri)
                    .timeout(Duration.ofSeconds(10));
            if ("POST".equals(method)) {
                req.header("Content-Type", "application/json");
                req.POST(HttpRequest.BodyPublishers.ofString(nullToEmpty(body), StandardCharsets.UTF_8));
            } else {
                req.GET();
            }
            if (sendCustomHeaders) {
                applyHeaders(req, includeLicense);
            }
            HttpResponse<String> res = http.send(req.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            int status = res.statusCode();
            if (status != 301 && status != 302 && status != 303 && status != 307 && status != 308) {
                return res;
            }
            String location = res.headers().firstValue("Location").orElse(null);
            if (isBlank(location)) {
                return res;
            }
            if (hops == MAX_REDIRECTS) {
                throw new IOException("thoon: too many redirects");
            }
            URI nextUri = currentUri.resolve(location);
            if ("https".equalsIgnoreCase(currentUri.getScheme()) && !"https".equalsIgnoreCase(nextUri.getScheme())) {
                throw new IOException("thoon: refused insecure redirect to " + nextUri.getScheme());
            }
            if (!isSameOrigin(currentUri, nextUri)) {
                sendCustomHeaders = false;
            }
            if (status == 303 || ((status == 301 || status == 302) && "POST".equals(method))) {
                method = "GET";
                body = null;
            }
            currentUri = nextUri;
        }
        throw new IOException("thoon: too many redirects");
    }

    private static boolean isSameOrigin(URI a, URI b) {
        if (a.getScheme() == null || b.getScheme() == null || a.getHost() == null || b.getHost() == null) {
            return false;
        }
        return a.getScheme().equalsIgnoreCase(b.getScheme())
                && a.getHost().equalsIgnoreCase(b.getHost())
                && effectivePort(a) == effectivePort(b);
    }

    private static int effectivePort(URI uri) {
        if (uri.getPort() != -1) return uri.getPort();
        if ("https".equalsIgnoreCase(uri.getScheme())) return 443;
        if ("http".equalsIgnoreCase(uri.getScheme())) return 80;
        return -1;
    }

    private String feedBase(String overrideChannel) {
        String ch = encodePath(isBlank(overrideChannel) ? channel : overrideChannel);
        if (feedBaseUrl != null) {
            return feedBaseUrl + "/ch/" + ch;
        }
        return baseUrl + "/u/" + encodePath(options.org()) + "/" + encodePath(options.project()) + "/ch/" + ch;
    }

    private void applyHeaders(HttpRequest.Builder req, boolean includeLicense) {
        if (!isBlank(options.deviceId())) {
            req.header("X-Device-Id", options.deviceId());
        }
        if (includeLicense && !isBlank(options.licenseKey())) {
            req.header("X-License-Key", options.licenseKey());
        }
    }

    private static String detectPlatform() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (os.contains("mac") || os.contains("darwin")) return "darwin";
        if (os.contains("win")) return "windows";
        if (os.contains("linux")) return "linux";
        return "any";
    }

    private static String detectArch() {
        String arch = System.getProperty("os.arch", "").toLowerCase(Locale.ROOT);
        return switch (arch) {
            case "aarch64", "arm64" -> "aarch64";
            case "x86_64", "amd64" -> "x86_64";
            case "x86", "i386", "i686" -> "x86";
            case "arm", "armv7l" -> "armv7";
            default -> "universal";
        };
    }

    private static String jsonEscape(String value) {
        String input = nullToEmpty(value);
        StringBuilder out = new StringBuilder(input.length());
        for (int i = 0; i < input.length(); i++) {
            char ch = input.charAt(i);
            switch (ch) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (ch < 0x20) {
                        out.append(String.format(Locale.ROOT, "\\u%04x", (int) ch));
                    } else {
                        out.append(ch);
                    }
                }
            }
        }
        return out.toString();
    }

    private static String encodePath(String segment) {
        return URLEncoder.encode(segment, StandardCharsets.UTF_8).replace("+", "%20");
    }

    private static String encodeQuery(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private static String trimTrailingSlashes(String value) {
        int end = value.length();
        while (end > 0 && value.charAt(end - 1) == '/') {
            end--;
        }
        return value.substring(0, end);
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    private static String nullToEmpty(String value) {
        return value == null ? "" : value;
    }
}
