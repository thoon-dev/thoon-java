package dev.thoon;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Minimal zero-dependency Java 17 client for Thoon using {@link HttpClient}.
 * Supports typed {@code generic.json} update checks (with ETag/304 and structured 426),
 * streaming SHA-256 verified downloads, changelogs, {@code boot-ok}, and Crash Guard reporting.
 *
 * <p>On Java 17, {@link HttpClient} is not {@link AutoCloseable}; callers that create many
 * clients should share a single {@link HttpClient} configured with
 * {@link HttpClient.Redirect#NEVER}.
 */
public final class ThoonClient {
    public static final String DEFAULT_BASE_URL = "https://api.thoon.dev";

    private static final int MAX_REDIRECTS = 5;
    private static final int MAX_JSON_BYTES = 1024 * 1024;
    private static final Duration METADATA_TIMEOUT = Duration.ofSeconds(10);
    private static final Duration TELEMETRY_TIMEOUT = Duration.ofSeconds(5);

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
        public static Builder builder(String org, String project, String currentVersion) {
            return new Builder(org, project, currentVersion);
        }

        public static final class Builder {
            private final String org;
            private final String project;
            private final String currentVersion;
            private String channel = "stable";
            private String platform;
            private String arch;
            private String deviceId;
            private String licenseKey;
            private String baseUrl = DEFAULT_BASE_URL;
            private String feedBaseUrl;

            private Builder(String org, String project, String currentVersion) {
                this.org = org;
                this.project = project;
                this.currentVersion = currentVersion;
            }

            public Builder channel(String channel) {
                this.channel = channel;
                return this;
            }

            public Builder platform(String platform) {
                this.platform = platform;
                return this;
            }

            public Builder arch(String arch) {
                this.arch = arch;
                return this;
            }

            public Builder deviceId(String deviceId) {
                this.deviceId = deviceId;
                return this;
            }

            public Builder licenseKey(String licenseKey) {
                this.licenseKey = licenseKey;
                return this;
            }

            public Builder baseUrl(String baseUrl) {
                this.baseUrl = baseUrl;
                return this;
            }

            public Builder feedBaseUrl(String feedBaseUrl) {
                this.feedBaseUrl = feedBaseUrl;
                return this;
            }

            public Options build() {
                return new Options(
                        org, project, channel, currentVersion,
                        platform, arch, deviceId, licenseKey, baseUrl, feedBaseUrl
                );
            }
        }
    }

    public record Asset(
            String id,
            String platform,
            String arch,
            String kind,
            String component,
            String fileName,
            Long sizeBytes,
            String sha256,
            String url
    ) {}

    public record Release(
            String version,
            String releaseId,
            String notes,
            String publishedAt,
            Boolean critical,
            List<Asset> assets
    ) {}

    public record SkewInfo(String minVersion, String status, Boolean offered) {}

    public sealed interface UpdateResult
            permits UpdateResult.Available,
                    UpdateResult.Current,
                    UpdateResult.NotModified,
                    UpdateResult.ManualUpdateRequired {
        SkewInfo skew();

        String etag();

        record Available(Release release, Asset asset, SkewInfo skew, String etag) implements UpdateResult {}

        record Current(SkewInfo skew, String etag) implements UpdateResult {}

        record NotModified(Release release, Asset asset, SkewInfo skew, String etag) implements UpdateResult {}

        record ManualUpdateRequired(
                String minimumVersion,
                String latestVersion,
                String notes,
                SkewInfo skew,
                String etag
        ) implements UpdateResult {}
    }

    public record ChangelogEntry(
            String id,
            String version,
            String notes,
            String publishedAt,
            Boolean critical,
            String url
    ) {}

    public record ChangelogPage(
            String channel,
            List<ChangelogEntry> releases,
            String nextCursor,
            String etag,
            boolean notModified
    ) {}

    public record ChangelogOptions(
            String since,
            Integer limit,
            String cursor,
            String channel,
            String ifNoneMatch
    ) {
        public static Builder builder() {
            return new Builder();
        }

        public static final class Builder {
            private String since;
            private Integer limit;
            private String cursor;
            private String channel;
            private String ifNoneMatch;

            public Builder since(String since) {
                this.since = since;
                return this;
            }

            public Builder limit(Integer limit) {
                this.limit = limit;
                return this;
            }

            public Builder cursor(String cursor) {
                this.cursor = cursor;
                return this;
            }

            public Builder channel(String channel) {
                this.channel = channel;
                return this;
            }

            public Builder ifNoneMatch(String ifNoneMatch) {
                this.ifNoneMatch = ifNoneMatch;
                return this;
            }

            public ChangelogOptions build() {
                return new ChangelogOptions(since, limit, cursor, channel, ifNoneMatch);
            }
        }
    }

    public record ReportStartOptions(String campaign, String rollbackFromVersion, String rebootReason) {
        public static Builder builder() {
            return new Builder();
        }

        public static final class Builder {
            private String campaign;
            private String rollbackFromVersion;
            private String rebootReason;

            public Builder campaign(String campaign) {
                this.campaign = campaign;
                return this;
            }

            public Builder rollbackFromVersion(String rollbackFromVersion) {
                this.rollbackFromVersion = rollbackFromVersion;
                return this;
            }

            public Builder rebootReason(String rebootReason) {
                this.rebootReason = rebootReason;
                return this;
            }

            public ReportStartOptions build() {
                return new ReportStartOptions(campaign, rollbackFromVersion, rebootReason);
            }
        }
    }

    public record CrashReport(String errorType, String message, String signature) {
        public CrashReport(String errorType, String message) {
            this(errorType, message, null);
        }
    }

    public record FeedUrls(
            String feedBase,
            String genericJson,
            String changelogJson,
            String appcastXml,
            String appcastWindowsXml,
            String update4jXml
    ) {}

    private record CachedRelease(String etag, Release release) {}

    private final Options options;
    private final HttpClient http;
    private final String org;
    private final String project;
    private final String currentVersion;
    private final String baseUrl;
    private final String feedBaseUrl;
    private final String channel;
    private final String platform;
    private final String arch;
    private final Map<String, CachedRelease> updateCache = new ConcurrentHashMap<>();
    private final Map<String, String> changelogEtags = new ConcurrentHashMap<>();
    private final AtomicBoolean telemetryDisabled = new AtomicBoolean(false);

    public ThoonClient(Options options) {
        this(
                options,
                HttpClient.newBuilder()
                        .connectTimeout(Duration.ofSeconds(15))
                        .followRedirects(HttpClient.Redirect.NEVER)
                        .build()
        );
    }

    public ThoonClient(Options options, HttpClient http) {
        Objects.requireNonNull(options, "options");
        Objects.requireNonNull(http, "http");
        if (http.followRedirects() != HttpClient.Redirect.NEVER) {
            throw new IllegalArgumentException(
                    "Injected HttpClient must use HttpClient.Redirect.NEVER to enforce redirect security"
            );
        }
        if (isBlank(options.org())) {
            throw new IllegalArgumentException("org is required");
        }
        if (isBlank(options.project())) {
            throw new IllegalArgumentException("project is required");
        }
        if (isBlank(options.currentVersion())) {
            throw new IllegalArgumentException("currentVersion is required");
        }

        String rawBaseUrl = isBlank(options.baseUrl()) ? DEFAULT_BASE_URL : options.baseUrl().trim();
        String trimmedBase = trimTrailingSlashes(rawBaseUrl);
        if (!isTrustedUrl(trimmedBase)) {
            throw new IllegalArgumentException("untrusted baseUrl: " + options.baseUrl());
        }

        String trimmedFeedBase = null;
        if (!isBlank(options.feedBaseUrl())) {
            trimmedFeedBase = trimTrailingSlashes(options.feedBaseUrl().trim());
            if (!isTrustedUrl(trimmedFeedBase)) {
                throw new IllegalArgumentException("untrusted feedBaseUrl: " + options.feedBaseUrl());
            }
        }

        this.options = options;
        this.http = http;
        this.org = options.org().trim();
        this.project = options.project().trim();
        this.currentVersion = options.currentVersion().trim();
        this.baseUrl = trimmedBase;
        this.feedBaseUrl = trimmedFeedBase;
        this.channel = isBlank(options.channel()) ? "stable" : options.channel().trim();
        this.platform = isBlank(options.platform()) ? detectPlatform() : normalizePlatform(options.platform());
        this.arch = isBlank(options.arch()) ? detectArch() : normalizeArch(options.arch());
    }

    public FeedUrls urls() {
        return urls(null);
    }

    public FeedUrls urls(String overrideChannel) {
        String base = feedBase(overrideChannel);
        return new FeedUrls(
                base,
                base + "/generic.json",
                base + "/changelog.json",
                base + "/appcast.xml",
                base + "/appcast-windows.xml",
                base + "/update4j.xml"
        );
    }

    public String update4jUrl() {
        return urls().update4jXml();
    }

    public String update4jUrl(String overrideChannel) {
        return urls(overrideChannel).update4jXml();
    }

    public UpdateResult checkUpdate() {
        return checkUpdate(null, null);
    }

    public UpdateResult checkUpdate(String overrideChannel) {
        return checkUpdate(overrideChannel, null);
    }

    public UpdateResult checkUpdate(String overrideChannel, String ifNoneMatch) {
        String url = urls(overrideChannel).genericJson()
                + "?platform=" + encodeQuery(platform)
                + "&arch=" + encodeQuery(arch)
                + "&currentVersion=" + encodeQuery(currentVersion);

        CachedRelease cached = updateCache.get(url);
        String etagToSend = ifNoneMatch != null ? ifNoneMatch : (cached != null ? cached.etag() : null);

        HttpResponse<InputStream> res = sendFollowingRedirects(
                URI.create(url),
                "GET",
                null,
                true,
                true,
                etagToSend,
                METADATA_TIMEOUT
        );
        try (InputStream bodyStream = res.body()) {
            SkewInfo skew = readSkew(res);
            String responseEtag = res.headers().firstValue("ETag").orElse(null);
            int status = res.statusCode();

            if (status == 204) {
                return new UpdateResult.Current(skew, responseEtag);
            }
            if (status == 304) {
                Release cachedRelease = cached != null ? cached.release() : null;
                Asset cachedAsset = cachedRelease != null
                        ? selectAsset(cachedRelease.assets(), platform, arch)
                        : null;
                return new UpdateResult.NotModified(
                        cachedRelease,
                        cachedAsset,
                        skew,
                        responseEtag != null ? responseEtag : etagToSend
                );
            }

            String body = readBoundedUtf8(bodyStream, MAX_JSON_BYTES);
            if (status == 426) {
                return parseManualUpdate(body, skew, responseEtag);
            }
            if (status < 200 || status >= 300) {
                throw new ThoonException("Update check returned status " + status + ": " + body, status);
            }

            Release release = parseRelease(body);
            Asset asset = selectAsset(release.assets(), platform, arch);
            if (!isBlank(responseEtag)) {
                updateCache.put(url, new CachedRelease(responseEtag, release));
            }
            return new UpdateResult.Available(release, asset, skew, responseEtag);
        } catch (IOException ex) {
            throw new ThoonException("Failed to read update response", ex);
        }
    }

    public byte[] downloadVerified(Asset asset) {
        String expectedHex = validateAssetForDownload(asset);
        HttpResponse<InputStream> res = sendFollowingRedirects(
                URI.create(asset.url()),
                "GET",
                null,
                false,
                false,
                null,
                null
        );
        try (InputStream in = res.body()) {
            if (res.statusCode() < 200 || res.statusCode() >= 300) {
                throw new ThoonException("Download returned status " + res.statusCode(), res.statusCode());
            }
            MessageDigest digest = sha256Digest();
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int read;
            while ((read = in.read(buf)) != -1) {
                digest.update(buf, 0, read);
                out.write(buf, 0, read);
            }
            verifyDigest(digest.digest(), expectedHex);
            return out.toByteArray();
        } catch (IOException ex) {
            throw new ThoonException("Download failed", ex);
        }
    }

    public void downloadVerifiedToFile(Asset asset, Path destination) {
        String expectedHex = validateAssetForDownload(asset);
        Objects.requireNonNull(destination, "destination");
        Path absDest = destination.toAbsolutePath();
        Path parent = absDest.getParent();
        if (parent == null) {
            throw new IllegalArgumentException("destination must have a parent directory");
        }
        Path tmp = null;
        try {
            Files.createDirectories(parent);
            tmp = Files.createTempFile(parent, ".thoon-", ".tmp");

            HttpResponse<InputStream> res = sendFollowingRedirects(
                    URI.create(asset.url()),
                    "GET",
                    null,
                    false,
                    false,
                    null,
                    null
            );
            try (InputStream in = res.body()) {
                if (res.statusCode() < 200 || res.statusCode() >= 300) {
                    throw new ThoonException("Download returned status " + res.statusCode(), res.statusCode());
                }
                MessageDigest digest = sha256Digest();
                try (OutputStream out = Files.newOutputStream(tmp)) {
                    byte[] buf = new byte[8192];
                    int read;
                    while ((read = in.read(buf)) != -1) {
                        digest.update(buf, 0, read);
                        out.write(buf, 0, read);
                    }
                }
                verifyDigest(digest.digest(), expectedHex);
            }

            try {
                Files.move(tmp, absDest, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException ex) {
                Files.move(tmp, absDest, StandardCopyOption.REPLACE_EXISTING);
            }
            tmp = null;
        } catch (IOException ex) {
            throw new ThoonException("Download to file failed", ex);
        } finally {
            if (tmp != null) {
                try {
                    Files.deleteIfExists(tmp);
                } catch (IOException ignored) {
                    // Best-effort temp cleanup.
                }
            }
        }
    }

    public ChangelogPage getChangelog() {
        return getChangelog(ChangelogOptions.builder().build());
    }

    public ChangelogPage getChangelog(ChangelogOptions opts) {
        ChangelogOptions effective = opts != null ? opts : ChangelogOptions.builder().build();
        List<String> query = new ArrayList<>();
        if (!isBlank(effective.since())) {
            query.add("since=" + encodeQuery(effective.since()));
        }
        if (effective.limit() != null) {
            query.add("limit=" + effective.limit());
        }
        if (!isBlank(effective.cursor())) {
            query.add("cursor=" + encodeQuery(effective.cursor()));
        }
        String url = urls(effective.channel()).changelogJson()
                + (query.isEmpty() ? "" : "?" + String.join("&", query));

        String etagToSend = effective.ifNoneMatch() != null
                ? effective.ifNoneMatch()
                : changelogEtags.get(url);

        HttpResponse<InputStream> res = sendFollowingRedirects(
                URI.create(url),
                "GET",
                null,
                true,
                true,
                etagToSend,
                METADATA_TIMEOUT
        );
        try (InputStream bodyStream = res.body()) {
            String responseEtag = res.headers().firstValue("ETag").orElse(null);
            int status = res.statusCode();
            if (status == 304) {
                return new ChangelogPage(
                        isBlank(effective.channel()) ? channel : effective.channel().trim(),
                        List.of(),
                        null,
                        responseEtag != null ? responseEtag : etagToSend,
                        true
                );
            }
            String body = readBoundedUtf8(bodyStream, MAX_JSON_BYTES);
            if (status < 200 || status >= 300) {
                throw new ThoonException("Changelog request returned status " + status + ": " + body, status);
            }
            ChangelogPage page = parseChangelog(body, responseEtag);
            if (!isBlank(responseEtag)) {
                changelogEtags.put(url, responseEtag);
            }
            return page;
        } catch (IOException ex) {
            throw new ThoonException("Failed to read changelog response", ex);
        }
    }

    public void reportStart() {
        reportStart(null);
    }

    public void reportStart(ReportStartOptions startOptions) {
        if (telemetryDisabled.get()) {
            return;
        }
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("version", currentVersion);
        payload.put("channel", channel);
        payload.put("platform", platform);
        payload.put("arch", arch);
        if (!isBlank(options.deviceId())) {
            payload.put("deviceId", options.deviceId());
        }
        if (startOptions != null) {
            if (!isBlank(startOptions.campaign())) {
                payload.put("campaign", startOptions.campaign());
            }
            if (!isBlank(startOptions.rollbackFromVersion())) {
                payload.put("rollbackFromVersion", startOptions.rollbackFromVersion());
            }
            if (!isBlank(startOptions.rebootReason())) {
                payload.put("rebootReason", startOptions.rebootReason());
            }
        }
        HttpResponse<InputStream> res = postReport("boot-ok", Json.stringifyObject(payload));
        try (InputStream bodyStream = res.body()) {
            String body = readBoundedUtf8(bodyStream, 16 * 1024);
            if (res.statusCode() < 200 || res.statusCode() >= 300) {
                throw new ThoonException("Report returned status " + res.statusCode() + ": " + body, res.statusCode());
            }
            if (res.statusCode() == 202 && !body.isEmpty()) {
                try {
                    Map<String, Object> obj = Json.asObject(Json.parse(body));
                    if (obj != null
                            && Boolean.FALSE.equals(Json.bool(obj, "accepted"))
                            && "zero_telemetry".equals(Json.str(obj, "reason"))) {
                        telemetryDisabled.set(true);
                    }
                } catch (ThoonException ignored) {
                    // Ignore malformed telemetry response bodies.
                }
            }
        } catch (IOException ex) {
            throw new ThoonException("Failed to read boot-ok response", ex);
        }
    }

    public void reportCrash(CrashReport report) {
        Objects.requireNonNull(report, "report");
        if (telemetryDisabled.get()) {
            return;
        }
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("version", currentVersion);
        payload.put("channel", channel);
        payload.put("platform", platform);
        payload.put("arch", arch);
        payload.put("errorType", report.errorType());
        payload.put("message", report.message());
        if (!isBlank(report.signature())) {
            payload.put("signature", report.signature());
        }
        HttpResponse<InputStream> res = postReport(null, Json.stringifyObject(payload));
        try (InputStream bodyStream = res.body()) {
            int status = res.statusCode();
            if (status == 204) {
                telemetryDisabled.set(true);
                return;
            }
            String body = readBoundedUtf8(bodyStream, 16 * 1024);
            if (status < 200 || status >= 300) {
                throw new ThoonException("Report returned status " + status + ": " + body, status);
            }
        } catch (IOException ex) {
            throw new ThoonException("Failed to read crash report response", ex);
        }
    }

    public static Asset selectAsset(List<Asset> assets, String platform, String arch) {
        if (assets == null || assets.isEmpty()) {
            return null;
        }
        String normPlatform = normalizePlatform(platform);
        String normArch = normalizeArch(arch);
        Asset main = pickAsset(assets, "main", normPlatform, normArch);
        return main != null ? main : pickAsset(assets, "cli", normPlatform, normArch);
    }

    private static Asset pickAsset(List<Asset> assets, String component, String normPlatform, String normArch) {
        Asset universalFallback = null;
        for (Asset asset : assets) {
            if (!"full".equals(asset.kind())) {
                continue;
            }
            String assetComponent = isBlank(asset.component()) ? "main" : asset.component();
            if (!component.equals(assetComponent)) {
                continue;
            }
            String ap = normalizePlatform(asset.platform());
            if (!ap.equals(normPlatform) && !"any".equals(ap)) {
                continue;
            }
            String aa = normalizeArch(asset.arch());
            if (aa.equals(normArch)) {
                return asset;
            }
            if ("universal".equals(aa) && universalFallback == null) {
                universalFallback = asset;
            }
        }
        return universalFallback;
    }

    public static String normalizePlatform(String value) {
        if (value == null) {
            return "any";
        }
        return switch (value.trim().toLowerCase(Locale.ROOT)) {
            case "macos", "osx", "mac", "darwin" -> "darwin";
            case "win32", "win", "windows" -> "windows";
            case "linux" -> "linux";
            case "ios" -> "ios";
            case "android" -> "android";
            default -> value.trim().toLowerCase(Locale.ROOT);
        };
    }

    public static String normalizeArch(String value) {
        if (value == null) {
            return "universal";
        }
        return switch (value.trim().toLowerCase(Locale.ROOT)) {
            case "arm64", "arm64e", "aarch64" -> "aarch64";
            case "amd64", "x64", "x86-64", "x86_64" -> "x86_64";
            case "ia32", "i386", "i686", "386", "x86" -> "x86";
            case "arm", "armv7l", "armv7" -> "armv7";
            case "universal" -> "universal";
            default -> value.trim().toLowerCase(Locale.ROOT);
        };
    }

    public static boolean isTrustedUrl(String rawUrl) {
        if (isBlank(rawUrl)) {
            return false;
        }
        try {
            URI uri = URI.create(rawUrl);
            if (uri.getRawUserInfo() != null) {
                return false;
            }
            String scheme = uri.getScheme();
            String host = uri.getHost();
            if (scheme == null || host == null) {
                return false;
            }
            if ("https".equalsIgnoreCase(scheme)) {
                return true;
            }
            if ("http".equalsIgnoreCase(scheme)) {
                String lowerHost = host.toLowerCase(Locale.ROOT);
                return "localhost".equals(lowerHost)
                        || "127.0.0.1".equals(lowerHost)
                        || "::1".equals(lowerHost)
                        || "[::1]".equals(lowerHost);
            }
            return false;
        } catch (IllegalArgumentException ex) {
            return false;
        }
    }

    private HttpResponse<InputStream> postReport(String suffix, String jsonBody) {
        String encodedProject = encodePath(project);
        String encodedOrg = encodeQuery(org);
        String path = suffix == null
                ? "/c/" + encodedProject + "?org=" + encodedOrg
                : "/c/" + encodedProject + "/" + suffix + "?org=" + encodedOrg;
        return sendFollowingRedirects(
                URI.create(baseUrl + path),
                "POST",
                jsonBody,
                false,
                true,
                null,
                TELEMETRY_TIMEOUT
        );
    }

    private HttpResponse<InputStream> sendFollowingRedirects(
            URI initialUri,
            String initialMethod,
            String jsonBody,
            boolean includeLicense,
            boolean includeDeviceId,
            String ifNoneMatch,
            Duration timeout
    ) {
        URI currentUri = initialUri;
        String method = initialMethod;
        String body = jsonBody;
        boolean sameOrigin = true;

        for (int hops = 0; hops <= MAX_REDIRECTS; hops++) {
            String scheme = currentUri.getScheme();
            if (scheme == null || (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme))) {
                throw new ThoonException("Refused unsupported URL scheme: " + scheme);
            }

            HttpRequest.Builder req = HttpRequest.newBuilder().uri(currentUri);
            if (timeout != null) {
                req.timeout(timeout);
            }
            if ("POST".equals(method)) {
                req.header("Content-Type", "application/json");
                req.POST(HttpRequest.BodyPublishers.ofString(body == null ? "" : body, StandardCharsets.UTF_8));
            } else {
                req.GET();
            }
            if (sameOrigin) {
                if (includeDeviceId && !isBlank(options.deviceId())) {
                    req.header("X-Device-Id", options.deviceId());
                }
                if (includeLicense && !isBlank(options.licenseKey())) {
                    req.header("X-License-Key", options.licenseKey());
                }
            }
            if (!isBlank(ifNoneMatch) && "GET".equals(method)) {
                req.header("If-None-Match", ifNoneMatch);
            }

            HttpResponse<InputStream> res;
            try {
                res = http.send(req.build(), HttpResponse.BodyHandlers.ofInputStream());
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                throw new ThoonException("Request interrupted", ex);
            } catch (IOException ex) {
                throw new ThoonException("HTTP request failed", ex);
            }

            int status = res.statusCode();
            if (status != 301 && status != 302 && status != 303 && status != 307 && status != 308) {
                return res;
            }

            closeQuietly(res.body());
            String location = res.headers().firstValue("Location").orElse(null);
            if (isBlank(location)) {
                throw new ThoonException("Redirect (" + status + ") missing Location header", status);
            }
            if (hops == MAX_REDIRECTS) {
                throw new ThoonException("Exceeded maximum redirect limit (" + MAX_REDIRECTS + ")");
            }

            URI nextUri = currentUri.resolve(location);
            String nextScheme = nextUri.getScheme();
            if (nextScheme == null || (!"http".equalsIgnoreCase(nextScheme) && !"https".equalsIgnoreCase(nextScheme))) {
                throw new ThoonException("Refused redirect to unsupported scheme: " + nextScheme);
            }
            if ("https".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(nextScheme)) {
                throw new ThoonException("Refused insecure HTTPS to HTTP redirect");
            }
            if (!isSameOrigin(currentUri, nextUri)) {
                sameOrigin = false;
            }
            if (status == 303 || ((status == 301 || status == 302) && "POST".equals(method))) {
                method = "GET";
                body = null;
            }
            currentUri = nextUri;
        }
        throw new ThoonException("Exceeded maximum redirect limit (" + MAX_REDIRECTS + ")");
    }

    private Release parseRelease(String body) {
        Map<String, Object> obj = Json.asObject(Json.parse(body));
        if (obj == null) {
            throw new ThoonException("Invalid release JSON payload: expected object");
        }
        String version = Json.str(obj, "version");
        if (isBlank(version)) {
            throw new ThoonException("Invalid release JSON payload: missing version");
        }
        List<Asset> assets = new ArrayList<>();
        List<Object> rawAssets = Json.asArray(obj.get("assets"));
        if (rawAssets != null) {
            for (Object item : rawAssets) {
                Map<String, Object> map = Json.asObject(item);
                if (map == null) {
                    continue;
                }
                String assetUrl = Json.str(map, "url");
                if (!isTrustedUrl(assetUrl)) {
                    continue;
                }
                assets.add(new Asset(
                        Json.str(map, "id"),
                        defaultString(Json.str(map, "platform"), "any"),
                        defaultString(Json.str(map, "arch"), "universal"),
                        defaultString(Json.str(map, "kind"), "full"),
                        defaultString(Json.str(map, "component"), "main"),
                        defaultString(Json.str(map, "fileName"), ""),
                        Json.longVal(map, "sizeBytes"),
                        Json.str(map, "sha256"),
                        assetUrl
                ));
            }
        }
        return new Release(
                version,
                Json.str(obj, "releaseId"),
                Json.str(obj, "notes"),
                Json.str(obj, "publishedAt"),
                Json.bool(obj, "critical"),
                List.copyOf(assets)
        );
    }

    private UpdateResult.ManualUpdateRequired parseManualUpdate(String body, SkewInfo skew, String etag) {
        String minVersion = null;
        String latestVersion = null;
        String notes = null;
        if (!isBlank(body)) {
            try {
                Map<String, Object> root = Json.asObject(Json.parse(body));
                if (root != null) {
                    Map<String, Object> err = Json.asObject(root.get("error"));
                    if (err != null) {
                        Map<String, Object> details = Json.asObject(err.get("details"));
                        if (details != null) {
                            minVersion = Json.str(details, "minimumVersion");
                            latestVersion = Json.str(details, "latestVersion");
                            notes = Json.str(details, "notes");
                        }
                    }
                }
            } catch (ThoonException ignored) {
                // Leave structured fields null when 426 body is malformed.
            }
        }
        return new UpdateResult.ManualUpdateRequired(minVersion, latestVersion, notes, skew, etag);
    }

    private ChangelogPage parseChangelog(String body, String etag) {
        Map<String, Object> obj = Json.asObject(Json.parse(body));
        if (obj == null) {
            throw new ThoonException("Invalid changelog JSON payload: expected object");
        }
        List<ChangelogEntry> entries = new ArrayList<>();
        List<Object> rawReleases = Json.asArray(obj.get("releases"));
        if (rawReleases != null) {
            for (Object item : rawReleases) {
                Map<String, Object> map = Json.asObject(item);
                if (map == null) {
                    continue;
                }
                String entryUrl = Json.str(map, "url");
                if (entryUrl != null && !isTrustedUrl(entryUrl)) {
                    entryUrl = null;
                }
                entries.add(new ChangelogEntry(
                        defaultString(Json.str(map, "id"), ""),
                        defaultString(Json.str(map, "version"), ""),
                        Json.str(map, "notes"),
                        Json.str(map, "publishedAt"),
                        Json.bool(map, "critical"),
                        entryUrl
                ));
            }
        }
        return new ChangelogPage(
                defaultString(Json.str(obj, "channel"), channel),
                List.copyOf(entries),
                Json.str(obj, "nextCursor"),
                etag,
                false
        );
    }

    private static SkewInfo readSkew(HttpResponse<?> res) {
        String min = res.headers().firstValue("X-Thoon-Min-Version").orElse(null);
        String status = res.headers().firstValue("X-Thoon-Skew-Status").orElse(null);
        String offeredRaw = res.headers().firstValue("X-Thoon-Offered").orElse(null);
        Boolean offered = "1".equals(offeredRaw) ? Boolean.TRUE : ("0".equals(offeredRaw) ? Boolean.FALSE : null);
        if (min == null && status == null && offered == null) {
            return null;
        }
        return new SkewInfo(min, status, offered);
    }

    private static String validateAssetForDownload(Asset asset) {
        Objects.requireNonNull(asset, "asset");
        if (!isTrustedUrl(asset.url())) {
            throw new ThoonException("Untrusted asset URL: " + asset.url());
        }
        if (isBlank(asset.sha256())) {
            throw new ThoonException("Asset SHA-256 digest is missing");
        }
        String expected = asset.sha256().trim();
        if (expected.length() >= 7 && expected.regionMatches(true, 0, "sha256:", 0, 7)) {
            expected = expected.substring(7);
        }
        if (expected.length() != 64 || !isHex(expected)) {
            throw new ThoonException("Asset SHA-256 digest must be 64 hexadecimal characters");
        }
        return expected.toLowerCase(Locale.ROOT);
    }

    private static void verifyDigest(byte[] actualHash, String expectedHex) {
        byte[] expectedBytes = hexToBytes(expectedHex);
        if (!MessageDigest.isEqual(actualHash, expectedBytes)) {
            throw new ThoonException("SHA-256 mismatch: expected " + expectedHex + ", got " + bytesToHex(actualHash));
        }
    }

    private static MessageDigest sha256Digest() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    private static boolean isHex(String value) {
        for (int i = 0; i < value.length(); i++) {
            if (Character.digit(value.charAt(i), 16) < 0) {
                return false;
            }
        }
        return true;
    }

    private static byte[] hexToBytes(String hex) {
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(hex.charAt(i * 2), 16);
            int lo = Character.digit(hex.charAt(i * 2 + 1), 16);
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format(Locale.ROOT, "%02x", b));
        }
        return sb.toString();
    }

    private static String readBoundedUtf8(InputStream in, int maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int total = 0;
        int read;
        while ((read = in.read(buf)) != -1) {
            total += read;
            if (total > maxBytes) {
                throw new ThoonException("Response body exceeds " + maxBytes + " bytes");
            }
            out.write(buf, 0, read);
        }
        return out.toString(StandardCharsets.UTF_8);
    }

    private static void closeQuietly(InputStream in) {
        if (in == null) {
            return;
        }
        try {
            in.close();
        } catch (IOException ignored) {
            // Ignore close errors on redirect discard.
        }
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
        if (uri.getPort() != -1) {
            return uri.getPort();
        }
        if ("https".equalsIgnoreCase(uri.getScheme())) {
            return 443;
        }
        if ("http".equalsIgnoreCase(uri.getScheme())) {
            return 80;
        }
        return -1;
    }

    private String feedBase(String overrideChannel) {
        String ch = encodePath(isBlank(overrideChannel) ? channel : overrideChannel.trim());
        if (feedBaseUrl != null) {
            return feedBaseUrl + "/ch/" + ch;
        }
        return baseUrl + "/u/" + encodePath(org) + "/" + encodePath(project) + "/ch/" + ch;
    }

    private static String detectPlatform() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (os.contains("mac") || os.contains("darwin")) {
            return "darwin";
        }
        if (os.contains("win")) {
            return "windows";
        }
        if (os.contains("linux")) {
            return "linux";
        }
        return "any";
    }

    private static String detectArch() {
        String arch = System.getProperty("os.arch", "").toLowerCase(Locale.ROOT);
        return normalizeArch(arch);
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

    private static String defaultString(String value, String fallback) {
        return value == null ? fallback : value;
    }
}
