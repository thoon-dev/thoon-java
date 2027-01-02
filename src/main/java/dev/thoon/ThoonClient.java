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
import java.time.Instant;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Pattern;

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
    private static final int MAX_ERROR_BODY_BYTES = 4096;
    private static final int MAX_CACHE_ENTRIES = 64;
    private static final Duration METADATA_TIMEOUT = Duration.ofSeconds(10);
    private static final Duration TELEMETRY_TIMEOUT = Duration.ofSeconds(5);
    private static final Duration DEFAULT_DOWNLOAD_TIMEOUT = Duration.ofMinutes(5);

    private static final Pattern PII_BEARER = Pattern.compile("Bearer\\s+[A-Za-z0-9._~+/=-]+", Pattern.CASE_INSENSITIVE);
    private static final Pattern PII_MAC_HOME = Pattern.compile("/Users/[^/\\s:]+/");
    private static final Pattern PII_LINUX_HOME = Pattern.compile("/home/[^/\\s:]+/");
    private static final Pattern PII_WIN_HOME = Pattern.compile("[A-Za-z]:\\\\Users\\\\[^\\\\\\s:]+\\\\");
    private static final Pattern PII_EMAIL = Pattern.compile("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}");

    @FunctionalInterface
    public interface ArtifactVerifier {
        /**
         * Verifies downloaded artifact bytes (e.g., publisher signature) after SHA-256 passes.
         * Return {@code false} or throw to reject the artifact.
         */
        boolean verify(byte[] bytes, Asset asset);
    }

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
            String feedBaseUrl,
            Duration downloadTimeout,
            ArtifactVerifier artifactVerifier
    ) {
        public Options(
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
            this(org, project, channel, currentVersion, platform, arch, deviceId, licenseKey, baseUrl, feedBaseUrl, DEFAULT_DOWNLOAD_TIMEOUT, null);
        }

        public Options(
                String org,
                String project,
                String channel,
                String currentVersion,
                String platform,
                String arch,
                String deviceId,
                String licenseKey,
                String baseUrl,
                String feedBaseUrl,
                Duration downloadTimeout
        ) {
            this(org, project, channel, currentVersion, platform, arch, deviceId, licenseKey, baseUrl, feedBaseUrl, downloadTimeout, null);
        }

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
            private Duration downloadTimeout = DEFAULT_DOWNLOAD_TIMEOUT;
            private ArtifactVerifier artifactVerifier;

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

            public Builder downloadTimeout(Duration downloadTimeout) {
                this.downloadTimeout = downloadTimeout;
                return this;
            }

            public Builder artifactVerifier(ArtifactVerifier artifactVerifier) {
                this.artifactVerifier = artifactVerifier;
                return this;
            }

            public Options build() {
                return new Options(
                        org, project, channel, currentVersion,
                        platform, arch, deviceId, licenseKey, baseUrl, feedBaseUrl,
                        downloadTimeout, artifactVerifier
                );
            }
        }
    }

    public record EnvOptions(
            String baseUrl,
            String channel,
            String licenseKey,
            String deviceId,
            String campaign,
            boolean noUpdateCheck,
            boolean ci,
            boolean noColor
    ) {
        public static EnvOptions read() {
            return read(System.getenv());
        }

        public static EnvOptions read(Map<String, String> env) {
            return new EnvOptions(
                    nonEmptyEnv(env, "THOON_BASE_URL"),
                    nonEmptyEnv(env, "THOON_CHANNEL"),
                    nonEmptyEnv(env, "THOON_LICENSE_KEY"),
                    nonEmptyEnv(env, "THOON_DEVICE_ID"),
                    nonEmptyEnv(env, "THOON_CAMPAIGN"),
                    isTruthyFlag(env.get("THOON_NO_UPDATE_CHECK")),
                    isTruthyFlag(env.get("CI")),
                    env.get("NO_COLOR") != null && !env.get("NO_COLOR").isEmpty()
            );
        }
    }

    public record DistributionStatus(
            String ecosystem,
            String packageId,
            String version,
            String status,
            Long checkedAtMs
    ) {}

    public record RollbackDirective(
            boolean recommended,
            String fromVersion,
            String toVersion,
            String reason,
            boolean critical
    ) {}

    public record LicenseVerifyResult(
            boolean valid,
            String accessMode,
            Long maxPublishedAtMs,
            String subject,
            String errorCode,
            String errorMessage
    ) {}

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
            List<Asset> assets,
            List<DistributionStatus> distributions,
            RollbackDirective rollback
    ) {
        public Release(
                String version,
                String releaseId,
                String notes,
                String publishedAt,
                Boolean critical,
                List<Asset> assets
        ) {
            this(version, releaseId, notes, publishedAt, critical, assets, List.of(), null);
        }
    }

    public record SkewInfo(String minVersion, String status, Boolean offered) {}

    public sealed interface UpdateResult
            permits UpdateResult.Available,
                    UpdateResult.Current,
                    UpdateResult.NotModified,
                    UpdateResult.ManualUpdateRequired {
        SkewInfo skew();

        String etag();

        RollbackDirective rollback();

        record Available(
                Release release,
                Asset asset,
                SkewInfo skew,
                String etag,
                List<DistributionStatus> distributions,
                RollbackDirective rollback
        ) implements UpdateResult {
            public Available(Release release, Asset asset, SkewInfo skew, String etag) {
                this(
                        release,
                        asset,
                        skew,
                        etag,
                        release != null && release.distributions() != null ? release.distributions() : List.of(),
                        release != null ? release.rollback() : null
                );
            }
        }

        record Current(
                SkewInfo skew,
                String etag,
                RollbackDirective rollback
        ) implements UpdateResult {
            public Current(SkewInfo skew, String etag) {
                this(skew, etag, null);
            }
        }

        record NotModified(
                Release release,
                Asset asset,
                SkewInfo skew,
                String etag,
                List<DistributionStatus> distributions,
                RollbackDirective rollback
        ) implements UpdateResult {
            public NotModified(Release release, Asset asset, SkewInfo skew, String etag) {
                this(
                        release,
                        asset,
                        skew,
                        etag,
                        release != null && release.distributions() != null ? release.distributions() : List.of(),
                        release != null ? release.rollback() : null
                );
            }
        }

        record ManualUpdateRequired(
                String minimumVersion,
                String latestVersion,
                String notes,
                SkewInfo skew,
                String etag,
                RollbackDirective rollback
        ) implements UpdateResult {
            public ManualUpdateRequired(
                    String minimumVersion,
                    String latestVersion,
                    String notes,
                    SkewInfo skew,
                    String etag
            ) {
                this(minimumVersion, latestVersion, notes, skew, etag, null);
            }
        }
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

    public record ReportStartOptions(
            String campaign,
            String rollbackFromVersion,
            String rebootReason,
            String installSource,
            String packagingFormat,
            Boolean bypassedPm,
            String libc,
            Boolean emulatedArch,
            Long updateDurationMs
    ) {
        public ReportStartOptions(String campaign, String rollbackFromVersion, String rebootReason) {
            this(campaign, rollbackFromVersion, rebootReason, null, null, null, null, null, null);
        }

        public static Builder builder() {
            return new Builder();
        }

        public static final class Builder {
            private String campaign;
            private String rollbackFromVersion;
            private String rebootReason;
            private String installSource;
            private String packagingFormat;
            private Boolean bypassedPm;
            private String libc;
            private Boolean emulatedArch;
            private Long updateDurationMs;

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

            public Builder installSource(String installSource) {
                this.installSource = installSource;
                return this;
            }

            public Builder packagingFormat(String packagingFormat) {
                this.packagingFormat = packagingFormat;
                return this;
            }

            public Builder bypassedPm(Boolean bypassedPm) {
                this.bypassedPm = bypassedPm;
                return this;
            }

            public Builder libc(String libc) {
                this.libc = libc;
                return this;
            }

            public Builder emulatedArch(Boolean emulatedArch) {
                this.emulatedArch = emulatedArch;
                return this;
            }

            public Builder updateDurationMs(Long updateDurationMs) {
                this.updateDurationMs = updateDurationMs;
                return this;
            }

            public ReportStartOptions build() {
                return new ReportStartOptions(
                        campaign,
                        rollbackFromVersion,
                        rebootReason,
                        installSource,
                        packagingFormat,
                        bypassedPm,
                        libc,
                        emulatedArch,
                        updateDurationMs
                );
            }
        }
    }

    public record CrashReport(String errorType, String message, String signature, String stack) {
        public CrashReport(String errorType, String message) {
            this(errorType, message, null, null);
        }

        public CrashReport(String errorType, String message, String signature) {
            this(errorType, message, signature, null);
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

    private static <V> Map<String, V> boundedLruMap() {
        return Collections.synchronizedMap(new LinkedHashMap<>(16, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, V> eldest) {
                return size() > MAX_CACHE_ENTRIES;
            }
        });
    }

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
    private final Duration downloadTimeout;
    private final ArtifactVerifier artifactVerifier;
    private volatile String licenseKey;
    private final Map<String, CachedRelease> updateCache = boundedLruMap();
    private final Map<String, String> changelogEtags = boundedLruMap();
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
        Duration dt = options.downloadTimeout();
        this.downloadTimeout = (dt != null && !dt.isNegative() && !dt.isZero()) ? dt : DEFAULT_DOWNLOAD_TIMEOUT;
        this.artifactVerifier = options.artifactVerifier();
        this.licenseKey = isBlank(options.licenseKey()) ? null : options.licenseKey().trim();
    }

    /** Creates a client initialized from standard {@code THOON_*} environment variables. */
    public static ThoonClient fromEnv(String org, String project, String currentVersion) {
        return fromEnv(org, project, currentVersion, System.getenv());
    }

    public static ThoonClient fromEnv(String org, String project, String currentVersion, Map<String, String> env) {
        EnvOptions e = EnvOptions.read(env);
        Options.Builder b = Options.builder(org, project, currentVersion);
        if (e.baseUrl() != null) {
            b.baseUrl(e.baseUrl());
        }
        if (e.channel() != null) {
            b.channel(e.channel());
        }
        if (e.licenseKey() != null) {
            b.licenseKey(e.licenseKey());
        }
        if (e.deviceId() != null) {
            b.deviceId(e.deviceId());
        }
        return new ThoonClient(b.build());
    }

    /** Returns {@code true} when {@code THOON_NO_UPDATE_CHECK} is truthy. */
    public static boolean isUpdateCheckDisabled() {
        return isUpdateCheckDisabled(System.getenv());
    }

    public static boolean isUpdateCheckDisabled(Map<String, String> env) {
        return isTruthyFlag(env != null ? env.get("THOON_NO_UPDATE_CHECK") : null);
    }

    /** Replaces the active license key and clears cached ETag entries. */
    public void setLicenseKey(String key) {
        this.licenseKey = isBlank(key) ? null : key.trim();
        this.updateCache.clear();
        this.changelogEtags.clear();
    }

    /** Verifies the currently configured license key against {@code POST .../access/verify}. */
    public LicenseVerifyResult verifyLicense() {
        return verifyLicense(this.licenseKey);
    }

    /** Verifies the supplied license key against {@code POST .../access/verify}. */
    public LicenseVerifyResult verifyLicense(String key) {
        String effectiveKey = key != null ? key.trim() : this.licenseKey;
        String url = projectFeedRoot() + "/access/verify";
        Map<String, Object> bodyMap = new LinkedHashMap<>();
        bodyMap.put("key", effectiveKey == null ? "" : effectiveKey);
        HttpResponse<InputStream> res = sendFollowingRedirects(
                URI.create(url),
                "POST",
                Json.stringifyObject(bodyMap),
                false,
                true,
                null,
                METADATA_TIMEOUT,
                effectiveKey
        );
        try (InputStream bodyStream = res.body()) {
            int status = res.statusCode();
            if (status != 200 && status != 401 && status != 403 && (status < 200 || status >= 300)) {
                String snippet = readErrorSnippet(bodyStream, MAX_ERROR_BODY_BYTES);
                throw httpStatusException("License verification", status, snippet, res);
            }
            String body = readBoundedUtf8(bodyStream, MAX_JSON_BYTES);
            Map<String, Object> obj = isBlank(body) ? null : Json.asObject(Json.parse(body));
            if (obj == null) {
                if (status < 200 || status >= 300) {
                    return new LicenseVerifyResult(
                            false,
                            "denied",
                            null,
                            null,
                            "HTTP_" + status,
                            "License verification answered " + status
                    );
                }
                throw new ThoonException("Invalid license verification JSON payload");
            }
            Map<String, Object> err = Json.asObject(obj.get("error"));
            String errCode = err != null ? Json.str(err, "code") : null;
            String errMsg = err != null ? Json.str(err, "message") : null;
            boolean ok = status >= 200 && status < 300;
            String accessMode = Json.str(obj, "accessMode");
            if (accessMode == null) {
                accessMode = ok ? "unknown" : "denied";
            }
            return new LicenseVerifyResult(
                    Boolean.TRUE.equals(Json.bool(obj, "valid")),
                    accessMode,
                    Json.longVal(obj, "maxPublishedAtMs"),
                    Json.str(obj, "subject"),
                    errCode,
                    errMsg
            );
        } catch (IOException ex) {
            throw new ThoonException("Failed to read license verification response", ex);
        }
    }

    /**
     * Installs a default {@link Thread.UncaughtExceptionHandler} that reports uncaught
     * exceptions via {@link #reportCrash(CrashReport)} and chains to the previous handler.
     */
    public Thread.UncaughtExceptionHandler installUncaughtExceptionHandler() {
        Thread.UncaughtExceptionHandler previous = Thread.getDefaultUncaughtExceptionHandler();
        Thread.UncaughtExceptionHandler handler = (thread, throwable) -> {
            try {
                StringBuilder stack = new StringBuilder();
                if (throwable != null) {
                    for (StackTraceElement el : throwable.getStackTrace()) {
                        stack.append("at ").append(el).append('\n');
                    }
                }
                reportCrash(new CrashReport(
                        throwable != null ? throwable.getClass().getName() : "Throwable",
                        throwable != null && throwable.getMessage() != null ? throwable.getMessage() : "",
                        null,
                        stack.toString()
                ));
            } catch (Exception ignored) {
                // Never throw from the uncaught exception handler.
            } finally {
                if (previous != null) {
                    previous.uncaughtException(thread, throwable);
                }
            }
        };
        Thread.setDefaultUncaughtExceptionHandler(handler);
        return previous;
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
        String explicitEtag = isBlank(ifNoneMatch) ? null : ifNoneMatch.trim();
        String etagToSend = explicitEtag != null ? explicitEtag : (cached != null ? cached.etag() : null);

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
            RollbackDirective headerRollback = readRollbackHeader(res);
            String rawEtag = res.headers().firstValue("ETag").orElse(null);
            String responseEtag = isBlank(rawEtag) ? null : rawEtag.trim();
            int status = res.statusCode();

            if (status == 204) {
                return new UpdateResult.Current(skew, responseEtag, headerRollback);
            }
            if (status == 304) {
                boolean matchesCache = cached != null
                        && etagToSend != null
                        && etagToSend.equals(cached.etag())
                        && (responseEtag == null || responseEtag.equals(etagToSend));
                Release cachedRelease = matchesCache ? cached.release() : null;
                Asset cachedAsset = cachedRelease != null
                        ? selectAsset(cachedRelease.assets(), platform, arch)
                        : null;
                List<DistributionStatus> dists = cachedRelease != null ? cachedRelease.distributions() : List.of();
                RollbackDirective rollback = headerRollback != null
                        ? headerRollback
                        : (cachedRelease != null ? cachedRelease.rollback() : null);
                return new UpdateResult.NotModified(
                        cachedRelease,
                        cachedAsset,
                        skew,
                        responseEtag != null ? responseEtag : etagToSend,
                        dists,
                        rollback
                );
            }

            if (status == 426) {
                String body = readBoundedUtf8(bodyStream, MAX_JSON_BYTES);
                return parseManualUpdate(body, skew, responseEtag, headerRollback);
            }
            if (status < 200 || status >= 300) {
                String snippet = readErrorSnippet(bodyStream, MAX_ERROR_BODY_BYTES);
                throw httpStatusException("Update check", status, snippet, res);
            }

            String body = readBoundedUtf8(bodyStream, MAX_JSON_BYTES);
            Release release = parseRelease(body, headerRollback);
            Asset asset = selectAsset(release.assets(), platform, arch);
            if (responseEtag != null) {
                updateCache.put(url, new CachedRelease(responseEtag, release));
            }
            return new UpdateResult.Available(release, asset, skew, responseEtag, release.distributions(), release.rollback());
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
                downloadTimeout
        );
        try (InputStream in = res.body()) {
            if (res.statusCode() < 200 || res.statusCode() >= 300) {
                String snippet = readErrorSnippet(in, MAX_ERROR_BODY_BYTES);
                throw httpStatusException("Download", res.statusCode(), snippet, res);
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
            byte[] bytes = out.toByteArray();
            verifyWithHook(bytes, asset);
            return bytes;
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
                    downloadTimeout
            );
            try (InputStream in = res.body()) {
                if (res.statusCode() < 200 || res.statusCode() >= 300) {
                    String snippet = readErrorSnippet(in, MAX_ERROR_BODY_BYTES);
                    throw httpStatusException("Download", res.statusCode(), snippet, res);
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
            if (artifactVerifier != null) {
                verifyWithHook(Files.readAllBytes(tmp), asset);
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

        String explicitEtag = isBlank(effective.ifNoneMatch()) ? null : effective.ifNoneMatch().trim();
        String etagToSend = explicitEtag != null ? explicitEtag : changelogEtags.get(url);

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
            String rawEtag = res.headers().firstValue("ETag").orElse(null);
            String responseEtag = isBlank(rawEtag) ? null : rawEtag.trim();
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
            if (status < 200 || status >= 300) {
                String snippet = readErrorSnippet(bodyStream, MAX_ERROR_BODY_BYTES);
                throw httpStatusException("Changelog request", status, snippet, res);
            }
            String body = readBoundedUtf8(bodyStream, MAX_JSON_BYTES);
            ChangelogPage page = parseChangelog(body, responseEtag);
            if (responseEtag != null) {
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
            if (!isBlank(startOptions.installSource())) {
                payload.put("installSource", startOptions.installSource());
            }
            if (!isBlank(startOptions.packagingFormat())) {
                payload.put("packagingFormat", startOptions.packagingFormat());
            }
            if (startOptions.bypassedPm() != null) {
                payload.put("bypassedPm", startOptions.bypassedPm());
            }
            if (!isBlank(startOptions.libc())) {
                payload.put("libc", startOptions.libc());
            }
            if (startOptions.emulatedArch() != null) {
                payload.put("emulatedArch", startOptions.emulatedArch());
            }
            if (startOptions.updateDurationMs() != null) {
                payload.put("updateDurationMs", startOptions.updateDurationMs());
            }
        }
        postReportAndHandle("boot-ok", Json.stringifyObject(payload));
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
        payload.put("errorType", scrubPii(defaultString(report.errorType(), "Error"), 256));
        payload.put("message", scrubPii(defaultString(report.message(), ""), 2048));
        if (!isBlank(report.signature())) {
            payload.put("signature", scrubPii(report.signature(), 256));
        }
        if (!isBlank(report.stack())) {
            payload.put("stack", scrubPii(report.stack(), 16384));
        }
        postReportAndHandle(null, Json.stringifyObject(payload));
    }

    private void postReportAndHandle(String suffix, String jsonBody) {
        HttpResponse<InputStream> res = postReport(suffix, jsonBody);
        try (InputStream bodyStream = res.body()) {
            int status = res.statusCode();
            if (status == 204) {
                telemetryDisabled.set(true);
                return;
            }
            if (status < 200 || status >= 300) {
                String snippet = readErrorSnippet(bodyStream, MAX_ERROR_BODY_BYTES);
                throw httpStatusException("Report", status, snippet, res);
            }
            if (status == 202) {
                String body = readBoundedUtf8(bodyStream, 16 * 1024);
                if (!body.isEmpty()) {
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
            }
        } catch (IOException ex) {
            throw new ThoonException("Failed to read report response", ex);
        }
    }

    static String scrubPii(String text, int maxBytes) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        String cleaned = PII_BEARER.matcher(text).replaceAll("Bearer [REDACTED]");
        cleaned = PII_MAC_HOME.matcher(cleaned).replaceAll("/Users/[REDACTED]/");
        cleaned = PII_LINUX_HOME.matcher(cleaned).replaceAll("/home/[REDACTED]/");
        cleaned = PII_WIN_HOME.matcher(cleaned).replaceAll("C:\\\\Users\\\\[REDACTED]\\\\");
        cleaned = PII_EMAIL.matcher(cleaned).replaceAll("[REDACTED_EMAIL]");

        byte[] utf8 = cleaned.getBytes(StandardCharsets.UTF_8);
        if (utf8.length <= maxBytes) {
            return cleaned;
        }
        int len = maxBytes;
        while (len > 0 && (utf8[len - 1] & 0xC0) == 0x80) {
            len--;
        }
        if (len > 0 && (utf8[len - 1] & 0x80) != 0) {
            int lead = utf8[len - 1] & 0xFF;
            int seqLen = (lead & 0xE0) == 0xC0 ? 2 : (lead & 0xF0) == 0xE0 ? 3 : 4;
            if (len - 1 + seqLen > maxBytes) {
                len--;
            }
        }
        return new String(utf8, 0, len, StandardCharsets.UTF_8);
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
        if (value == null || value.isBlank()) {
            return "any";
        }
        return switch (value.trim().toLowerCase(Locale.ROOT)) {
            case "macos", "osx", "mac", "darwin" -> "darwin";
            case "win32", "win64", "win", "windows" -> "windows";
            case "linux" -> "linux";
            case "ios" -> "ios";
            case "android" -> "android";
            default -> value.trim().toLowerCase(Locale.ROOT);
        };
    }

    public static String normalizeArch(String value) {
        if (value == null || value.isBlank()) {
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
            URI uri = URI.create(rawUrl.trim());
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
        return sendFollowingRedirects(
                initialUri,
                initialMethod,
                jsonBody,
                includeLicense,
                includeDeviceId,
                ifNoneMatch,
                timeout,
                this.licenseKey
        );
    }

    private HttpResponse<InputStream> sendFollowingRedirects(
            URI initialUri,
            String initialMethod,
            String jsonBody,
            boolean includeLicense,
            boolean includeDeviceId,
            String ifNoneMatch,
            Duration timeout,
            String overrideLicenseKey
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
                if (includeLicense && !isBlank(overrideLicenseKey)) {
                    req.header("X-License-Key", overrideLicenseKey);
                } else if (!includeLicense && overrideLicenseKey != null && overrideLicenseKey != this.licenseKey && !isBlank(overrideLicenseKey)) {
                    req.header("X-License-Key", overrideLicenseKey);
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

            URI nextUri;
            try {
                nextUri = currentUri.resolve(location.trim());
            } catch (IllegalArgumentException ex) {
                throw new ThoonException("Malformed redirect Location: " + location, ex);
            }
            String nextScheme = nextUri.getScheme();
            if (nextScheme == null || (!"http".equalsIgnoreCase(nextScheme) && !"https".equalsIgnoreCase(nextScheme))) {
                throw new ThoonException("Refused redirect to unsupported scheme: " + nextScheme);
            }
            if ("https".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(nextScheme)) {
                throw new ThoonException("Refused insecure HTTPS to HTTP redirect");
            }
            if (!isTrustedUrl(nextUri.toString())) {
                throw new ThoonException("Refused untrusted redirect URL: " + nextUri);
            }
            if (!isSameOrigin(initialUri, nextUri)) {
                sameOrigin = false;
            }
            if ((status == 303 && !"GET".equals(method) && !"HEAD".equals(method))
                    || ((status == 301 || status == 302) && "POST".equals(method))) {
                method = "GET";
                body = null;
            }
            currentUri = nextUri;
        }
        throw new ThoonException("Exceeded maximum redirect limit (" + MAX_REDIRECTS + ")");
    }

    private static ThoonException httpStatusException(
            String op,
            int status,
            String snippet,
            HttpResponse<?> res
    ) {
        Long retryAfter = (status == 429 || status == 503) ? parseRetryAfter(res) : null;
        String msg = snippet == null || snippet.isEmpty()
                ? op + " returned status " + status
                : op + " returned status " + status + ": " + snippet;
        return new ThoonException(msg, status, retryAfter);
    }

    static Long parseRetryAfter(HttpResponse<?> res) {
        String raw = res.headers().firstValue("Retry-After").orElse(null);
        if (isBlank(raw)) {
            return null;
        }
        String trimmed = raw.trim();
        String first = trimmed.contains(",") ? trimmed.substring(0, trimmed.indexOf(',')).trim() : trimmed;
        try {
            double secs = Double.parseDouble(first);
            if (Double.isFinite(secs)) {
                return Math.max(0L, (long) Math.ceil(secs));
            }
        } catch (NumberFormatException ignored) {
            // Try HTTP-date below.
        }
        try {
            ZonedDateTime dt = ZonedDateTime.parse(trimmed, DateTimeFormatter.RFC_1123_DATE_TIME);
            long diff = Duration.between(Instant.now(), dt.toInstant()).getSeconds();
            return Math.max(0L, diff);
        } catch (DateTimeParseException ignored) {
            return null;
        }
    }

    private Release parseRelease(String body, RollbackDirective headerRollback) {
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
        List<DistributionStatus> distributions = new ArrayList<>();
        List<Object> rawDists = Json.asArray(obj.get("distributions"));
        if (rawDists != null) {
            for (Object item : rawDists) {
                Map<String, Object> map = Json.asObject(item);
                if (map == null) {
                    continue;
                }
                String eco = Json.str(map, "ecosystem");
                String pkgId = Json.str(map, "packageId");
                if (isBlank(eco) || isBlank(pkgId)) {
                    continue;
                }
                distributions.add(new DistributionStatus(
                        eco,
                        pkgId,
                        Json.str(map, "version"),
                        defaultString(Json.str(map, "status"), "unchecked"),
                        Json.longVal(map, "checkedAtMs")
                ));
            }
        }
        RollbackDirective rollback = parseRollbackDirective(obj.get("rollback"));
        if (rollback == null) {
            rollback = headerRollback;
        }
        return new Release(
                version,
                Json.str(obj, "releaseId"),
                Json.str(obj, "notes"),
                Json.str(obj, "publishedAt"),
                Json.bool(obj, "critical"),
                List.copyOf(assets),
                List.copyOf(distributions),
                rollback
        );
    }

    private static RollbackDirective parseRollbackDirective(Object raw) {
        Map<String, Object> map = Json.asObject(raw);
        if (map == null) {
            return null;
        }
        if (!Boolean.TRUE.equals(Json.bool(map, "recommended"))) {
            return null;
        }
        String fromVersion = Json.str(map, "fromVersion");
        String toVersion = Json.str(map, "toVersion");
        if (isBlank(fromVersion) || isBlank(toVersion)) {
            return null;
        }
        String rawReason = Json.str(map, "reason");
        String reason = "yanked".equals(rawReason) ? "yanked" : "halted".equals(rawReason) ? "halted" : null;
        if (reason == null) {
            return null;
        }
        return new RollbackDirective(
                true,
                fromVersion,
                toVersion,
                reason,
                Boolean.TRUE.equals(Json.bool(map, "critical"))
        );
    }

    private RollbackDirective readRollbackHeader(HttpResponse<?> res) {
        String toVersion = firstTokenHeader(res, "X-Thoon-Rollback-To");
        if (isBlank(toVersion)) {
            return null;
        }
        return new RollbackDirective(true, currentVersion, toVersion, "halted", false);
    }

    private UpdateResult.ManualUpdateRequired parseManualUpdate(
            String body,
            SkewInfo skew,
            String etag,
            RollbackDirective headerRollback
    ) {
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
        return new UpdateResult.ManualUpdateRequired(minVersion, latestVersion, notes, skew, etag, headerRollback);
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

    private static String firstTokenHeader(HttpResponse<?> res, String name) {
        for (String raw : res.headers().allValues(name)) {
            if (isBlank(raw)) {
                continue;
            }
            for (String part : raw.split(",")) {
                String trimmed = part.trim();
                if (!trimmed.isEmpty()) {
                    return trimmed;
                }
            }
        }
        return null;
    }

    private static SkewInfo readSkew(HttpResponse<?> res) {
        String min = firstTokenHeader(res, "X-Thoon-Min-Version");
        String status = firstTokenHeader(res, "X-Thoon-Skew-Status");
        String offeredRaw = firstTokenHeader(res, "X-Thoon-Offered");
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

    private void verifyWithHook(byte[] bytes, Asset asset) {
        if (artifactVerifier == null) {
            return;
        }
        if (!artifactVerifier.verify(bytes, asset)) {
            throw new ThoonException("Artifact verification rejected asset " + defaultString(asset.id(), asset.fileName()));
        }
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

    private static String readErrorSnippet(InputStream in, int maxBytes) {
        if (in == null) {
            return "";
        }
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[Math.min(maxBytes, 4096)];
            int remaining = maxBytes;
            while (remaining > 0) {
                int read = in.read(buf, 0, Math.min(buf.length, remaining));
                if (read == -1) {
                    break;
                }
                out.write(buf, 0, read);
                remaining -= read;
            }
            return out.toString(StandardCharsets.UTF_8);
        } catch (IOException ignored) {
            return "";
        }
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

    private String projectFeedRoot() {
        if (feedBaseUrl != null) {
            return feedBaseUrl;
        }
        return baseUrl + "/u/" + encodePath(org) + "/" + encodePath(project);
    }

    private String feedBase(String overrideChannel) {
        String ch = encodePath(isBlank(overrideChannel) ? channel : overrideChannel.trim());
        return projectFeedRoot() + "/ch/" + ch;
    }

    private static String nonEmptyEnv(Map<String, String> env, String name) {
        if (env == null) {
            return null;
        }
        String raw = env.get(name);
        return (raw == null || raw.isBlank()) ? null : raw.trim();
    }

    private static boolean isTruthyFlag(String raw) {
        if (raw == null || raw.isBlank()) {
            return false;
        }
        String v = raw.trim().toLowerCase(Locale.ROOT);
        return v.equals("1") || v.equals("true") || v.equals("yes") || v.equals("on");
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
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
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
