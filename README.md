# Thoon SDK for Java and Kotlin

Update checks, verified downloads, changelogs, and Crash Guard reports for Java and Kotlin desktop apps, CLIs, and embedded software distributed with [Thoon](https://thoon.dev), plus feed URLs for update4j. Zero external runtime dependencies. Requires Java 17+.

> [!WARNING]
> Experimental, before v1. The API can still change. There is no tagged version yet.

```xml
<dependency>
  <groupId>dev.thoon</groupId>
  <artifactId>thoon-sdk</artifactId>
  <version>0.1.0</version>
</dependency>
```

```java
import dev.thoon.ThoonClient;
import java.nio.file.Path;

var client = new ThoonClient(ThoonClient.Options.builder("acme", "desktop", "1.2.0")
    .channel("stable")
    .build());

var update = client.checkUpdate();
if (update instanceof ThoonClient.UpdateResult.Available available && available.asset() != null) {
    // Streams to a temp file, verifies SHA-256, and atomically moves into place.
    client.downloadVerifiedToFile(available.asset(), Path.of("update.zip"));
} else if (update instanceof ThoonClient.UpdateResult.ManualUpdateRequired manual) {
    System.out.println("Upgrade to " + manual.minimumVersion() + ": " + manual.notes());
}

var changelog = client.getChangelog(ThoonClient.ChangelogOptions.builder().limit(10).build());
client.reportStart();
String feed = client.update4jUrl();
```

On Java 17, `java.net.http.HttpClient` is not `AutoCloseable`; share one instance configured with `HttpClient.Redirect.NEVER` if you construct many `ThoonClient` instances.

## Test

```bash
mvn --batch-mode test
```

## Other languages

[TypeScript](https://github.com/thoon-dev/thoon-ts) · [Go](https://github.com/thoon-dev/thoon-go) · [Rust](https://github.com/thoon-dev/thoon-rs) · [Swift](https://github.com/thoon-dev/thoon-swift) · [Python](https://github.com/thoon-dev/thoon-python) · [.NET](https://github.com/thoon-dev/thoon-dotnet) · [Dart and Flutter](https://github.com/thoon-dev/thoon-dart) · [C++](https://github.com/thoon-dev/thoon-cpp)

[Thoon](https://thoon.dev) · [Docs](https://docs.thoon.dev) · [CLI and GitHub Actions](https://github.com/thoon-dev/thoon) · [Examples](https://github.com/thoon-dev/examples)

## License

[MIT](LICENSE)
