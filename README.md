# Thoon SDK for Java and Kotlin

Update checks and Crash Guard reports for JVM apps that are published with [Thoon](https://thoon-docs.thoon.workers.dev), and feed addresses for update4j. Needs Java 17 or later and no other library.

> [!WARNING]
> Experimental, before v1. The API can still change. The artifact is not on Maven Central yet, so install it from a clone of this repository.

```bash
git clone https://github.com/thoon-dev/thoon-java
mvn --file thoon-java/pom.xml install
```

```xml
<dependency>
  <groupId>dev.thoon</groupId>
  <artifactId>thoon-sdk</artifactId>
  <version>0.1.0</version>
</dependency>
```

```java
import dev.thoon.ThoonClient;

var client = new ThoonClient(new ThoonClient.Options(
    "acme", "desktop", "stable", "1.2.0",
    null, null, // platform and architecture: detected
    null, null, // device ID and license key
    "https://thoon-api.thoon.workers.dev",
    null));

var update = client.checkUpdate();
if (update.isAvailable()) {
    System.out.println(update.body()); // The release as JSON
}
client.reportBootOk();

String feed = client.update4jUrl(); // For update4j
```

The client does not download files. Compare the SHA-256 in the JSON before you install one.

The base URL defaults to `https://api.thoon.dev`, which is not live yet. Until it is, set it to `https://thoon-api.thoon.workers.dev`.

## Build

```bash
mvn compile
```

## Other languages

[TypeScript](https://github.com/thoon-dev/thoon-ts) · [Go](https://github.com/thoon-dev/thoon-go) · [Rust](https://github.com/thoon-dev/thoon-rs) · [Swift](https://github.com/thoon-dev/thoon-swift) · [Python](https://github.com/thoon-dev/thoon-python) · [.NET](https://github.com/thoon-dev/thoon-dotnet) · [Dart and Flutter](https://github.com/thoon-dev/thoon-dart) · [C++](https://github.com/thoon-dev/thoon-cpp)

[Docs](https://thoon-docs.thoon.workers.dev) · [CLI and GitHub Actions](https://github.com/thoon-dev/thoon) · [Examples](https://github.com/thoon-dev/examples)

## License

[MIT](LICENSE)
