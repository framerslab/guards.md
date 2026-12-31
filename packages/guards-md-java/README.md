# md.guards:guards-md (`packages/guards-md-java`)

Zero-dependency Java 17 runtime for the `GUARDS.md` 1.0 open file format, monotonic directory policy inheritance, case-insensitive `deny_paths` glob matching, legacy guardrail rule conversion, and bounded-lookahead streaming PII and secret redaction across all 36 built-in Tier-0 detectors.

One plain Java 17 JAR (`java.base` only, zero transitive runtime dependencies) works directly in Java 17+, Scala 2.13, Scala 3, and Kotlin without Jackson, Gson, or SnakeYAML version conflicts.

## Installation

### Maven (`pom.xml`)

```xml
<dependency>
  <groupId>md.guards</groupId>
  <artifactId>guards-md</artifactId>
  <version>1.3.2</version>
</dependency>
```

### Gradle Kotlin DSL (`build.gradle.kts`)

```kotlin
dependencies {
    implementation("md.guards:guards-md:1.3.2")
}
```

### sbt (`build.sbt`, Scala 2.13 and Scala 3)

Note: Use a single `%` because `md.guards:guards-md` is a pure Java 17 artifact without a Scala binary suffix.

```scala
libraryDependencies += "md.guards" % "guards-md" % "1.3.2"
```

### Scala CLI

```scala
//> using dep md.guards:guards-md:1.3.2
```

## Quick Start (Java 17+)

```java
import java.nio.file.Path;
import md.guards.Guards;
import md.guards.GuardsPolicy;
import md.guards.StreamRedactor;

GuardsPolicy policy = Guards.parsePolicy(Path.of("GUARDS.md"));
boolean blocked = Guards.matchDenyPath("apps/web/.env.production", policy.piiRedaction().denyPaths());

StreamRedactor redactor = new StreamRedactor(policy);
StringBuilder safe = new StringBuilder();
for (String token : incomingTokens) {
    safe.append(redactor.push(token));
}
safe.append(redactor.flush());
```

For reactive `java.util.concurrent.Flow` pipelines, call `redactor.asFlowProcessor()` or instantiate `new GuardsFlowProcessor(policy)`.

## Portability Guarantees

- Unicode code-point windowing: `holdbackChars` (`256`), `maxTokenChars` (`2048`), `maxBlockChars` (`4096`), and the `96`-code-point left context count Unicode code points rather than UTF-16 `char` units, and `StreamRedactor.push` buffers trailing high surrogates so emoji and supplementary code points never split across chunk boundaries.
- Portable ASCII regex classes: All 36 detectors use explicit ASCII classes (`[0-9]`, `[A-Za-z0-9_]`) and explicit ASCII word boundaries rather than `\d`, `\w`, or `\b`, preserving identical matching across JDK 17, JDK 21+, Python, Node, Go, and Rust.

## CLI and Conformance Verification

The JAR carries `Main-Class: md.guards.Cli` and embeds the 46-check `conformance/guards-md-v1/fixtures.json` suite:

```bash
# Run all 46 cross-language conformance checks from the JAR
java -jar target/guards-md-1.3.2.jar verify-conformance

# Validate root and nested GUARDS.md files
java -jar target/guards-md-1.3.2.jar check . --json

# Stream-redact stdin to stdout
your-command | java -jar target/guards-md-1.3.2.jar redact
```
