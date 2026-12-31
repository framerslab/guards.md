# guards-md for Java, Kotlin and Scala

Reads a [GUARDS.md](https://www.guards.md/) file, says whether a path is closed, and takes keys, passwords and personal data out of text, also while a model is still writing it. One jar for Java 17 and newer, Kotlin, and Scala 2.13 and 3, without other libraries.

To set up a coding agent, use `npx guards-md init --hooks`; this package is for your own program.

## Install

It is not on Maven Central yet. Download the jar and put it into your project, for example in `libs/`:

```bash
curl -LO https://github.com/framerslab/guards.md/releases/download/v1.3.2/guards-md-1.3.2.jar
```

```kotlin
// Gradle
dependencies {
    implementation(files("libs/guards-md-1.3.2.jar"))
}
```

```scala
// sbt
Compile / unmanagedJars += file("libs/guards-md-1.3.2.jar")

// Scala CLI
//> using jar libs/guards-md-1.3.2.jar
```

## Use it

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

## Details for people who port it

- Unicode code-point windowing: `holdbackChars` (`256`), `maxTokenChars` (`2048`), `maxBlockChars` (`4096`), and the `96`-code-point left context count Unicode code points rather than UTF-16 `char` units, and `StreamRedactor.push` buffers trailing high surrogates so emoji and supplementary code points never split across chunk boundaries.
- Portable ASCII regex classes: All 36 detectors use explicit ASCII classes (`[0-9]`, `[A-Za-z0-9_]`) and explicit ASCII word boundaries rather than `\d`, `\w`, or `\b`, preserving identical matching across JDK 17, JDK 21+, Python, Node, Go, and Rust.

## In a terminal

The jar is also a small program:

```bash
# Run the 46 test cases that every language version shares
java -jar guards-md-1.3.2.jar verify-conformance

# Look for mistakes in every GUARDS.md of the repository
java -jar guards-md-1.3.2.jar check . --json

# Take secrets out of what a command prints
your-command | java -jar guards-md-1.3.2.jar redact
```
