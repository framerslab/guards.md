# guards-md for Java, Kotlin and Scala

Reads a [GUARDS.md](https://www.guards.md/) file, says whether a path is closed, and takes keys, passwords and personal data out of text, also while a model is still writing it. One jar for Java 17 and newer, Kotlin, and Scala 2.13 and 3, without other libraries.

[Set it up step by step](https://www.guards.md/docs/)

The library passes `actions` (1.1) to your program. It does not stop commands on its own.

To set up a coding agent, use `npx guards-md init --hooks`; this package is for your own program.

## Install

It is not on Maven Central yet. Download the jar and put it into your project, for example in `libs/`:

```bash
curl -LO https://github.com/framerslab/guards.md/releases/download/v1.6.1/guards-md-1.6.1.jar
```

```kotlin
// Gradle
dependencies {
    implementation(files("libs/guards-md-1.6.1.jar"))
}
```

```scala
// sbt
Compile / unmanagedJars += file("libs/guards-md-1.6.1.jar")

// Scala CLI
//> using jar libs/guards-md-1.6.1.jar
```

## Use it

Save this as `Example.java` next to the jar and run `java -cp guards-md-1.6.1.jar Example.java`.

```java
import md.guards.Guards;
import md.guards.StreamRedactor;

public class Example {
    public static void main(String[] args) throws Exception {
        var policy = Guards.parsePolicy("""
            ---
            guards_spec: "1.0"
            deny_paths:
              - ".env"
            ---
            """);
        var guard = new StreamRedactor(policy);
        String first = "sk-" + "proj-" + "9K8mN7pQ6rS5tU4v";
        String second = "W3xY2zA1bC0dE9fG8hJ7kL6m";
        String safe = guard.push(first) + guard.push(second);
        System.out.println(safe + guard.flush());

        for (String path : new String[]{".env", "src/index.ts"}) {
            var closed = policy.piiRedaction().denyPaths();
            boolean blocked = Guards.matchDenyPath(path, closed);
            System.out.println(path + ": " + (blocked ? "blocked" : "allowed"));
        }
    }
}
```

```text
[OPENAI_KEY_REDACTED]
.env: blocked
src/index.ts: allowed
```

For reactive `java.util.concurrent.Flow` pipelines, call `redactor.asFlowProcessor()` or instantiate `new GuardsFlowProcessor(policy)`.

## Subfolders

Parse the root file, then call `Guards.mergeSubfolder(parent, childMarkdown, "apps/pay")`. Pass the original text of the subfolder file and its folder relative to the root. Only its explicit path lists count. An unreadable list throws a GuardsParseException.

## Details for people who port it

- Unicode code-point windowing: `holdbackChars` (`256`), `maxTokenChars` (`2048`), `maxBlockChars` (`4096`), and the `96`-code-point left context count Unicode code points rather than UTF-16 `char` units, and `StreamRedactor.push` buffers trailing high surrogates so emoji and supplementary code points never split across chunk boundaries.
- Portable ASCII regex classes: All 36 detectors use explicit ASCII classes (`[0-9]`, `[A-Za-z0-9_]`) and explicit ASCII word boundaries rather than `\d`, `\w`, or `\b`, preserving identical matching across JDK 17, JDK 21+, Python, Node, Go, and Rust.

## In a terminal

The jar is also a small program:

```bash
# Run the 268 test cases that every language version shares
java -jar guards-md-1.6.1.jar verify-conformance

# Look for mistakes in every GUARDS.md of the repository
java -jar guards-md-1.6.1.jar check . --json

# Take secrets out of what a command prints
your-command | java -jar guards-md-1.6.1.jar redact
```
