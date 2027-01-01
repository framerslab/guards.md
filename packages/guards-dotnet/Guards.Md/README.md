# Guards.Md for .NET

Reads a [GUARDS.md](https://www.guards.md/) file, says whether a path is closed, and takes keys, passwords and personal data out of text, also while a model is still writing it. For .NET 8, without other packages.

`actions` is read and handed to your program as data. This library does not stop a call.

In JSON, .NET always writes each action as an object, even when the policy uses the short form.

To set up a coding agent, use `npx guards-md init --hooks`; this package is for your own program.

## Install

```bash
dotnet add package Guards.Md --version 1.3.7
```

## Usage

In a .NET 8 console project, put this in `Program.cs` and run `dotnet run`.

```csharp
using System;
using Guards.Md;

var policy = GuardsEngine.ParsePolicy("""
    ---
    guards_spec: "1.0"
    pii_redaction:
      deny_paths:
        - "**/.env"
    ---
    """);
var chunks = new[]
{
    "sk-" + "proj-" + "9K8mN7pQ6rS5tU4v",
    "W3xY2zA1bC0dE9fG8hJ7kL6m",
};
var safe = GuardsEngine.GuardStream(chunks, policy);
Console.WriteLine(string.Concat(safe));

foreach (var path in new[] { ".env", "src/index.ts" })
{
    var closed = policy.PiiRedaction.DenyPaths;
    bool blocked = GuardsEngine.MatchDenyPath(path, closed);
    Console.WriteLine(path + ": " + (blocked ? "blocked" : "allowed"));
}
```

```text
[OPENAI_KEY_REDACTED]
.env: blocked
src/index.ts: allowed
```
