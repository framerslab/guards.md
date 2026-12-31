# Guards.Md for .NET

Reads a [GUARDS.md](https://www.guards.md/) file, says whether a path is closed, parses `actions:` (`ask` or `deny`) rules, and takes keys, passwords and personal data out of text, also while a model is still writing it. For .NET 8, without other packages.

To set up a coding agent, use `npx guards-md init --hooks`; this package is for your own program.

## Install

```bash
dotnet add package Guards.Md --version 1.3.3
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
var chunks = new[] { "sk-" + "proj-" + "9K8mN7pQ6rS5tU4v", "W3xY2zA1bC0dE9fG8hJ7kL6m" };
Console.WriteLine(string.Concat(GuardsEngine.GuardStream(chunks, policy)));

foreach (var path in new[] { ".env", "src/index.ts" })
{
    bool blocked = GuardsEngine.MatchDenyPath(path, policy.PiiRedaction.DenyPaths);
    Console.WriteLine(path + ": " + (blocked ? "blocked" : "allowed"));
}
```

```text
[OPENAI_KEY_REDACTED]
.env: blocked
src/index.ts: allowed
```
