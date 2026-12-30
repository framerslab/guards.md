# Guards.Md (.NET 8+)

Zero-dependency .NET 8 policy parser, monotonic subdirectory policy merger, `deny_paths` glob matcher, and `RegexOptions.NonBacktracking` streaming secret and PII redactor for [GUARDS.md 1.0](https://www.guards.md/).

## Install

```bash
dotnet add package Guards.Md --version 1.3.1
```

## Usage

```csharp
using Guards.Md;

var policy = GuardsEngine.ParsePolicy(File.ReadAllText("GUARDS.md"));

if (GuardsEngine.MatchDenyPath("apps/api/.env.production", policy.PiiRedaction.DenyPaths))
{
    throw new UnauthorizedAccessException("Blocked by GUARDS.md deny_paths");
}

var clean = GuardsEngine.RedactOnePass("token=sk-proj-abcdefghijklmnopqrstuvwxyz0123456789", policy);
var streamed = string.Concat(GuardsEngine.GuardStream(tokenChunks, policy));
```
