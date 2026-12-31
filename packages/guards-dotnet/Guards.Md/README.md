# Guards.Md for .NET

Reads a [GUARDS.md](https://www.guards.md/) file, says whether a path is closed, and takes keys, passwords and personal data out of text, also while a model is still writing it. For .NET 8, without other packages.

To set up a coding agent, use `npx guards-md init --hooks`; this package is for your own program.

## Install

```bash
dotnet add package Guards.Md --version 1.3.2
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
