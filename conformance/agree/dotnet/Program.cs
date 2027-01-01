// .NET's answer to each line of a file made by lines.py: dotnet run --project conformance/agree/dotnet < lines.txt > answers.txt
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.RegularExpressions;
using Guards.Md;

var json = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };
string Text(string field) => JsonSerializer.Deserialize<string>(field)!;
string Shown(GuardsPolicy policy)
{
    var all = JsonSerializer.SerializeToElement(policy, json);
    return "ok\t" + JsonSerializer.Serialize(all.GetProperty("piiRedaction").GetProperty("denyPaths"), json) + "\t" + JsonSerializer.Serialize(all, json);
}
string Judge(string path, IEnumerable<string> patterns) => GuardsEngine.MatchDenyPath(path, patterns) ? "closed" : "open";

string Answer(string[] f)
{
    var stage = "";
    try
    {
        if (f[0] == "match") return Judge(f[2], new[] { f[1] });
        var policy = GuardsEngine.ParsePolicy(Text(f[1]));
        if (f[0] == "parse") return Shown(policy);
        if (f[0] == "fmatch") return Judge(f[2], policy.PiiRedaction.DenyPaths);
        stage = "lower ";
        var child = Text(f[3]);
        var merged = f[0] == "lower"
            ? GuardsEngine.MergeSubfolder(policy, child, f[2])
            : GuardsEngine.MergePolicies(policy, GuardsEngine.ParsePolicy(child), f[2]);
        return f[0] == "mmatch" ? Judge(f[4], merged.PiiRedaction.DenyPaths) : Shown(merged);
    }
    catch (GuardsPolicyParseException error)
    {
        return $"error\t{stage}{error.Line}";
    }
}

using var stdin = new MemoryStream();
Console.OpenStandardInput().CopyTo(stdin);
var lines = Encoding.UTF8.GetString(stdin.ToArray()).Split('\n');
var said = new StringBuilder();
foreach (var line in lines[..^1])
{
    try
    {
        said.Append(Answer(line.Split('\t')));
    }
    catch (Exception error)
    {
        var why = Regex.Replace(error.Message, @"\s+", " ");
        said.Append("broke\t").Append(error.GetType().Name).Append(' ').Append(why[..Math.Min(160, why.Length)]);
    }
    said.Append('\n');
}
using var stdout = Console.OpenStandardOutput();
stdout.Write(Encoding.UTF8.GetBytes(said.ToString()));
