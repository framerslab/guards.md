// A caller using the public names and call forms of 1.4.0.
#include <guards.hpp>

#include <string>
#include <utility>
#include <vector>

int main() {
  using namespace guards;
  if (version.empty()) return 1;
  Boundaries steps;
  PiiRedaction settings;
  PremiseGuard guard;
  ActionRule rule{"ask", {"mail"}, {"send"}, {"subject"}};
  Policy saved{"1.0", "Example Lab", "GUARDS.md 1.0", "MIT", "dry-run", "custom", false,
               steps, settings, guard, {{"send", rule}}};
  if (saved.actions.at("send").tools != rule.tools || rule.commands.empty() || rule.review.empty()) return 2;

  const Policy parent = parse_policy("---\nguards_spec: 1.0\nmode: dry-run\ndeny_paths: []\n---\n");
  const ParseResult result = try_parse_policy("---\nguards_spec: 1.0\nmode: enforce\ndeny_paths: [*.csv]\n---\n");
  if (!result || !result.error.empty() || result.line != 0) return 3;
  const Policy copy = *result.policy;
  Policy (*join)(const Policy&, const Policy&) = merge_policies;
  const Policy policy = merge_policies(parent, copy);
  if (policy.mode != "dry-run" || !match_deny_path("sales/data.csv", policy.pii_redaction.deny_paths)) return 4;
  if (!join(parent, parse_policy("---\nguards_spec: 1.0\n---\n")).pii_redaction.deny_paths.empty()) return 5;
  if (join(saved, copy).actions.at("send").decision != "ask" || policy.effective_categories().empty()) return 6;
  if (parse_policy(convert_guardrails("# Rules")).guards_spec != "1.0") return 7;

  ParseError problem("bad entry");
  ParseError located("bad entry", 3);
  if (problem.line() != 0 || located.line() != 3 || located.message() != "bad entry" ||
      std::string(located.what()) != "GUARDS.md line 3: bad entry") return 8;

  const std::string input = "team@acme.com";
  const ScanOptions options = ScanOptions::from_policy(policy);
  const std::vector<Detection> hits = scan(input, options);
  if (hits.size() != 1 || scan(input).size() != 1) return 9;
  const Detection& hit = hits.front();
  if (hit.category != "EMAIL" || hit.is_secret || hit.start != 0 || hit.end != input.size()) return 10;
  if (redact(input) != "[EMAIL]" || redact(input, options) != "[EMAIL]" || redact(input, policy) != "[EMAIL]") return 11;

  const StreamOptions stream_options = StreamOptions::from_policy(policy);
  StreamRedactor plain;
  StreamRedactor configured(stream_options);
  StreamRedactor stream(policy);
  stream.push("discard");
  stream.reset();
  std::string output = stream.push("team@");
  StreamRedactor moved(std::move(stream));
  plain = std::move(moved);
  output += plain.push("acme.com");
  output += plain.flush();
  if (output != "[EMAIL]") return 12;
  output = configured.push(input);
  output += configured.flush();
  return output == "[EMAIL]" ? 0 : 13;
}
