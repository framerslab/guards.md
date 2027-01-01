// Answer one line at a time from lines.py and probes.py.
#include <guards.hpp>
#include "conformance.hpp"
#include "json.hpp"

#include <algorithm>
#include <cstdio>
#include <exception>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

namespace {

std::string shown(const guards::Policy& policy) {
  std::string out = "ok\t";
  guards_md::write_json(out, guards_md::Json::of(policy.pii_redaction.deny_paths));
  out += '\t';
  guards_md::write_json(out, guards_md::policy_json(policy));
  // The writer escapes newlines in strings. The others only separate fields.
  out.erase(std::remove(out.begin(), out.end(), '\n'), out.end());
  return out;
}

std::string judge(std::string_view path, const std::vector<std::string>& patterns) {
  return guards::match_deny_path(path, patterns) ? "closed" : "open";
}

std::string answer(std::string_view line) {
  std::vector<std::string_view> fields;
  for (;;) {
    const auto tab = line.find('\t');
    fields.push_back(line.substr(0, tab));
    if (tab == std::string_view::npos) break;
    line.remove_prefix(tab + 1);
  }
  const auto command = fields.front();
  std::string stage;
  try {
    if (command == "match") return judge(fields.at(2), {std::string(fields.at(1))});
    const auto policy = guards::parse_policy(guards_md::read_json(fields.at(1)).text);
    if (command == "parse") return shown(policy);
    if (command == "fmatch") return judge(fields.at(2), policy.pii_redaction.deny_paths);
    stage = "lower ";
    const auto text = guards_md::read_json(fields.at(3)).text;
    const auto merged = command == "lower" ? guards::merge_policies(policy, text, fields.at(2))
                                           : guards::merge_policies(policy, guards::parse_policy(text), fields.at(2));
    return command == "mmatch" ? judge(fields.at(4), merged.pii_redaction.deny_paths) : shown(merged);
  } catch (const guards::ParseError& error) {
    return "error\t" + stage + std::to_string(error.line());
  } catch (const std::exception&) {
    return "broke\tunexpected exception";
  }
}

}  // namespace

int main() {
#ifdef _WIN32
  _setmode(_fileno(stdin), _O_BINARY);
  _setmode(_fileno(stdout), _O_BINARY);
#endif
  std::ios::sync_with_stdio(false);
  std::cin.tie(nullptr);
  std::string line;
  while (std::getline(std::cin, line)) std::cout << answer(line) << '\n';
  return std::cin.eof() && std::cout.flush() ? 0 : 1;
}
