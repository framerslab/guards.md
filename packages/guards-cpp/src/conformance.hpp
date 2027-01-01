// Runs the shared test cases, conformance/guards-md-v1/fixtures.json. The program and the tests use it.

#ifndef GUARDS_SRC_CONFORMANCE_HPP
#define GUARDS_SRC_CONFORMANCE_HPP

#include <guards.hpp>

#include "json.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace guards_md {

inline Json boundaries_json(const guards::Boundaries& b) {
  Json out = Json::object();
  out.set("input", Json::of(std::string_view(b.input)));
  out.set("toolCall", Json::of(std::string_view(b.tool_call)));
  out.set("toolOutput", Json::of(std::string_view(b.tool_output)));
  out.set("streamOutput", Json::of(std::string_view(b.stream_output)));
  out.set("memoryWrite", Json::of(std::string_view(b.memory_write)));
  return out;
}

// A policy in the form of the shared cases.
inline Json policy_json(const guards::Policy& policy) {
  const auto text = [](const std::string& value) { return Json::of(std::string_view(value)); };
  const auto number = [](std::size_t value) { return Json::of(static_cast<double>(value)); };

  const guards::PiiRedaction& p = policy.pii_redaction;
  Json tools = Json::object();
  for (const auto& [tool, keys] : p.vault_allow_tools) tools.set(tool, Json::of(keys));
  Json pii = Json::object();
  pii.set("enabled", Json::of(p.enabled)).set("presets", Json::of(p.presets));
  if (p.categories) pii.set("categories", Json::of(*p.categories));
  pii.set("style", text(p.style)).set("codeDiffImmunity", Json::of(p.code_diff_immunity));
  pii.set("holdbackChars", number(p.holdback_chars)).set("maxTokenChars", number(p.max_token_chars));
  pii.set("maxBlockChars", number(p.max_block_chars)).set("vaultEnabled", Json::of(p.vault_enabled));
  pii.set("vaultAllowTools", tools).set("denyPaths", Json::of(p.deny_paths));
  pii.set("allowlist", Json::of(p.allowlist)).set("denylist", Json::of(p.denylist));

  Json premise = Json::object();
  premise.set("enabled", Json::of(policy.premise_guard.enabled)).set("cueGate", Json::of(policy.premise_guard.cue_gate));
  premise.set("minConfidence", Json::of(policy.premise_guard.min_confidence));
  premise.set("revisions", text(policy.premise_guard.revisions));
  premise.set("failOpen", Json::of(policy.premise_guard.fail_open));

  Json out = Json::object();
  out.set("guardsSpec", text(policy.guards_spec)).set("issuer", text(policy.issuer));
  out.set("standard", text(policy.standard)).set("license", text(policy.license));
  out.set("mode", text(policy.mode)).set("preset", text(policy.preset));
  out.set("allowSubdirRelax", Json::of(policy.allow_subdir_relax));
  out.set("boundaries", boundaries_json(policy.boundaries)).set("piiRedaction", pii);
  out.set("premiseGuard", premise);
  Json actions = Json::object();
  for (const auto& name : policy.action_order) {
    const auto& rule = policy.actions.at(name);
    Json value = Json::object();
    value.set("decision", text(rule.decision)).set("commands", Json::of(rule.commands)).set("tools", Json::of(rule.tools));
    actions.set(name, value);
  }
  out.set("actions", actions);
  return out;
}

// What is missing in `actual`, or nothing. The expected value names only what it is about, but vaultAllowTools and actions are complete.
inline std::string difference(const Json& actual, const Json& expected, const std::string& label) {
  const auto written = [](const Json& value) {
    std::string out;
    write_json(out, value);
    return out;
  };
  const bool actions = label.size() >= 8 && label.substr(label.size() - 8) == ".actions";
  if (actions && actual.keys != expected.keys) return label + ": action names differ or are out of order";
  const bool whole = actions || (label.size() >= 16 && label.substr(label.size() - 16) == ".vaultAllowTools");
  if (expected.kind != Json::Kind::object || whole) {
    return actual == expected ? "" : label + ": expected " + written(expected) + ", got " + written(actual);
  }
  for (std::size_t n = 0; n < expected.keys.size(); ++n) {
    const Json* const value = actual.find(expected.keys[n]);
    if (value == nullptr) return label + ": missing key " + expected.keys[n];
    std::string found = difference(*value, expected.list[n], label + "." + expected.keys[n]);
    if (!found.empty()) return found;
  }
  return "";
}

// Gives a text to a redactor in pieces whose sizes, in bytes, come from `size`.
inline std::string stream_in_pieces(std::string_view text, const std::function<std::size_t()>& size,
                                    const guards::StreamOptions& options = {}) {
  guards::StreamRedactor redactor(options);
  std::string out;
  while (!text.empty()) {
    const std::size_t length = std::min(size(), text.size());
    out += redactor.push(text.substr(0, length));
    text.remove_prefix(length);
  }
  return out + redactor.flush();
}

struct Report {
  std::size_t expected = 0;
  std::size_t passed = 0;
  std::vector<std::string> failures;
};

inline Report verify_conformance(const Json& fixtures) {
  Report report;
  for (const Json& group : fixtures.list) {
    if (group.kind == Json::Kind::list) report.expected += group.list.size();
  }
  // Runs one case. It passes when `run` gives back nothing.
  const auto check = [&report](const std::string& id, const std::function<std::string()>& run) {
    std::string wrong;
    try {
      wrong = run();
    } catch (const std::exception& error) {
      wrong = id + ": " + error.what();
    }
    if (wrong.empty()) {
      ++report.passed;
    } else {
      report.failures.push_back(wrong);
    }
  };

  for (const Json& c : fixtures.at("parseValid").list) {
    const std::string& id = c.at("id").text;
    check(id, [&] { return difference(policy_json(guards::parse_policy(c.at("markdown").text)), c.at("expected"), id); });
  }

  for (const Json& c : fixtures.at("parseInvalid").list) {
    const std::string& id = c.at("id").text;
    check(id, [&]() -> std::string {
      const guards::ParseResult result = guards::try_parse_policy(c.at("markdown").text);
      try {
        guards::parse_policy(c.at("markdown").text);
      } catch (const guards::ParseError& error) {
        const bool same = !result && result.error == error.what() && result.line == error.line();
        return same ? "" : id + ": try_parse_policy says something else than parse_policy";
      }
      return id + ": expected a ParseError, got a policy";
    });
  }

  for (const Json& c : fixtures.at("mergeMonotonic").list) {
    const std::string& id = c.at("id").text;
    check(id, [&]() -> std::string {
      const guards::Policy parent = guards::parse_policy(c.at("parentMarkdown").text);
      const Json* const error = c.find("expectedError");
      const bool refused = error != nullptr && error->truth;
      guards::Policy merged;
      try {
        merged = guards::merge_policies(parent, c.at("childMarkdown").text, c.at("childFolder").text);
      } catch (const guards::ParseError& wrong) {
        return refused ? "" : id + ": " + wrong.what();
      }
      if (refused) return id + ": expected a ParseError, got a policy";
      if (const Json* const expected = c.find("expected")) {
        const std::string wrong = difference(policy_json(merged), *expected, id);
        if (!wrong.empty()) return wrong;
      }
      if (const Json* const categories = c.find("expectedContainsCategories")) {
        const std::vector<std::string> actual = merged.pii_redaction.categories.value_or(std::vector<std::string>());
        for (const std::string& category : categories->texts()) {
          if (std::find(actual.begin(), actual.end(), category) == actual.end()) return id + ": missing category " + category;
        }
      }
      return "";
    });
  }

  for (const Json& c : fixtures.at("denyPathCases").list) {
    const std::string& path = c.at("path").text;
    const bool denied = c.at("denied").truth;
    check("denyPath " + path, [&]() -> std::string {
      if (guards::match_deny_path(path, c.at("patterns").texts()) == denied) return "";
      return "denyPath " + path + ": expected " + (denied ? "true" : "false");
    });
  }

  for (const Json& c : fixtures.at("streamingVectors").list) {
    const std::string& id = c.at("id").text;
    check(id, [&]() -> std::string {
      const std::string& expected = c.at("expected").text;
      std::string text;
      for (const std::string& part : c.at("payloadParts").texts()) text += part;
      const auto wrong = [&](const std::string& how, const std::string& got) {
        return got == expected ? "" : id + " " + how + ": expected \"" + expected + "\", got \"" + got + "\"";
      };
      std::string found = wrong("one pass", guards::redact(text));
      if (!found.empty()) return found;

      guards::StreamRedactor redactor;
      std::string parts;
      for (const std::string& part : c.at("payloadParts").texts()) parts += redactor.push(part);
      parts += redactor.flush();
      found = wrong("payloadParts", parts);
      if (!found.empty()) return found;

      for (const std::size_t size : {1U, 3U, 16U}) {
        found = wrong("pieces of " + std::to_string(size), stream_in_pieces(text, [&] { return size; }));
        if (!found.empty()) return found;
      }
      std::uint32_t state = 1337;
      return wrong("random pieces", stream_in_pieces(text, [&] {
        state = state * 1664525U + 1013904223U;
        return std::size_t{1} + state % 7;
      }));
    });
  }

  for (const Json& c : fixtures.at("convertGuardrailsCases").list) {
    const std::string& id = c.at("id").text;
    check(id, [&]() -> std::string {
      const std::string converted = guards::convert_guardrails(c.at("sourceMarkdown").text);
      const guards::Policy policy = guards::parse_policy(converted);
      if (policy.mode != c.at("expectedMode").text) return id + ": mode is " + policy.mode;
      if (converted.find(c.at("expectedBodyContains").text) == std::string::npos) return id + ": the text is missing";
      const Json* const paths = c.find("expectedDenyPathsContain");
      for (const std::string& path : paths == nullptr ? std::vector<std::string>() : paths->texts()) {
        const std::vector<std::string>& actual = policy.pii_redaction.deny_paths;
        if (std::find(actual.begin(), actual.end(), path) == actual.end()) return id + ": missing deny_path " + path;
      }
      return "";
    });
  }
  const auto ran = report.passed + report.failures.size();
  if (ran != report.expected) {
    report.failures.push_back("Ran " + std::to_string(ran) + " of " + std::to_string(report.expected) + " cases");
  }
  return report;
}

}  // namespace guards_md

#endif  // GUARDS_SRC_CONFORMANCE_HPP
