// guards.hpp: reads a GUARDS.md file, says whether a path is closed, and takes keys, passwords and personal data out of a
// text, also while a model is writing it.
//
// One header for C++17 and newer. It needs nothing but the standard library: copy it into your project.
// The format: https://www.guards.md/spec/    The same library for other languages: https://www.guards.md/packages/
//
// SPDX-License-Identifier: Apache-2.0
// Made by Framers Lab, Inc.

#ifndef GUARDS_HPP_INCLUDED
#define GUARDS_HPP_INCLUDED

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <initializer_list>
#include <iterator>
#include <locale>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace guards {

// The version of this library. CMakeLists.txt reads it from this line.
inline constexpr std::string_view version = "1.6.0";

// ---------------------------------------------------------------------------------------------------------------------
// The policy: what a GUARDS.md file says
// ---------------------------------------------------------------------------------------------------------------------

// What is to happen to text at five places: "off", "flag", "redact" or "block". A tool call also knows "block_secrets".
// A write to memory also takes "verify_and_redact", an older word for "redact".
struct Boundaries {
  std::string input = "redact";
  std::string tool_call = "block_secrets";
  std::string tool_output = "redact";
  std::string stream_output = "redact";
  std::string memory_write = "redact";
};

// `redaction` in the file, and the closed files, `deny_paths`, which stand at the top of the file. A file from before 1.0
// was final says `pii_redaction` for both, and that name stays here, so that a program written for it goes on working.
struct PiiRedaction {
  bool enabled = true;
  std::vector<std::string> presets{"secrets", "pii", "financial", "clinical"};
  std::optional<std::vector<std::string>> categories;  // when it is there, it counts in place of the presets
  std::string style = "placeholder";
  bool code_diff_immunity = true;
  std::size_t holdback_chars = 256;
  std::size_t max_token_chars = 2048;
  std::size_t max_block_chars = 4096;
  bool vault_enabled = false;
  std::map<std::string, std::vector<std::string>> vault_allow_tools;
  std::vector<std::string> deny_paths{"**/.env",     "**/.env.*",       "**/*.pem",      "**/*.key",
                                      "**/*id_rsa*", "**/*id_ed25519*", "**/*id_ecdsa*"};
  std::vector<std::string> allowlist;
  std::vector<std::string> denylist;
};

struct PremiseGuard {
  bool enabled = true;
  bool cue_gate = true;
  double min_confidence = 0.7;
  std::string revisions = "allow";
  bool fail_open = true;
};

// GUARDS.md 1.1 supplies decision, tools and commands. The review list belongs to the caller.
struct ActionRule {
  std::string decision;
  std::vector<std::string> tools;
  std::vector<std::string> commands;
  std::vector<std::string> review;
};

struct Written {
  bool defaults = false;  // the file did not supply a list
  bool extra = false;     // the file below the top has other settings
};

// This library acts on `deny_paths` and `redaction` only. It reads and checks `mode` and `boundaries`, and hands them to
// your program as data: it does not stop a call by itself. issuer, standard, license, preset, allow_subdir_relax and
// premise_guard come from files from before 1.0 was final. They are read and checked, and do nothing in the format.
struct Policy {
  std::string guards_spec = "1.0";
  std::string issuer = "Framers Lab, Inc.";
  std::string standard = "GUARDS.md 1.0";
  std::string license = "Apache-2.0";
  std::string mode = "enforce";
  std::string preset = "coding-agent";
  bool allow_subdir_relax = false;
  Boundaries boundaries;
  PiiRedaction pii_redaction;
  PremiseGuard premise_guard;
  std::map<std::string, ActionRule> actions;
  Written written = {};
  std::vector<std::string> action_order = {};  // names in file order

  // The kinds of secrets and personal data that this policy takes out, such as "OPENAI_KEY" and "EMAIL".
  std::vector<std::string> effective_categories() const;
};

// A GUARDS.md with a mistake in it. what() says "GUARDS.md line 7: Unknown pii_redaction key "holdback"".
class ParseError : public std::runtime_error {
 public:
  explicit ParseError(const std::string& message, std::size_t line = 0)
      : std::runtime_error(place(line) + message), line_(line), message_at_(place(line).size()) {}

  // The mistake without the line. It points into this object.
  std::string_view message() const noexcept { return std::string_view(what()).substr(message_at_); }

  // Counted from 1. It is 0 when the mistake belongs to the whole file.
  std::size_t line() const noexcept { return line_; }

 private:
  static std::string place(std::size_t line) {
    return line == 0 ? std::string("GUARDS.md: ") : "GUARDS.md line " + std::to_string(line) + ": ";
  }

  std::size_t line_;
  std::size_t message_at_;
};

// What try_parse_policy gives back: the policy, or what is wrong with the file.
struct ParseResult {
  std::optional<Policy> policy;
  std::string error;      // the same words as ParseError::what(), empty when there is a policy
  std::size_t line = 0;   // the same as ParseError::line()

  explicit operator bool() const noexcept { return policy.has_value(); }
};

// Reads the text of a GUARDS.md file. Throws ParseError when anything in it is wrong, so that a typing mistake never
// leaves a rule out.
inline Policy parse_policy(std::string_view markdown);

// The same without an exception.
inline ParseResult try_parse_policy(std::string_view markdown) noexcept;

// Reads only the lists of closed files in a file below the top. The other settings are ignored.
inline Policy parse_subfolder_policy(std::string_view markdown);

// Add the lower file's patterns to the upper policy. A folder such as "apps/pay" makes "ledger.csv" count as
// "apps/pay/**/ledger.csv". Without a folder the list counts from the top. A bad folder or pattern throws ParseError.
inline Policy merge_policies(const Policy& parent, const Policy& child);
inline Policy merge_policies(const Policy& parent, const Policy& child, std::string_view child_folder);
inline Policy merge_policies(const Policy& parent, std::string_view child_markdown, std::string_view child_folder);

// Two policies that both count for one folder, such as a saved one and the one in the file: of each setting the stricter.
inline Policy combine_policies(const Policy& parent, const Policy& child);

// Whether one of the deny_paths patterns closes this path. A to Z match in either case, every other character matches only
// itself, and "\" in the path is read as "/". A pattern that fits a folder closes everything in it. A file that is made to
// be shown, such as .env.example, is closed only by a pattern that ends in its ending, or by one that closes its folder.
// Throws ParseError for a bad pattern, even after a match. A path outside UTF-8 is compared byte by byte.
inline bool match_deny_path(std::string_view path, const std::vector<std::string>& patterns);

// Makes a GUARDS.md from an old GUARDRAILS.md: takes over `mode`, `deny_paths` and the text, and nothing else. Throws
// ParseError for a pattern that this format does not know.
inline std::string convert_guardrails(std::string_view markdown);

// ---------------------------------------------------------------------------------------------------------------------
// Keys, passwords and personal data in a text
// ---------------------------------------------------------------------------------------------------------------------

struct ScanOptions {
  bool enabled = true;
  std::optional<std::vector<std::string>> categories;  // nothing here means all of them
  bool only_secrets = false;                           // keys and passwords, no personal data
  bool code_diff_immunity = true;                      // leave commit hashes, UUIDs, versions and the like alone
  std::string style = "placeholder";  // or "indexed-placeholder", "mask", "hash", "category-tag"
  std::vector<std::string> allowlist;  // exact texts that stay
  std::vector<std::string> denylist;   // words of your own. One that ends in "-" or "_" takes the rest of the name with it
  bool strip_ansi = false;             // take the colour codes of a terminal out first

  static ScanOptions from_policy(const Policy& policy);
};

// One thing that was found: its kind, and where it is in the text, in bytes.
struct Detection {
  std::string_view category;
  bool is_secret = false;
  std::size_t start = 0;
  std::size_t end = 0;
};

// Finds without changing anything. With strip_ansi the places count in the text without colour codes.
inline std::vector<Detection> scan(std::string_view text, const ScanOptions& options = {});

// Gives the text back with a mark such as [OPENAI_KEY_REDACTED] in place of each thing that was found.
inline std::string redact(std::string_view text, const ScanOptions& options = {});
inline std::string redact(std::string_view text, const Policy& policy);

struct StreamOptions {
  std::size_t holdback_chars = 256;      // so many characters at the end wait for the next piece. At least 64
  std::size_t left_context_chars = 96;   // so many characters that are out already are kept to look back at. At least 64
  std::size_t max_token_chars = 2048;    // a word of your denylist or a JWT that is longer is cut out as it comes
  std::size_t max_block_chars = 4096;    // the same for a private key whose end does not come. At least 100
  ScanOptions scan_options;

  static StreamOptions from_policy(const Policy& policy);
};

// Redacts a text that arrives in pieces. The pieces can be cut anywhere, also in the middle of a key or a character: what
// comes out, put together, is the same. Use one object for each text. Two threads can use two objects at once.
class StreamRedactor {
 public:
  StreamRedactor();
  explicit StreamRedactor(StreamOptions options);
  explicit StreamRedactor(const Policy& policy);
  StreamRedactor(StreamRedactor&&) noexcept;
  StreamRedactor& operator=(StreamRedactor&&) noexcept;
  ~StreamRedactor();

  // Takes the next piece and gives back what can go out now, which is often nothing.
  std::string push(std::string_view piece);

  // The text is over: gives back the rest. The next push starts a new text. Call it in a statement of its own: in
  // "push(a) + flush()" C++ leaves open which of the two runs first.
  std::string flush();

  // Starts again and drops what was held back.
  void reset();

 private:
  struct State;
  State& state();
  std::unique_ptr<State> state_;
};

// ---------------------------------------------------------------------------------------------------------------------
// From here on: how it works. Nothing below belongs to the interface.
// ---------------------------------------------------------------------------------------------------------------------
namespace detail {

inline constexpr std::size_t none = static_cast<std::size_t>(-1);

// ---- Characters. A text is UTF-8. A byte that is not part of a character counts as one character and goes through as it is.

inline constexpr unsigned char byte_at(std::string_view text, std::size_t at) noexcept {
  return static_cast<unsigned char>(text[at]);
}
inline constexpr bool is_digit(unsigned char b) noexcept { return b >= '0' && b <= '9'; }
inline constexpr unsigned char lower(unsigned char b) noexcept {
  return b >= 'A' && b <= 'Z' ? static_cast<unsigned char>(b + 32) : b;
}
inline constexpr bool is_letter(unsigned char b) noexcept { return lower(b) >= 'a' && lower(b) <= 'z'; }
inline constexpr bool is_word(unsigned char b) noexcept { return is_letter(b) || is_digit(b) || b == '_'; }
inline constexpr bool is_hex(unsigned char b) noexcept { return is_digit(b) || (lower(b) >= 'a' && lower(b) <= 'f'); }

// How many bytes a character needs that starts with this byte, and which second bytes it allows. 0: no character starts so.
struct Lead {
  std::size_t length = 0;
  unsigned char low = 0x80;
  unsigned char high = 0xBF;
};
inline constexpr Lead lead(unsigned char b) noexcept {
  Lead out;
  if (b >= 0xC2 && b <= 0xDF) out.length = 2;
  if (b >= 0xE0 && b <= 0xEF) out.length = 3;
  if (b >= 0xF0 && b <= 0xF4) out.length = 4;
  if (b == 0xE0) out.low = 0xA0;
  if (b == 0xED) out.high = 0x9F;
  if (b == 0xF0) out.low = 0x90;
  if (b == 0xF4) out.high = 0x8F;
  return out;
}

// How many bytes of `text` from `at` on belong to the character that starts there, as far as they are there.
inline std::size_t begun(std::string_view text, std::size_t at, const Lead& first) noexcept {
  std::size_t n = 1;
  while (n < first.length && at + n < text.size()) {
    const unsigned char b = byte_at(text, at + n);
    if (n == 1 ? (b < first.low || b > first.high) : (b < 0x80 || b > 0xBF)) break;
    ++n;
  }
  return n;
}

inline std::size_t char_length(std::string_view text, std::size_t at) noexcept {
  const unsigned char b = byte_at(text, at);
  if (b < 0x80) return 1;
  const Lead first = lead(b);
  return first.length != 0 && begun(text, at, first) == first.length ? first.length : 1;
}

// Where the character starts that ends in front of `at`.
inline std::size_t char_before(std::string_view text, std::size_t at) noexcept {
  if (byte_at(text, at - 1) < 0x80) return at - 1;
  for (std::size_t back = 2; back <= 4 && back <= at; ++back) {
    if ((byte_at(text, at - back) & 0xC0) == 0x80) continue;
    return char_length(text, at - back) == back ? at - back : at - 1;
  }
  return at - 1;
}

// The number of bytes at the end that are the start of a character which the next piece may complete.
inline std::size_t unfinished(std::string_view text) noexcept {
  for (std::size_t back = 1; back <= 3 && back <= text.size(); ++back) {
    const std::size_t at = text.size() - back;
    if ((byte_at(text, at) & 0xC0) == 0x80) continue;
    const Lead first = lead(byte_at(text, at));
    return back < first.length && begun(text, at, first) == back ? back : 0;
  }
  return 0;
}

inline char32_t code_point(std::string_view text, std::size_t at, std::size_t length) noexcept {
  const char32_t b = byte_at(text, at);
  if (length == 1) return b < 0x80 ? b : 0xFFFD;
  char32_t out = length == 2 ? b & 0x1F : length == 3 ? b & 0x0F : b & 0x07;
  for (std::size_t n = 1; n < length; ++n) out = (out << 6) | (static_cast<char32_t>(byte_at(text, at + n)) & 0x3F);
  return out;
}

inline std::size_t count_chars(std::string_view text) noexcept {
  std::size_t count = 0;
  for (std::size_t at = 0; at < text.size(); at += char_length(text, at)) ++count;
  return count;
}

// `count` characters to the left or to the right, or as many as there are.
inline std::size_t steps_left(std::string_view text, std::size_t at, std::size_t count) noexcept {
  for (; count > 0 && at > 0; --count) at = char_before(text, at);
  return at;
}
inline std::size_t steps_right(std::string_view text, std::size_t at, std::size_t count) noexcept {
  for (; count > 0 && at < text.size(); --count) at += char_length(text, at);
  return at;
}

// What counts as a blank is what JavaScript's \s and trim() take for one, so that all versions agree.
inline constexpr bool is_ascii_blank(unsigned char b) noexcept { return b == ' ' || (b >= '\t' && b <= '\r'); }
inline constexpr bool is_wide_blank(char32_t c) noexcept {
  return c == 0xA0 || c == 0x1680 || (c >= 0x2000 && c <= 0x200A) || c == 0x2028 || c == 0x2029 || c == 0x202F ||
         c == 0x205F || c == 0x3000 || c == 0xFEFF;
}
inline bool is_blank(std::string_view text, std::size_t at, std::size_t length) noexcept {
  return length == 1 ? is_ascii_blank(byte_at(text, at)) : is_wide_blank(code_point(text, at, length));
}

inline std::string_view trim(std::string_view text) noexcept {
  while (!text.empty()) {
    const std::size_t length = char_length(text, 0);
    if (!is_blank(text, 0, length)) break;
    text.remove_prefix(length);
  }
  while (!text.empty()) {
    const std::size_t at = char_before(text, text.size());
    if (!is_blank(text, at, text.size() - at)) break;
    text.remove_suffix(text.size() - at);
  }
  return text;
}

inline std::string to_lower(std::string_view text) {
  std::string out(text);
  for (char& c : out) c = static_cast<char>(lower(static_cast<unsigned char>(c)));
  return out;
}
inline bool starts_with(std::string_view text, std::string_view start) noexcept {
  return text.substr(0, start.size()) == start;
}
inline bool ends_with(std::string_view text, std::string_view end) noexcept {
  return text.size() >= end.size() && text.substr(text.size() - end.size()) == end;
}
inline bool contains(const std::vector<std::string>& list, std::string_view item) {
  return std::find(list.begin(), list.end(), item) != list.end();
}

// Every letter of Unicode 16 that differs from another one only in case, as ranges: first, last, every how many, and how far
// away its partner is.
struct Case {
  std::uint32_t first;
  std::uint32_t last;
  std::uint32_t every;
  std::int32_t away;
};
inline constexpr Case cases[] = {
    {0xB5, 0xB5, 1, 775}, {0xC0, 0xD6, 1, 32}, {0xD8, 0xDE, 1, 32}, {0x100, 0x12E, 2, 1}, {0x132, 0x136, 2, 1},
    {0x139, 0x147, 2, 1}, {0x14A, 0x176, 2, 1}, {0x178, 0x178, 1, -121}, {0x179, 0x17D, 2, 1}, {0x17F, 0x17F, 1, -268},
    {0x181, 0x181, 1, 210}, {0x182, 0x184, 2, 1}, {0x186, 0x186, 1, 206}, {0x187, 0x187, 1, 1}, {0x189, 0x18A, 1, 205},
    {0x18B, 0x18B, 1, 1}, {0x18E, 0x18E, 1, 79}, {0x18F, 0x18F, 1, 202}, {0x190, 0x190, 1, 203}, {0x191, 0x191, 1, 1},
    {0x193, 0x193, 1, 205}, {0x194, 0x194, 1, 207}, {0x196, 0x196, 1, 211}, {0x197, 0x197, 1, 209},
    {0x198, 0x198, 1, 1}, {0x19C, 0x19C, 1, 211}, {0x19D, 0x19D, 1, 213}, {0x19F, 0x19F, 1, 214}, {0x1A0, 0x1A4, 2, 1},
    {0x1A6, 0x1A6, 1, 218}, {0x1A7, 0x1A7, 1, 1}, {0x1A9, 0x1A9, 1, 218}, {0x1AC, 0x1AC, 1, 1}, {0x1AE, 0x1AE, 1, 218},
    {0x1AF, 0x1AF, 1, 1}, {0x1B1, 0x1B2, 1, 217}, {0x1B3, 0x1B5, 2, 1}, {0x1B7, 0x1B7, 1, 219}, {0x1B8, 0x1B8, 1, 1},
    {0x1BC, 0x1BC, 1, 1}, {0x1C4, 0x1C4, 1, 2}, {0x1C5, 0x1C5, 1, 1}, {0x1C7, 0x1C7, 1, 2}, {0x1C8, 0x1C8, 1, 1},
    {0x1CA, 0x1CA, 1, 2}, {0x1CB, 0x1DB, 2, 1}, {0x1DE, 0x1EE, 2, 1}, {0x1F1, 0x1F1, 1, 2}, {0x1F2, 0x1F4, 2, 1},
    {0x1F6, 0x1F6, 1, -97}, {0x1F7, 0x1F7, 1, -56}, {0x1F8, 0x21E, 2, 1}, {0x220, 0x220, 1, -130}, {0x222, 0x232, 2, 1},
    {0x23A, 0x23A, 1, 10795}, {0x23B, 0x23B, 1, 1}, {0x23D, 0x23D, 1, -163}, {0x23E, 0x23E, 1, 10792},
    {0x241, 0x241, 1, 1}, {0x243, 0x243, 1, -195}, {0x244, 0x244, 1, 69}, {0x245, 0x245, 1, 71}, {0x246, 0x24E, 2, 1},
    {0x345, 0x345, 1, 116}, {0x370, 0x372, 2, 1}, {0x376, 0x376, 1, 1}, {0x37F, 0x37F, 1, 116}, {0x386, 0x386, 1, 38},
    {0x388, 0x38A, 1, 37}, {0x38C, 0x38C, 1, 64}, {0x38E, 0x38F, 1, 63}, {0x391, 0x3A1, 1, 32}, {0x3A3, 0x3AB, 1, 32},
    {0x3C2, 0x3C2, 1, 1}, {0x3CF, 0x3CF, 1, 8}, {0x3D0, 0x3D0, 1, -30}, {0x3D1, 0x3D1, 1, -25}, {0x3D5, 0x3D5, 1, -15},
    {0x3D6, 0x3D6, 1, -22}, {0x3D8, 0x3EE, 2, 1}, {0x3F0, 0x3F0, 1, -54}, {0x3F1, 0x3F1, 1, -48},
    {0x3F4, 0x3F4, 1, -60}, {0x3F5, 0x3F5, 1, -64}, {0x3F7, 0x3F7, 1, 1}, {0x3F9, 0x3F9, 1, -7}, {0x3FA, 0x3FA, 1, 1},
    {0x3FD, 0x3FF, 1, -130}, {0x400, 0x40F, 1, 80}, {0x410, 0x42F, 1, 32}, {0x460, 0x480, 2, 1}, {0x48A, 0x4BE, 2, 1},
    {0x4C0, 0x4C0, 1, 15}, {0x4C1, 0x4CD, 2, 1}, {0x4D0, 0x52E, 2, 1}, {0x531, 0x556, 1, 48}, {0x10A0, 0x10C5, 1, 7264},
    {0x10C7, 0x10C7, 1, 7264}, {0x10CD, 0x10CD, 1, 7264}, {0x13F8, 0x13FD, 1, -8}, {0x1C80, 0x1C80, 1, -6222},
    {0x1C81, 0x1C81, 1, -6221}, {0x1C82, 0x1C82, 1, -6212}, {0x1C83, 0x1C84, 1, -6210}, {0x1C85, 0x1C85, 1, -6211},
    {0x1C86, 0x1C86, 1, -6204}, {0x1C87, 0x1C87, 1, -6180}, {0x1C88, 0x1C88, 1, 35267}, {0x1C89, 0x1C89, 1, 1},
    {0x1C90, 0x1CBA, 1, -3008}, {0x1CBD, 0x1CBF, 1, -3008}, {0x1E00, 0x1E94, 2, 1}, {0x1E9B, 0x1E9B, 1, -58},
    {0x1E9E, 0x1E9E, 1, -7615}, {0x1EA0, 0x1EFE, 2, 1}, {0x1F08, 0x1F0F, 1, -8}, {0x1F18, 0x1F1D, 1, -8},
    {0x1F28, 0x1F2F, 1, -8}, {0x1F38, 0x1F3F, 1, -8}, {0x1F48, 0x1F4D, 1, -8}, {0x1F59, 0x1F5F, 2, -8},
    {0x1F68, 0x1F6F, 1, -8}, {0x1F88, 0x1F8F, 1, -8}, {0x1F98, 0x1F9F, 1, -8}, {0x1FA8, 0x1FAF, 1, -8},
    {0x1FB8, 0x1FB9, 1, -8}, {0x1FBA, 0x1FBB, 1, -74}, {0x1FBC, 0x1FBC, 1, -9}, {0x1FBE, 0x1FBE, 1, -7173},
    {0x1FC8, 0x1FCB, 1, -86}, {0x1FCC, 0x1FCC, 1, -9}, {0x1FD8, 0x1FD9, 1, -8}, {0x1FDA, 0x1FDB, 1, -100},
    {0x1FE8, 0x1FE9, 1, -8}, {0x1FEA, 0x1FEB, 1, -112}, {0x1FEC, 0x1FEC, 1, -7}, {0x1FF8, 0x1FF9, 1, -128},
    {0x1FFA, 0x1FFB, 1, -126}, {0x1FFC, 0x1FFC, 1, -9}, {0x2126, 0x2126, 1, -7517}, {0x212A, 0x212A, 1, -8383},
    {0x212B, 0x212B, 1, -8262}, {0x2132, 0x2132, 1, 28}, {0x2160, 0x216F, 1, 16}, {0x2183, 0x2183, 1, 1},
    {0x24B6, 0x24CF, 1, 26}, {0x2C00, 0x2C2F, 1, 48}, {0x2C60, 0x2C60, 1, 1}, {0x2C62, 0x2C62, 1, -10743},
    {0x2C63, 0x2C63, 1, -3814}, {0x2C64, 0x2C64, 1, -10727}, {0x2C67, 0x2C6B, 2, 1}, {0x2C6D, 0x2C6D, 1, -10780},
    {0x2C6E, 0x2C6E, 1, -10749}, {0x2C6F, 0x2C6F, 1, -10783}, {0x2C70, 0x2C70, 1, -10782}, {0x2C72, 0x2C72, 1, 1},
    {0x2C75, 0x2C75, 1, 1}, {0x2C7E, 0x2C7F, 1, -10815}, {0x2C80, 0x2CE2, 2, 1}, {0x2CEB, 0x2CED, 2, 1},
    {0x2CF2, 0x2CF2, 1, 1}, {0xA640, 0xA66C, 2, 1}, {0xA680, 0xA69A, 2, 1}, {0xA722, 0xA72E, 2, 1},
    {0xA732, 0xA76E, 2, 1}, {0xA779, 0xA77B, 2, 1}, {0xA77D, 0xA77D, 1, -35332}, {0xA77E, 0xA786, 2, 1},
    {0xA78B, 0xA78B, 1, 1}, {0xA78D, 0xA78D, 1, -42280}, {0xA790, 0xA792, 2, 1}, {0xA796, 0xA7A8, 2, 1},
    {0xA7AA, 0xA7AA, 1, -42308}, {0xA7AB, 0xA7AB, 1, -42319}, {0xA7AC, 0xA7AC, 1, -42315}, {0xA7AD, 0xA7AD, 1, -42305},
    {0xA7AE, 0xA7AE, 1, -42308}, {0xA7B0, 0xA7B0, 1, -42258}, {0xA7B1, 0xA7B1, 1, -42282}, {0xA7B2, 0xA7B2, 1, -42261},
    {0xA7B3, 0xA7B3, 1, 928}, {0xA7B4, 0xA7C2, 2, 1}, {0xA7C4, 0xA7C4, 1, -48}, {0xA7C5, 0xA7C5, 1, -42307},
    {0xA7C6, 0xA7C6, 1, -35384}, {0xA7C7, 0xA7C9, 2, 1}, {0xA7CB, 0xA7CB, 1, -42343}, {0xA7CC, 0xA7CC, 1, 1},
    {0xA7D0, 0xA7D0, 1, 1}, {0xA7D6, 0xA7DA, 2, 1}, {0xA7DC, 0xA7DC, 1, -42561}, {0xA7F5, 0xA7F5, 1, 1},
    {0xAB70, 0xABBF, 1, -38864}, {0xFF21, 0xFF3A, 1, 32}, {0x10400, 0x10427, 1, 40}, {0x104B0, 0x104D3, 1, 40},
    {0x10570, 0x1057A, 1, 39}, {0x1057C, 0x1058A, 1, 39}, {0x1058C, 0x10592, 1, 39}, {0x10594, 0x10595, 1, 39},
    {0x10C80, 0x10CB2, 1, 64}, {0x10D50, 0x10D65, 1, 32}, {0x118A0, 0x118BF, 1, 32}, {0x16E40, 0x16E5F, 1, 32},
    {0x1E900, 0x1E921, 1, 34},
};

// One form for all letters that are the same but for their case.
inline char32_t fold(char32_t c) noexcept {
  if (c < 0x80) return lower(static_cast<unsigned char>(c));
  const Case* const end = std::end(cases);
  const Case* range = std::lower_bound(std::begin(cases), end, c, [](const Case& r, char32_t x) { return r.last < x; });
  if (range == end || c < range->first || (c - range->first) % range->every != 0) return c;
  return static_cast<char32_t>(static_cast<std::int32_t>(c) + range->away);
}

// ---- Patterns. Every detector is a pattern, word for word the one of the JavaScript reference
// (packages/guards-cli/guards-core.mjs), so that both find the same things. std::regex is no way to run them: it can take
// exponential time, and it can use up the stack. So this is a small matcher of its own. It goes back when a way leads
// nowhere, as JavaScript does, and it never goes on twice from the same step at the same place, so the time grows with the
// length of the text and not faster. It keeps its list of open choices on the heap. In front of it stands a filter that
// looks for the fixed beginnings of all patterns at once, so that text without one of them never gets here.

// One bit for each ASCII character, and two for all the others.
struct CharSet {
  std::array<std::uint64_t, 2> ascii{{0, 0}};
  bool wide_blank = false;
  bool wide_other = false;

  void add(unsigned char b) { ascii[b >> 6] |= std::uint64_t{1} << (b & 63); }
  void add(unsigned char from, unsigned char to) {
    for (unsigned b = from; b <= to; ++b) add(static_cast<unsigned char>(b));
  }
  void add(const CharSet& more) {
    ascii[0] |= more.ascii[0];
    ascii[1] |= more.ascii[1];
    wide_blank = wide_blank || more.wide_blank;
    wide_other = wide_other || more.wide_other;
  }
  void invert() {
    ascii = {{~ascii[0], ~ascii[1]}};
    wide_blank = !wide_blank;
    wide_other = !wide_other;
  }
  bool has(unsigned char b) const noexcept { return b < 0x80 && ((ascii[b >> 6] >> (b & 63)) & 1) != 0; }

  // The length of the character at `at` when it is in the set, and 0 when it is not.
  std::size_t fits(std::string_view text, std::size_t at) const noexcept {
    const unsigned char b = byte_at(text, at);
    if (b < 0x80) return has(b) ? 1 : 0;
    if (!wide_blank && !wide_other) return 0;
    const std::size_t length = char_length(text, at);
    return (is_wide_blank(code_point(text, at, length)) ? wide_blank : wide_other) ? length : 0;
  }
};

enum class Op : std::uint8_t {
  one,     // one character of a set
  run,     // as many of a set as there are, from `least` to `most`, and fewer when the rest does not fit
  fork,    // go on with the next step, and when that leads nowhere, with step `to`
  jump,    // go on with step `to`
  group,   // remember this place as the start or the end of a group
  edge,    // \b
  before,  // one character of a set stands in front
  after,   // one character of a set comes next
  start,   // ^
  stop,    // $
  ahead,   // the steps up to `to` fit from here on
  done,
};

struct Step {
  Op op = Op::done;
  bool negated = false;       // before, after, ahead: it must not be so
  bool or_start = false;      // before: the start of the text will do
  bool once = false;          // several ways lead here
  std::uint32_t set = 0;      // the number of the set, or of the group
  std::uint32_t to = 0;
  std::uint32_t least = 0;
  std::uint32_t most = 0;
  std::uint32_t then = no_set;  // run: a set that the character behind it has to be in

  static constexpr std::uint32_t no_set = 0xFFFFFFFF;
};

struct Pattern {
  std::vector<Step> steps;
  std::vector<CharSet> sets;

  Pattern() = default;
  explicit Pattern(std::string_view text, bool any_case = false);
};

// Turns the text of a pattern into steps. It knows what the patterns below use, and nothing else of the syntax.
class PatternReader {
 public:
  PatternReader(Pattern& out, std::string_view text, bool any_case) : out_(out), text_(text), any_case_(any_case) {}

  void read() {
    alternatives();
    add(Op::done);
    std::vector<unsigned> ways(out_.steps.size(), 0);
    for (std::size_t n = 0; n + 1 < out_.steps.size(); ++n) {
      const Step& step = out_.steps[n];
      if (step.op == Op::fork || step.op == Op::jump || step.op == Op::ahead) ++ways[step.to];
      if (step.op != Op::jump) ways[n + 1] += step.op == Op::run && step.least != step.most ? 2U : 1U;
    }
    for (std::size_t n = 0; n < out_.steps.size(); ++n) {
      Step& step = out_.steps[n];
      step.once = ways[n] > 1;
      if (step.op != Op::run) continue;
      std::size_t next = n + 1;
      while (out_.steps[next].op == Op::group) ++next;
      const Step& behind = out_.steps[next];
      if (behind.op == Op::one || (behind.op == Op::run && behind.least > 0)) step.then = behind.set;
    }
    // What is looked at ahead is short, and it starts afresh each time.
    for (std::size_t n = 0; n < out_.steps.size(); ++n) {
      if (out_.steps[n].op != Op::ahead) continue;
      for (std::size_t k = n + 1; k < out_.steps[n].to; ++k) out_.steps[k].once = false;
    }
  }

 private:
  static constexpr std::uint32_t no_limit = 0xFFFFFFFF;
  struct Times {
    std::uint32_t least = 1;
    std::uint32_t most = 1;
  };

  bool sees(std::string_view what) const { return starts_with(text_.substr(at_), what); }
  std::uint32_t size() const { return static_cast<std::uint32_t>(out_.steps.size()); }
  std::uint32_t add(Op op, std::uint32_t set = 0) {
    Step step;
    step.op = op;
    step.set = set;
    out_.steps.push_back(step);
    return size() - 1;
  }

  // Goes through a group from `from` on: where it ends, or, with `bar`, whether another alternative comes before that.
  std::size_t closing(std::size_t from, bool bar) const {
    int depth = 0;
    for (std::size_t k = from; k < text_.size(); ++k) {
      const char c = text_[k];
      if (c == '\\') {
        ++k;
      } else if (c == '[') {
        for (++k; text_[k] != ']'; ++k) {
          if (text_[k] == '\\') ++k;
        }
      } else if (c == '(') {
        ++depth;
      } else if (c == ')' && --depth <= (bar ? -1 : 0)) {
        return bar ? none : k;
      } else if (c == '|' && bar && depth == 0) {
        return k;
      }
    }
    return none;
  }

  void alternatives() {
    std::vector<std::uint32_t> exits;
    while (closing(at_, true) != none) {
      const std::uint32_t fork = add(Op::fork);
      sequence();
      exits.push_back(add(Op::jump));
      out_.steps[fork].to = size();
      ++at_;
    }
    sequence();
    for (const std::uint32_t n : exits) out_.steps[n].to = size();
  }

  void sequence() {
    while (at_ < text_.size() && text_[at_] != '|' && text_[at_] != ')') {
      if (text_[at_] == '(') {
        bracket();
      } else if (text_[at_] == '^') {
        add(Op::start);
        ++at_;
      } else if (text_[at_] == '$') {
        add(Op::stop);
        ++at_;
      } else if (sees("\\b")) {
        add(Op::edge);
        at_ += 2;
      } else {
        const std::uint32_t set = one_of();
        const Times times = how_often();
        const bool once = times.least == 1 && times.most == 1;
        const std::uint32_t n = add(once ? Op::one : Op::run, set);
        out_.steps[n].least = times.least;
        out_.steps[n].most = times.most;
      }
    }
  }

  void bracket() {
    const std::size_t open = at_;
    const std::size_t close = closing(open, false);
    if (sees("(?<")) {
      const std::uint32_t n = add(Op::before);
      out_.steps[n].negated = text_[open + 3] == '!';
      at_ += 4;
      if (sees("^|")) {
        out_.steps[n].or_start = true;
        at_ += 2;
      }
      const std::uint32_t set = one_of();
      out_.steps[n].set = set;
      at_ = close + 1;
      return;
    }
    if (sees("(?=") || sees("(?!")) {
      const std::uint32_t n = add(Op::ahead);
      out_.steps[n].negated = text_[open + 2] == '!';
      at_ += 3;
      alternatives();
      if (size() == n + 2 && out_.steps[n + 1].op == Op::one) {
        out_.steps[n].op = Op::after;
        out_.steps[n].set = out_.steps[n + 1].set;
        out_.steps.pop_back();
      } else {
        add(Op::done);
        out_.steps[n].to = size();
      }
      at_ = close + 1;
      return;
    }
    const bool keeps = !sees("(?:");
    const std::uint32_t number = keeps ? ++groups_ : 0;
    at_ = close + 1;
    const Times times = how_often();
    const std::size_t behind = at_;
    const auto inside = [&] {
      at_ = open + (keeps ? 1 : 3);
      if (keeps) add(Op::group, 2 * number);
      alternatives();
      if (keeps) add(Op::group, 2 * number + 1);
    };
    for (std::uint32_t n = 0; n < times.least; ++n) inside();
    if (times.most == no_limit) {
      const std::uint32_t fork = add(Op::fork);
      inside();
      const std::uint32_t back = add(Op::jump);
      out_.steps[back].to = fork;
      out_.steps[fork].to = size();
    } else {
      std::vector<std::uint32_t> forks;
      for (std::uint32_t n = times.least; n < times.most; ++n) {
        forks.push_back(add(Op::fork));
        inside();
      }
      for (const std::uint32_t n : forks) out_.steps[n].to = size();
    }
    at_ = behind;
  }

  Times how_often() {
    Times times;
    if (at_ >= text_.size()) return times;
    const char c = text_[at_];
    if (c == '?') times = {0, 1};
    if (c == '*') times = {0, no_limit};
    if (c == '+') times = {1, no_limit};
    if (c == '?' || c == '*' || c == '+') ++at_;
    if (c == '{') {
      ++at_;
      times.least = times.most = number();
      if (text_[at_] == ',') times.most = is_digit(byte_at(text_, ++at_)) ? number() : no_limit;
      ++at_;
    }
    return times;
  }

  std::uint32_t number() {
    std::uint32_t out = 0;
    for (; is_digit(byte_at(text_, at_)); ++at_) out = out * 10 + (byte_at(text_, at_) - std::uint32_t{'0'});
    return out;
  }

  // The character behind a backslash, or a whole set such as \d.
  CharSet escaped() {
    CharSet set;
    const char c = text_[++at_];
    ++at_;
    const auto hex = [this] {
      const unsigned char b = lower(byte_at(text_, at_++));
      return static_cast<unsigned>(is_digit(b) ? b - '0' : b - 'a' + 10);
    };
    switch (c) {
      case 'd': set.add('0', '9'); break;
      case 'w': set.add('0', '9'); set.add('A', 'Z'); set.add('a', 'z'); set.add('_'); break;
      case 's': set.add('\t', '\r'); set.add(' '); set.wide_blank = true; break;
      case 't': set.add('\t'); break;
      case 'r': set.add('\r'); break;
      case 'n': set.add('\n'); break;
      case 'x': {
        const unsigned high = hex();
        set.add(static_cast<unsigned char>(high * 16 + hex()));
        break;
      }
      default: set.add(static_cast<unsigned char>(c)); break;
    }
    return set;
  }

  // One character or one [set], with both cases when they do not count. Gives back the number of the set.
  std::uint32_t one_of() {
    CharSet set;
    if (text_[at_] == '\\') {
      set = escaped();
    } else if (text_[at_] != '[') {
      set.add(byte_at(text_, at_++));
    } else {
      ++at_;
      const bool inverted = text_[at_] == '^';
      if (inverted) ++at_;
      while (text_[at_] != ']') {
        if (text_[at_] == '\\') {
          set.add(escaped());
          continue;
        }
        const unsigned char from = byte_at(text_, at_++);
        if (text_[at_] == '-' && text_[at_ + 1] != ']') {
          set.add(from, byte_at(text_, at_ + 1));
          at_ += 2;
        } else {
          set.add(from);
        }
      }
      ++at_;
      if (any_case_) both_cases(set);
      if (inverted) set.invert();
      return keep(set);
    }
    if (any_case_) both_cases(set);
    return keep(set);
  }

  static void both_cases(CharSet& set) {
    for (unsigned char b = 'a'; b <= 'z'; ++b) {
      const unsigned char capital = static_cast<unsigned char>(b - 32);
      if (set.has(b)) set.add(capital);
      if (set.has(capital)) set.add(b);
    }
  }

  std::uint32_t keep(const CharSet& set) {
    for (std::size_t n = 0; n < out_.sets.size(); ++n) {
      const CharSet& other = out_.sets[n];
      if (other.ascii == set.ascii && other.wide_blank == set.wide_blank && other.wide_other == set.wide_other) {
        return static_cast<std::uint32_t>(n);
      }
    }
    out_.sets.push_back(set);
    return static_cast<std::uint32_t>(out_.sets.size() - 1);
  }

  Pattern& out_;
  std::string_view text_;
  bool any_case_;
  std::size_t at_ = 0;
  std::uint32_t groups_ = 0;
};

inline Pattern::Pattern(std::string_view text, bool any_case) { PatternReader(*this, text, any_case).read(); }

// Tries a pattern at one place. It can be used again and again, by one thread at a time.
class Matcher {
 public:
  std::size_t end = 0;                  // where the match ends
  std::array<std::size_t, 10> group{};  // start and end of the groups 1 to 4, from index 2 on
  // It looked behind the last character. When more text can come, the answer may change with it.
  bool touched = false;

  bool match(const Pattern& pattern, std::string_view text, std::size_t at) {
    touched = false;
    group.fill(none);
    choices_.clear();
    from_ = at;
    used_ = 0;
    if (++round_ == 0) {
      std::fill(seen_.begin(), seen_.end(), 0);
      round_ = 1;
    }
    return follow(pattern, text, 0, at, end);
  }

  // Whether the pattern fits anywhere in a short text.
  bool find(const Pattern& pattern, std::string_view text) {
    for (std::size_t at = 0; at <= text.size(); at += at < text.size() ? char_length(text, at) : 1) {
      if (match(pattern, text, at)) return true;
    }
    return false;
  }

 private:
  struct Choice {
    Op op = Op::fork;
    std::uint32_t step = 0;  // group: the index in `group`
    std::size_t at = 0;      // group: what was there before
    std::size_t least = 0;   // run: the shortest end that is allowed
  };

  bool follow(const Pattern& pattern, std::string_view text, std::uint32_t n, std::size_t at, std::size_t& stop) {
    const std::size_t floor = choices_.size();
    for (;;) {
      const Step& step = pattern.steps[n];
      bool fits = !step.once || first_time(n, at);
      if (fits) {
        switch (step.op) {
          case Op::one: {
            const std::size_t length = look(text, at) ? pattern.sets[step.set].fits(text, at) : 0;
            fits = length != 0;
            at += length;
            ++n;
            break;
          }
          case Op::run: {
            const CharSet& set = pattern.sets[step.set];
            std::size_t least = at;
            std::uint32_t count = 0;
            while (count < step.most && look(text, at)) {
              const std::size_t length = set.fits(text, at);
              if (length == 0) break;
              at += length;
              if (++count == step.least) least = at;
            }
            fits = count >= step.least;
            if (count > step.least) choices_.push_back({Op::run, n, at, least});
            ++n;
            break;
          }
          case Op::fork:
            choices_.push_back({Op::fork, step.to, at, 0});
            ++n;
            break;
          case Op::jump:
            n = step.to;
            break;
          case Op::group:
            choices_.push_back({Op::group, step.set, group[step.set], 0});
            group[step.set] = at;
            ++n;
            break;
          case Op::edge: {
            const bool left = at > 0 && is_word(byte_at(text, at - 1));
            const bool right = look(text, at) && is_word(byte_at(text, at));
            fits = left != right;
            ++n;
            break;
          }
          case Op::before: {
            const CharSet& set = pattern.sets[step.set];
            const bool there = at > 0 ? set.fits(text, char_before(text, at)) != 0 : step.or_start;
            fits = there != step.negated;
            ++n;
            break;
          }
          case Op::after:
            fits = (look(text, at) && pattern.sets[step.set].fits(text, at) != 0) != step.negated;
            ++n;
            break;
          case Op::start:
            fits = at == 0;
            ++n;
            break;
          case Op::stop:
            fits = !look(text, at);
            ++n;
            break;
          case Op::ahead: {
            std::size_t ignored = 0;
            const std::uint32_t next = step.to;
            fits = follow(pattern, text, n + 1, at, ignored) != step.negated;
            n = next;
            break;
          }
          case Op::done:
            choices_.resize(floor);
            stop = at;
            return true;
        }
      }
      if (!fits && !back(pattern, text, floor, n, at)) return false;
    }
  }

  // Goes back to the last choice that is left above `floor`.
  bool back(const Pattern& pattern, std::string_view text, std::size_t floor, std::uint32_t& n, std::size_t& at) {
    while (choices_.size() > floor) {
      Choice& last = choices_.back();
      if (last.op == Op::group) {
        group[last.step] = last.at;
        choices_.pop_back();
        continue;
      }
      if (last.op == Op::fork) {
        n = last.step;
        at = last.at;
        choices_.pop_back();
        return true;
      }
      // One character less, and on until the next step could fit.
      const Step& run = pattern.steps[last.step];
      bool found = false;
      while (!found && last.at > last.least) {
        last.at = char_before(text, last.at);
        found = run.then == Step::no_set || pattern.sets[run.then].fits(text, last.at) != 0;
      }
      n = last.step + 1;
      at = last.at;
      if (last.at == last.least) choices_.pop_back();
      if (found) return true;
    }
    return false;
  }

  bool look(std::string_view text, std::size_t at) noexcept {
    if (at < text.size()) return true;
    touched = true;
    return false;
  }

  // Notes the step and the place in a small table. False when it has been there before in this round.
  bool first_time(std::uint32_t n, std::size_t at) {
    if (used_ * 2 >= seen_.size()) grow();
    const std::uint64_t key = (std::uint64_t{round_} << 48) | (std::uint64_t{n} << 38) | (at - from_);
    for (std::size_t slot = place(key);; slot = (slot + 1) & (seen_.size() - 1)) {
      if (seen_[slot] == key) return false;
      if ((seen_[slot] >> 48) == round_) continue;
      seen_[slot] = key;
      ++used_;
      return true;
    }
  }

  std::size_t place(std::uint64_t key) const noexcept {
    return static_cast<std::size_t>((key * 0x9E3779B97F4A7C15ULL) >> 32) & (seen_.size() - 1);
  }

  void grow() {
    std::vector<std::uint64_t> old(seen_.empty() ? 256 : seen_.size() * 2, 0);
    old.swap(seen_);
    for (const std::uint64_t key : old) {
      if ((key >> 48) != round_) continue;
      std::size_t slot = place(key);
      while (seen_[slot] != 0) slot = (slot + 1) & (seen_.size() - 1);
      seen_[slot] = key;
    }
  }

  std::vector<Choice> choices_;
  std::vector<std::uint64_t> seen_;
  std::size_t used_ = 0;
  std::size_t from_ = 0;
  std::uint16_t round_ = 0;
};

// ---- The detectors.

enum class Kind : std::uint8_t {
  secret,    // a key or a password
  personal,  // personal data, unless it stands in something that is spared
  spared,    // a commit hash, a version and the like: no personal data in here
};

// What the code checks after a pattern has fitted.
enum class Check : std::uint8_t {
  nothing, sample, aws_sample, stripe_sample, twilio, setting, password_setting, password_flag, password_mysql,
  password_url, card, iban, routing, tax_number, npi, ssn, email, four_digits, wallet, login, phone, hardware, street, handle,
};

// A quick look around a trigger before the pattern is tried. It never refuses a place where the pattern could fit.
enum class Look : std::uint8_t { nothing, hardware, uuid, mail, login };

// What a run of digits has to look like for a detector that starts with digits.
enum Digits : unsigned {
  no_digits = 0,
  card_digits = 1,
  nine_digits = 2,
  ten_digits = 4,
  two_and_dash = 8,
  three_and_gap = 16,
  phone_digits = 32,
  up_to_three_and_dot = 64,
  up_to_four_and_dot = 128,
  house_number = 256,
  coin_digits = 512,
  country_digits = 1024,
};

struct RuleText {
  const char* category;
  Kind kind;
  const char* pattern;
  bool any_case;
  std::uint8_t group;    // the first group that can hold the value, 0 for the whole match
  Check check;
  const char* triggers;  // one of these, in small letters, stands in every match
  unsigned digits;       // or it starts with such digits
  Look look;
  std::uint8_t back;     // the match can begin so many characters in front of the trigger,
  const char* between;   // and these can stand there
};

// Parts that several patterns share stand in them as <name>. The made-up keys are those that documentation uses; they are in
// pieces here, so that no scanner takes this file for a leak.
inline constexpr std::string_view stripe_sample = "sk" "_test_" "4eC39HqLyjWDarjtT1zdp7dc";
inline constexpr std::string_view aws_sample = "AKIA" "IOSFODNN7EXAMPLE";
struct Part {
  std::string_view name;
  std::string_view text;
};
inline constexpr Part parts[] = {
    {"<octet>", R"~((?:25[0-5]|2[0-4]\d|1?\d?\d))~"},
    {"<password>", "(?:password|passwd|passphrase|pwd)"},
    {"<stripe-sample>", stripe_sample},
    {"<aws-sample>", aws_sample},
};

// Two patterns say {1,64} where the reference has no limit, so that every match comes to an end.
inline constexpr RuleText rule_texts[] = {
    // Spared. A commit hash that stands alone is found in code, see in_hash().
    {"", Kind::spared, R"~(\b[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b)~", true, 0,
     Check::nothing, "-", no_digits, Look::uuid, 8, "[0-9A-Fa-f]"},
    {"", Kind::spared, R"~(\bsha(?:256|384|512)-[A-Za-z0-9+/]{43,88}={0,2}\b)~", false, 0, Check::nothing,
     "sha256-|sha384-|sha512-", no_digits, Look::nothing, 0, ""},
    {"", Kind::spared, R"~(\b(?:index [0-9a-f]{7,64}\.\.[0-9a-f]{7,64}(?: \d{6})?|commit [0-9a-f]{40})\b)~", true, 0,
     Check::nothing, "index |commit ", no_digits, Look::nothing, 0, ""},
    {"", Kind::spared, R"~(@@ -\d{1,7}(?:,\d{1,7})? \+\d{1,7}(?:,\d{1,7})? @@)~", false, 0, Check::nothing, "@@ -",
     no_digits, Look::nothing, 0, ""},
    {"", Kind::spared, R"~((?<![.\d])(?:v|\^|~|@)?\d{1,4}\.\d{1,4}\.\d{1,4}(?:-[A-Za-z0-9.-]{1,32})?)~"
     R"~((?:\+[A-Za-z0-9.-]{1,32})?(?![.\d]))~",
     false, 0, Check::nothing, "", up_to_four_and_dot, Look::nothing, 1, "[v^~@]"},
    {"", Kind::spared,
     R"~(\b(?:127\.<octet>\.<octet>\.<octet>|0\.0\.0\.0|192\.0\.2\.<octet>|198\.51\.100\.<octet>|203\.0\.113\.<octet>)\b)~",
     false, 0, Check::nothing, "", up_to_three_and_dot, Look::nothing, 0, ""},
    {"", Kind::spared, R"~(\b(?:YOUR_API_KEY|YOUR_SECRET_KEY|sk-test-example-0000|<stripe-sample>|<aws-sample>)\b)~", false,
     0, Check::nothing, "your_api|your_sec|sk-test-|sk_test_|akiaiosf", no_digits, Look::nothing, 0, ""},

    // Keys and passwords. The end of a PEM_PRIVATE_KEY is found in code, see key_block().
    {"PEM_PRIVATE_KEY", Kind::secret, "-----BEGIN [A-Z0-9 ]{0,24}PRIVATE KEY-----", false, 0, Check::nothing,
     "-----begin ", no_digits, Look::nothing, 0, ""},
    {"ANTHROPIC_KEY", Kind::secret, R"~(\bsk-ant-(?:api\d{2}|admin\d{2}|oat\d{2}|sid\d{2})-[A-Za-z0-9_-]{24,160}\b)~", false,
     0, Check::nothing, "sk-ant-", no_digits, Look::nothing, 0, ""},
    {"OPENAI_KEY", Kind::secret, R"~(\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{24,200}\b|\bsk-[A-Za-z0-9]{40,64}\b)~", false,
     0, Check::sample, "sk-", no_digits, Look::nothing, 0, ""},
    {"GITHUB_PAT", Kind::secret, R"~(\b(?:gh[pousr]_[A-Za-z0-9]{30,80}|github_pat_[A-Za-z0-9_]{30,120})\b)~", false, 0,
     Check::nothing, "ghp_|gho_|ghu_|ghs_|ghr_|github_pat_", no_digits, Look::nothing, 0, ""},
    {"AWS_KEY", Kind::secret, R"~(\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b)~", false, 0, Check::aws_sample,
     "akia|asia|abia|acca", no_digits, Look::nothing, 0, ""},
    {"AWS_KEY", Kind::secret,
     R"~(["']?\b(?:aws_secret_access_key|aws_session_token|SecretAccessKey)\b["']?[ \t]{0,16}[:=][ \t]{0,16})~"
     R"~(["']?([A-Za-z0-9+/=_-]{24,})["']?)~",
     true, 1, Check::setting, "aws_secret_|aws_session_|secretaccess", no_digits, Look::nothing, 1, R"~(["'])~"},
    {"GCP_API_KEY", Kind::secret, R"~(\bAIza[0-9A-Za-z_-]{35}\b)~", false, 0, Check::nothing, "aiza", no_digits,
     Look::nothing, 0, ""},
    {"STRIPE_KEY", Kind::secret, R"~(\b(?:sk_live|rk_live|sk_test|rk_test|whsec)_[A-Za-z0-9]{16,120}\b)~", false, 0,
     Check::stripe_sample, "sk_live_|rk_live_|sk_test_|rk_test_|whsec_", no_digits, Look::nothing, 0, ""},
    {"SLACK_TOKEN", Kind::secret,
     R"~(\bxox[abprs]-[0-9A-Za-z-]{16,120}\b|https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{8,12}\/B[A-Z0-9]{8,12}\/)~"
     R"~([A-Za-z0-9]{20,40}\b)~",
     false, 0, Check::nothing, "xoxa-|xoxb-|xoxp-|xoxr-|xoxs-|hooks.slack.com", no_digits, Look::nothing, 8, "[htps:/]"},
    {"NPM_TOKEN", Kind::secret, R"~(\bnpm_[A-Za-z0-9]{30,60}\b)~", false, 0, Check::nothing, "npm_", no_digits,
     Look::nothing, 0, ""},
    {"SENDGRID_KEY", Kind::secret, R"~(\bSG\.[A-Za-z0-9_-]{16,40}\.[A-Za-z0-9_-]{30,64}\b)~", false, 0, Check::nothing,
     "sg.", no_digits, Look::nothing, 0, ""},
    {"HUGGINGFACE_TOKEN", Kind::secret, R"~(\bhf_[A-Za-z0-9]{24,64}\b)~", false, 0, Check::nothing, "hf_", no_digits,
     Look::nothing, 0, ""},
    {"DOCKER_PAT", Kind::secret, R"~(\bdckr_pat_[A-Za-z0-9_-]{24,64}\b)~", false, 0, Check::nothing, "dckr_pat_", no_digits,
     Look::nothing, 0, ""},
    {"DIGITALOCEAN_TOKEN", Kind::secret, R"~(\bdop_v1_[0-9a-f]{64}\b)~", false, 0, Check::nothing, "dop_v1_", no_digits,
     Look::nothing, 0, ""},
    {"TWILIO_KEY", Kind::secret, R"~(\bSK[0-9a-f]{32}\b)~", false, 0, Check::twilio,
     "sk0|sk1|sk2|sk3|sk4|sk5|sk6|sk7|sk8|sk9|ska|skb|skc|skd|ske|skf", no_digits, Look::nothing, 0, ""},
    {"DATABASE_URI", Kind::secret,
     R"~(\b(?:postgres(?:ql)?|mysql|mariadb|mongodb|rediss?|amqps?|https?)(?:\+[a-z0-9_]{1,20})?:\/\/[^\s:'"/@]{0,64}:)~"
     R"~([^\s'"/@]{8,128}@[^\s"'`<>]{1,200})~",
     true, 0, Check::login, "://", no_digits, Look::login, 31, "[A-Za-z0-9_+]"},
    {"JWT_BEARER", Kind::secret,
     R"~((?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{6,8192}\.eyJ[A-Za-z0-9_-]{6,16384}\.[A-Za-z0-9_-]{16,})~",
     false, 0, Check::nothing, "eyj", no_digits, Look::nothing, 0, ""},
    {"API_KEY", Kind::secret,
     R"~(\b(?:sk-or-v1-[A-Za-z0-9]{32,128}|glpat-[A-Za-z0-9_-]{20,80}|GOCSPX-[A-Za-z0-9_-]{20,80}|)~"
     R"~(xai-[A-Za-z0-9_-]{32,160}|gsk_[A-Za-z0-9]{32,120})\b)~",
     false, 0, Check::nothing, "sk-or-v1-|glpat-|gocspx-|xai-|gsk_", no_digits, Look::nothing, 0, ""},
    {"API_KEY", Kind::secret,
     R"~(\b(?:Bearer|Basic)[ \t]{1,8}([A-Za-z0-9._~+/-]{16,}={0,2})(?![A-Za-z0-9_~+/=-]))~", false, 1, Check::setting,
     "bearer |bearer\t|basic |basic\t", no_digits, Look::nothing, 0, ""},
    {"ENV_SECRET_ASSIGNMENT", Kind::secret,
     R"~(["']?\b[A-Za-z0-9_]{0,32}(?:API_KEY|apiKey|SECRET_KEY|secretKey|SECRET_ACCESS_KEY|SESSION_SECRET|WEBHOOK_SECRET|)~"
     R"~(PRIVATE_KEY|privateKey|ACCESS_TOKEN|accessToken|AUTH_TOKEN|authToken|JWT_SECRET|jwtSecret|SIGNING_SECRET|)~"
     R"~(CLIENT_SECRET|client_secret|AccountKey)\b["']?[ \t]{0,16}[:=][ \t]{0,16}["']?([^\s'"`,;]{12,})["']?)~",
     false, 1, Check::setting,
     "api_key|apikey|secret_key|secretkey|secret_access_key|session_secret|webhook_secret|private_key|privatekey|"
     "access_token|accesstoken|auth_token|authtoken|jwt_secret|jwtsecret|signing_secret|client_secret|accountkey",
     no_digits, Look::nothing, 33, R"~([A-Za-z0-9_"'])~"},
    {"PASSWORD", Kind::secret,
     R"~((?<![A-Za-z0-9_.?&-])["']?([A-Za-z0-9_][A-Za-z0-9_.-]{0,31}<password>|<password>)["']?[ \t]{0,16}(?::=|=|:))~"
     R"~([ \t]{0,16}(?:"([^"\r\n]{8,256})"|'([^'\r\n]{8,256})'|)~"
     R"~((?<!["'])([^ \t\r\n\x0b\x0c'"`,;]{8,256})(?![^ \t\r\n\x0b\x0c,;'"`])))~",
     true, 2, Check::password_setting, "password|passwd|passphrase|pwd", no_digits, Look::nothing, 33,
     R"~([A-Za-z0-9_."'-])~"},
    {"PASSWORD", Kind::secret,
     R"~((?<=^|[ \t\r\n'"(`])(?:--(?!no[-_.]|without[-_.]|skip[-_.]|disable[-_.]|enable[-_.]|prompt[-_.]|ask[-_.]))~"
     R"~((?:[A-Za-z0-9]{1,64}[-_.]){0,4}<password>(?:=|[ \t]{1,8})|-D[A-Za-z0-9_.-]{1,48}\.<password>=))~"
     R"~((?:"([^"\r\n]{8,256})"|'([^'\r\n]{8,256})'|)~"
     R"~((?<!["'])([^ \t\r\n\x0b\x0c'"`;|&<>-][^ \t\r\n\x0b\x0c'"`;|&<>]{7,255})(?![^ \t\r\n\x0b\x0c;|&<>'"`])))~",
     true, 1, Check::password_flag, "--|-d", no_digits, Look::nothing, 0, ""},
    {"PASSWORD", Kind::secret,
     R"~((?<=[ \t])-p(?:"([^"\r\n]{8,128})"|'([^'\r\n]{8,128})'|)~"
     R"~((?<!["'])([^ \t\r\n\x0b\x0c'"`;|&<>-][^ \t\r\n\x0b\x0c'"`;|&<>]{7,127})(?![^ \t\r\n\x0b\x0c;|&<>'"`])))~",
     false, 1, Check::password_mysql, "-p", no_digits, Look::nothing, 0, ""},
    {"PASSWORD", Kind::secret, R"~([?&]<password>=([^&# \t\r\n\x0b\x0c'"`<>]{8,256}))~", true, 1, Check::password_url,
     "?pass|?pwd=|&pass|&pwd=", no_digits, Look::nothing, 0, ""},

    // Personal data.
    {"CREDIT_CARD", Kind::personal, R"~((?<![.\dA-Za-z_-])(?:\d[ -]?){13,18}\d(?![.\dA-Za-z_-]))~", false, 0, Check::card,
     "", card_digits, Look::nothing, 0, ""},
    {"IBAN", Kind::personal, R"~(\b[A-Z]{2}\d{2}[A-Z0-9 ]{11,38})~", false, 0, Check::iban, "", country_digits,
     Look::nothing, 2, "[A-Z]"},
    {"ROUTING_NUMBER", Kind::personal, R"~((?<!\d)(\d{9})(?!\d))~", false, 0, Check::routing, "", nine_digits,
     Look::nothing, 0, ""},
    {"TIN_EIN", Kind::personal, R"~(\b(\d{2}-\d{7})\b)~", false, 0, Check::tax_number, "", two_and_dash, Look::nothing, 0,
     ""},
    {"NPI", Kind::personal, R"~((?<!\d)([12]\d{9})(?!\d))~", false, 0, Check::npi, "", ten_digits, Look::nothing, 0, ""},
    {"MRN", Kind::personal,
     R"~(\b(?:mrn|medical[ \t]{1,64}record(?:[ \t]{1,64}number|[ \t]{1,64}id)?|patient[ \t]{1,64}id)[ \t]{0,4}[:#-]?)~"
     R"~([ \t]{0,8}([A-Z]{0,3}\d{5,12})\b)~",
     true, 1, Check::nothing, "mrn|medical |medical\t|patient |patient\t", no_digits, Look::nothing, 0, ""},
    {"SSN", Kind::personal, R"~((?<![\dA-Za-z-])(?:\d{3}[-\s]\d{2}[-\s]\d{4}|\d{9})(?![\dA-Za-z-]))~", false, 0, Check::ssn,
     "", three_and_gap | nine_digits, Look::nothing, 0, ""},
    {"EMAIL", Kind::personal,
     R"~(\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,6}\.[A-Za-z]{2,16}\b)~", false, 0,
     Check::email, "@", no_digits, Look::mail, 64, "[A-Za-z0-9._%+-]"},
    {"PHONE", Kind::personal,
     R"~((?<!\d)(?:\+?1[-.\s]?)?(?:\([2-9]\d{2}\)|[2-9]\d{2})[-. \t][2-9]\d{2}[-. \t]\d{4}(?!\d))~", false, 0, Check::phone,
     "", phone_digits, Look::nothing, 1, "[+(]"},
    {"IP_ADDRESS", Kind::personal, R"~((?<![.\dA-Za-z])<octet>(?:\.<octet>){3}(?![.\dA-Za-z]))~", false, 0, Check::nothing,
     "", up_to_three_and_dot, Look::nothing, 0, ""},
    {"MAC_ADDRESS", Kind::personal, R"~(\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b)~", false, 0, Check::hardware, ":|-",
     no_digits, Look::hardware, 2, "[0-9A-Fa-f]"},
    {"DATE_OF_BIRTH", Kind::personal,
     R"~(\b(?:dob|date[ \t]{1,4}of[ \t]{1,4}birth|born(?:[ \t]{1,4}on)?)[ \t]{0,4}[:=-]?[ \t]{0,8})~"
     R"~((\d{4}-\d{2}-\d{2}|\d{1,2}\/\d{1,2}\/\d{2,4})\b)~",
     true, 1, Check::nothing, "dob|date |date\t|born", no_digits, Look::nothing, 0, ""},
    {"PASSPORT", Kind::personal,
     R"~(\bpassport(?:[ \t]{0,4}(?:no\.?|number|#|id))?[ \t]{0,4}[:=-]?[ \t]{0,8}([A-Z0-9]{6,12})\b)~", true, 1,
     Check::four_digits, "passport", no_digits, Look::nothing, 0, ""},
    {"DRIVERS_LICENSE", Kind::personal,
     R"~(\b(?:driver'?s?[ \t]{1,4}license|dl(?:[ \t]{0,4}#|[ \t]{0,4}no\.?)?)[ \t]{0,4}[:=-]?[ \t]{0,8})~"
     R"~(([A-Z0-9-]{6,16})\b)~",
     true, 1, Check::four_digits, "driver|dl", no_digits, Look::nothing, 0, ""},
    {"STREET_ADDRESS", Kind::personal,
     R"~(\b\d{1,6}[ \t]{1,4}(?:[A-Za-z0-9.]{1,20}[ \t]{1,4}){1,4}(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Drive|Dr|)~"
     R"~(Lane|Ln|Court|Ct|Way|Terrace|Ter|Circle|Cir|Trail|Trl)\.?)~"
     R"~((?:[ \t]{0,4},?[ \t]{0,4}(?:Apt|Suite|Ste|Unit|#)[ \t]{0,4}[A-Za-z0-9-]{1,10})?\b)~",
     false, 0, Check::street, "", house_number, Look::nothing, 0, ""},
    {"SOCIAL_HANDLE", Kind::personal,
     R"~(\b(?:https?:\/\/(?:www\.)?(?:x\.com|twitter\.com|instagram\.com|tiktok\.com|linkedin\.com\/in)\/)~"
     R"~([A-Za-z0-9_.-]{2,40}|u\/[A-Za-z0-9_-]{3,24})\b)~",
     false, 0, Check::handle, "x.com/|twitter.com|instagram.com|tiktok.com|linkedin.com|u/", no_digits, Look::nothing, 12,
     "[htpsw:/.]"},
    {"CRYPTO_ADDRESS", Kind::personal,
     R"~(\b(?:bc1[ac-hj-np-z02-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|0x[a-fA-F0-9]{40})\b)~", false, 0, Check::wallet,
     "bc1|0x", coin_digits, Look::nothing, 0, ""},
};

inline constexpr std::size_t rule_count = sizeof(rule_texts) / sizeof(rule_texts[0]);
static_assert(rule_count <= 64, "one bit for each rule");

inline constexpr std::string_view own_word = "CUSTOM_DENYLIST";

// Country codes with the length that an IBAN has there.
struct IbanLength {
  char country[3];
  std::uint8_t length;
};
inline constexpr IbanLength iban_lengths[] = {
    {"AL", 28}, {"AD", 24}, {"AT", 20}, {"AZ", 28}, {"BH", 22}, {"BY", 28}, {"BE", 16}, {"BA", 20}, {"BR", 29}, {"BG", 22},
    {"CR", 22}, {"HR", 21}, {"CY", 28}, {"CZ", 24}, {"DK", 18}, {"DO", 28}, {"TL", 23}, {"SV", 28}, {"EE", 20}, {"FO", 18},
    {"FI", 18}, {"FR", 27}, {"GE", 22}, {"DE", 22}, {"GI", 23}, {"GR", 27}, {"GL", 18}, {"GT", 28}, {"HU", 28}, {"IS", 26},
    {"IQ", 23}, {"IE", 22}, {"IL", 23}, {"IT", 27}, {"JO", 30}, {"KZ", 20}, {"XK", 20}, {"KW", 30}, {"LV", 21}, {"LB", 28},
    {"LI", 21}, {"LT", 20}, {"LU", 20}, {"MK", 19}, {"MT", 31}, {"MR", 27}, {"MU", 30}, {"MC", 27}, {"MD", 24}, {"ME", 22},
    {"NL", 18}, {"NO", 15}, {"PK", 24}, {"PS", 29}, {"PL", 28}, {"PT", 25}, {"QA", 29}, {"RO", 24}, {"LC", 32}, {"SM", 27},
    {"ST", 25}, {"SA", 24}, {"RS", 22}, {"SC", 31}, {"SK", 24}, {"SI", 19}, {"ES", 24}, {"SD", 18}, {"SE", 24}, {"CH", 21},
    {"TN", 24}, {"TR", 26}, {"UA", 29}, {"AE", 23}, {"GB", 22}, {"VA", 22}, {"VG", 24},
};

inline constexpr std::string_view placeholder_passwords[] = {
    "your_password", "your-password", "yourpassword", "your_passwd", "your-passwd", "your_passphrase", "your-passphrase",
    "example_password", "dummy_password", "sample_password", "change_me_placeholder", "replace_me", "replace-me",
    "current-password", "new-password", "one-time-code", "redacted", "password", "passphrase", "passwd", "secret", "string",
    "str", "int", "integer", "float", "number", "bool", "boolean", "bytes", "byte", "char", "varchar", "text", "json",
    "jsonb", "uuid", "object", "any", "unknown", "never", "void", "nil", "none", "null", "undefined", "true", "false",
    "optional", "required", "hidden", "masked", "encrypted", "hashed",
};

// ---- Everything that is made once: the patterns in steps, and the filter in front of them.

struct Rule {
  const RuleText* text = nullptr;
  Pattern pattern;
  CharSet between;
};

struct Library {
  std::vector<Rule> rules;

  // The filter: one table that goes through the text byte by byte and knows after each byte which triggers end there.
  // A state is the start of its row in `moves`. The highest bit says that a trigger ends.
  struct Trigger {
    std::size_t rule;
    std::size_t length;
  };
  static constexpr std::uint16_t found = 0x8000;
  std::array<std::uint8_t, 256> letters{};
  std::size_t width = 1;
  std::vector<std::uint16_t> moves;
  std::vector<std::vector<Trigger>> triggers;

  // For the checks behind a match. The names say what fits.
  Pattern pem_end{"-----END [A-Z0-9 ]{0,24}PRIVATE KEY-----"};
  Pattern placeholder;
  Pattern reference{
      R"~(^(?:process\.env|import\.meta\.env|os\.environ|os\.getenv|std::env|\$\{?[A-Za-z_]|<[A-Za-z_]|https?:\/\/|)~"
      R"~((?:await|return|typeof|new)(?=[\s(])))~",
      true};
  Pattern member_or_call{
      R"~(^(?:[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+(?=$|[ \t]*[;,)\]}])|[A-Za-z_$][A-Za-z0-9_$.:]*\())~"};
  Pattern code{
      R"~(^(?:process\.env|import\.meta\.env|os\.environ|os\.getenv|std::env|\$\{?[A-Za-z_]|<[A-Za-z_]|https?:\/\/|)~"
      R"~((?:await|return|typeof|new)(?=[\s(])|(?:null|undefined|true|false)(?=$|[\s,;)?:\]}])|)~"
      R"~([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+(?=$|[ \t]*[;,)\]}])|[A-Za-z_$][A-Za-z0-9_$.:]*\())~",
      true};
  Pattern path_of_names{"^[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)+"};
  Pattern fixed_word{R"~(^(?:null|undefined|true|false)(?=$|[\s,;)?:\]}]))~", true};
  Pattern camel_word{"^[a-z]+(?:[A-Z][a-z0-9]*)+$"};
  Pattern percent_name{"^%[A-Za-z0-9_]+%$"};
  Pattern camel_password{"^[a-z][A-Za-z0-9]{0,31}(?:Password|Passwd|Passphrase)$"};
  Pattern short_password{
      "^(?:db|database|mysql|postgres|pg|redis|mongo|smtp|ldap|bind|auth|user|admin|root|svc|api)[_.-]pwd$"};
  Pattern short_camel_password{
      "^(?:db|database|mysql|postgres|pg|redis|mongo|smtp|ldap|bind|auth|user|admin|root|svc|api)Pwd$"};
  Pattern setting_name{"^[A-Z][A-Z0-9_]*$"};
  Pattern example_mail{R"~(@(?:example\.(?:com|org|net)|localhost|test\.local)$)~", true};
  Pattern picture_name{R"~(@[1-4]x\.(?:png|jpg|jpeg|svg|webp|gif|avif|heic|ico|bmp|tiff?)$)~", true};
  Pattern filled_in_later{
      R"~([{}]|^(?:\$[A-Za-z_(]|<|%)|change[^\s]?me|^(?:(?:your|my|the|some|new|default|example|sample|test|dummy|database|db|)~"
      R"~(redis|postgres|postgresql|mysql|mariadb|mongo|rabbitmq|user|username|root|admin|app|password|passwd|passphrase|)~"
      R"~(pass|pwd|secret|token|key|auth|credentials?|placeholder|redacted|hidden|masked|value|string|goes|insert|enter|)~"
      R"~(replace|here|me|with)[_-]?)+$|^[*.x]+$)~",
      true};
  Pattern near_phone{
      R"~(\b(?:(?:tele|cell)?phones?|tel|call|calling|mobile|cell|fax|contact|sms|whatsapp)\b[^\n]{0,24}$|)~"
      R"~(\b(?:text|number)\b[ \t:#.]{0,3}$)~",
      true};
  Pattern often_no_street{"\\b(?:Drive|Dr|Way|Court|Ct|Terrace|Ter|Circle|Cir|Trail|Trl)\\b"};
  Pattern no_street{
      R"~([ \t][a-z]|^\d+[ \t]+[KMGTPkmgtp][Ii]?[Bb]\b|)~"
      R"~(\b(?:Google|Hard|USB|Flash|External|Shared|Network)[ \t]+Drive\b)~"};
  Pattern digits4{R"~(\d{4})~"};
  Pattern near_mysql{"(?:^|[^A-Za-z0-9_])(?:mysql|mysqldump|mysqladmin|mariadb)(?:$|[^A-Za-z0-9_])", true};
  Pattern near_twilio{R"~(\btwilio\b)~", true};
  Pattern near_bank{R"~(\b(?:routing|aba|rtn|wire|ach|bank)\b)~", true};
  Pattern near_tax{R"~(\b(?:ein|tin|tax\s*id|employer\s*id|fein)\b)~", true};
  Pattern near_provider{R"~(\b(?:npi|provider\s*(?:id|number|#))\b)~", true};
  Pattern near_ssn{R"~(\b(?:ssn|social[ \t]+security(?:[ \t]+number)?)\b[ \t:=#-]{0,12}$)~", true};
  Pattern near_wallet{R"~(\b(?:eth|ethereum|wallet|address|crypto|usdc|usdt)\b)~", true};

  Library() {
    placeholder = Pattern(whole(
        R"~(^(?:your[_-]?api[_-]?key|your[_-]?secret(?:[_-]?key)?|your[_-]?token|replace[_-]?me|sk-test-example-0000|)~"
        R"~(<stripe-sample>|<aws-sample>|process\.env\.[\w.]{1,64})$)~"), true);
    for (const RuleText& text : rule_texts) {
      Rule rule;
      rule.text = &text;
      rule.pattern = Pattern(whole(text.pattern), text.any_case);
      if (text.back > 0) rule.between = Pattern(text.between).sets.front();
      rules.push_back(std::move(rule));
    }
    build_filter();
  }

 private:
  // Puts the shared parts into a pattern.
  static std::string whole(std::string_view pattern) {
    std::string out(pattern);
    for (const Part& part : parts) {
      for (std::size_t at = out.find(part.name); at != std::string::npos; at = out.find(part.name, at)) {
        out.replace(at, part.name.size(), part.text);
      }
    }
    return out;
  }

  // The automaton of Aho and Corasick, over small letters. The first 9 characters of a trigger are enough for a filter.
  void build_filter() {
    std::vector<std::pair<std::string, std::size_t>> words;
    for (std::size_t n = 0; n < rules.size(); ++n) {
      std::string_view rest = rules[n].text->triggers;
      while (!rest.empty()) {
        const std::size_t bar = rest.find('|');
        words.emplace_back(std::string(rest.substr(0, (std::min)(bar, std::size_t{9}))), n);
        rest = bar == std::string_view::npos ? std::string_view() : rest.substr(bar + 1);
      }
    }
    for (const auto& word : words) {
      for (const char c : word.first) {
        std::uint8_t& letter = letters[static_cast<unsigned char>(c)];
        if (letter == 0) letter = static_cast<std::uint8_t>(width++);
      }
    }
    for (std::size_t b = 'A'; b <= 'Z'; ++b) letters[b] = letters[b + 32];

    std::vector<std::size_t> next(width, 0);  // one row for each state; 0 is the start, and also means "no way yet"
    triggers.emplace_back();
    for (const auto& word : words) {
      std::size_t state = 0;
      for (const char c : word.first) {
        const std::size_t way = state * width + letters[static_cast<unsigned char>(c)];
        if (next[way] == 0) {
          next[way] = triggers.size();
          triggers.emplace_back();
          next.resize(next.size() + width, 0);
        }
        state = next[way];
      }
      triggers[state].push_back({word.second, word.first.size()});
    }
    // Where to go on when a word breaks off: to the longest end of what was read that starts a word itself.
    std::vector<std::size_t> shorter(triggers.size(), 0);
    std::vector<std::size_t> order;
    for (std::size_t letter = 0; letter < width; ++letter) {
      if (next[letter] != 0) order.push_back(next[letter]);
    }
    for (std::size_t n = 0; n < order.size(); ++n) {
      const std::size_t state = order[n];
      const std::vector<Trigger>& more = triggers[shorter[state]];
      triggers[state].insert(triggers[state].end(), more.begin(), more.end());
      for (std::size_t letter = 0; letter < width; ++letter) {
        std::size_t& way = next[state * width + letter];
        const std::size_t other = next[shorter[state] * width + letter];
        if (way == 0) {
          way = other;
        } else {
          shorter[way] = other;
          order.push_back(way);
        }
      }
    }
    for (const std::size_t state : next) {
      moves.push_back(static_cast<std::uint16_t>((state * width) | (triggers[state].empty() ? 0U : found)));
    }
  }
};

// Made on first use. C++ makes sure that this happens once, also when several threads come at the same time. Nothing in it
// changes later.
inline const Library& library() {
  static const Library one;
  return one;
}

// ---- Options made ready for use.

struct OwnWord {
  std::string text;
  std::vector<char32_t> letters;   // folded
  std::vector<std::size_t> again;  // how much of the word still holds when the next letter does not fit
  bool open_ended = false;         // it ends in "-" or "_" and takes the rest of the name with it
};

struct Plan {
  bool enabled = true;
  std::uint64_t active = 0;  // one bit for each rule
  std::string style;
  std::vector<std::string> allowed;  // sorted
  std::vector<OwnWord> words;

  explicit Plan(const ScanOptions& options) : enabled(options.enabled), style(options.style), allowed(options.allowlist) {
    std::sort(allowed.begin(), allowed.end());
    const auto wanted = [&](std::string_view category) {
      if (!options.categories) return true;
      return contains(*options.categories, category) ||
             (category == "PASSWORD" && contains(*options.categories, "ENV_SECRET_ASSIGNMENT"));
    };
    bool any_personal = false;
    for (std::size_t n = 0; n < rule_count; ++n) {
      const RuleText& rule = rule_texts[n];
      if (rule.kind == Kind::spared || (rule.kind == Kind::personal && options.only_secrets)) continue;
      if (!wanted(rule.category)) continue;
      active |= std::uint64_t{1} << n;
      any_personal = any_personal || rule.kind == Kind::personal;
    }
    // What is spared only matters for personal data.
    spares = options.code_diff_immunity && any_personal;
    for (std::size_t n = 0; n < rule_count; ++n) {
      if (spares && rule_texts[n].kind == Kind::spared) active |= std::uint64_t{1} << n;
    }
    for (const std::string& text : options.denylist) {
      if (!text.empty()) words.push_back(own(text));
    }
  }

  bool allows(std::string_view text) const {
    return !allowed.empty() && std::binary_search(allowed.begin(), allowed.end(), text, std::less<>());
  }

  bool spares = false;

 private:
  static OwnWord own(const std::string& text) {
    OwnWord word;
    word.text = text;
    word.open_ended = text.back() == '-' || text.back() == '_';
    for (std::size_t at = 0; at < text.size();) {
      const std::size_t length = char_length(text, at);
      word.letters.push_back(fold(code_point(text, at, length)));
      at += length;
    }
    word.again.assign(word.letters.size(), 0);
    for (std::size_t n = 1, held = 0; n < word.letters.size(); ++n) {
      while (held > 0 && word.letters[n] != word.letters[held]) held = word.again[held - 1];
      if (word.letters[n] == word.letters[held]) ++held;
      word.again[n] = held;
    }
    return word;
  }
};

// ---- Finding.

struct Span {
  std::size_t start = 0;
  std::size_t end = 0;
};

struct Hit {
  std::size_t start = 0;
  std::size_t end = 0;
  std::size_t rule = 0;    // rule_count and up: a word of the denylist
  std::size_t weight = 0;  // the length, counted as JavaScript counts it. The longer one of two hits wins
  Span match;              // all that the pattern took, also the name in front of a value

  bool secret() const noexcept { return rule >= rule_count || rule_texts[rule].kind == Kind::secret; }
  std::string_view category() const noexcept {
    return rule >= rule_count ? own_word : std::string_view(rule_texts[rule].category);
  }
};

// The length of a text in UTF-16, which is what JavaScript counts.
inline std::size_t weigh(std::string_view text) noexcept {
  std::size_t out = 0;
  for (const char c : text) {
    const unsigned char b = static_cast<unsigned char>(c);
    out += (b & 0xC0) != 0x80 ? 1U : 0U;
    out += b >= 0xF0 ? 1U : 0U;
  }
  return out;
}

inline constexpr std::size_t rule_named(std::string_view category) noexcept {
  for (std::size_t n = 0; n < rule_count; ++n) {
    if (rule_texts[n].category == category) return n;
  }
  return rule_count;
}

// Finds everything in one text, or in the part of it from `from` on. What stands in front of that is only looked back at.
class Scanner {
 public:
  std::vector<Hit> hits;
  // What is no hit, but must not be cut in two either: a text that is allowed, what is spared, and a number that is no card.
  std::vector<Span> whole;

  // When more text can come (`last` is false), this is the first place where it could change what is found.
  std::size_t undecided = none;
  // Starts of what is still going on at the end of the text and has no limit of its own, or `none`.
  std::size_t open_block = none;
  std::size_t pending_jwt = none;
  std::size_t token_room = 0;
  std::size_t open_jwt = none;
  Hit open_value;  // the part after Bearer, Basic or a setting name
  bool valid_value = false;
  bool open_setting = false;  // it stands behind a name such as API_KEY=, and so it goes on to a blank or a quote
  // Where a key of a known kind may begin that is not all here yet. Each of them has an upper limit, so none stays for ever.
  std::vector<std::size_t> started;
  std::size_t open_word = none;
  std::size_t open_word_rule = 0;

  // Looks at `text` from `from` on, and for a JWT from `first_jwt` on.
  void scan(const Plan& plan, std::string_view text, std::size_t from, bool last, std::size_t first_jwt = 0) {
    plan_ = &plan;
    text_ = text;
    from_ = from;
    last_ = last;
    hits.clear();
    whole.clear();
    started.clear();
    spared_.clear();
    later_.clear();
    tried_.fill(from);
    tried_[jwt_] = (std::max)(from, first_jwt);
    no_card_ = 0;
    undecided = open_block = pending_jwt = open_jwt = open_word = none;
    open_value.start = none;
    valid_value = open_setting = false;
    token_room = 0;
    if (!plan.enabled || from >= text.size()) return;
    second_ = false;
    go_through();
    if (!later_.empty()) {
      join(spared_);
      second_ = true;
      for (const Trigger& t : later_) trigger(t.rule, t.at);
    }
    whole.insert(whole.end(), spared_.begin(), spared_.end());
    for (std::size_t n = 0; n < plan.words.size(); ++n) own_words(plan.words[n], rule_count + n);
  }

  // Without the filter: tries every pattern at every place. Slow. The tests use it to show that the filter leaves nothing out.
  void scan_everywhere(const Plan& plan, std::string_view text) {
    scan(plan, std::string_view(), 0, true);
    text_ = text;
    if (!plan.enabled) return;
    for (const bool second : {false, true}) {
      second_ = second;
      everywhere_ = true;
      for (std::size_t rule = 0; rule < rule_count; ++rule) {
        const bool personal = rule_texts[rule].kind == Kind::personal;
        for (std::size_t at = 0; personal == second && at < text.size(); at += char_length(text, at)) trigger(rule, at);
      }
      everywhere_ = false;
      if (!second) join(spared_);
    }
    for (std::size_t n = 0; n < plan.words.size(); ++n) own_words(plan.words[n], rule_count + n);
  }

 private:
  struct Trigger {
    std::size_t rule = 0;
    std::size_t at = 0;
  };

  unsigned char peek(std::size_t at) const noexcept { return at < text_.size() ? byte_at(text_, at) : 0; }

  void go_through() {
    const Library& lib = library();
    const std::uint16_t* const moves = lib.moves.data();
    const std::uint8_t* const letters = lib.letters.data();
    const char* const text = text_.data();
    const std::size_t size = text_.size();
    std::size_t state = 0;
    bool in_digits = from_ > 0 && is_digit(byte_at(text_, from_ - 1));
    for (std::size_t at = from_; at < size; ++at) {
      const unsigned char b = static_cast<unsigned char>(text[at]);
      state = moves[(state & 0x7FFFU) + letters[b]];
      if ((state & Library::found) != 0) {
        for (const Library::Trigger& t : lib.triggers[(state & 0x7FFFU) / lib.width]) trigger(t.rule, at + 1 - t.length);
      }
      const bool digit = is_digit(b);
      if (digit && !in_digits) digits(at);
      in_digits = digit;
    }
  }

  // A run of digits starts at `at`. Looks at what it could be, and tries the patterns that start so.
  void digits(std::size_t at) {
    std::size_t end = at;
    while (end < text_.size() && is_digit(byte_at(text_, end))) ++end;
    if (end == text_.size() && !last_) return;  // it is part of what is held back, and comes again with the next piece
    const std::size_t count = end - at;
    const unsigned char next = peek(end);
    const bool gap = is_ascii_blank(next) || next >= 0x80;
    const unsigned char first = byte_at(text_, at);
    unsigned seen = 0;
    if (count <= 19 && enough_for_a_card(at)) seen |= card_digits;
    if (count == 9) seen |= nine_digits;
    if (count == 10 && (first == '1' || first == '2')) seen |= ten_digits;
    if (count == 2 && next == '-') seen |= two_and_dash;
    if (count == 3 && (next == '-' || gap)) seen |= three_and_gap;
    if ((count == 3 && first >= '2') || (first == '1' && (count == 1 || count == 4))) {
      if (next == '-' || next == '.' || next == ')' || next == '(' || gap) seen |= phone_digits;
    }
    if (count <= 3 && next == '.') seen |= up_to_three_and_dot;
    if (count <= 4 && next == '.') seen |= up_to_four_and_dot;
    if (count <= 6 && (next == ' ' || next == '\t') && street_ahead(end)) seen |= house_number;
    const bool edge = at == 0 || !is_word(byte_at(text_, at - 1));
    if (edge && (first == '1' || first == '3') && is_letter_or_digit(peek(at + 12)) && is_letter_or_digit(peek(at + 25))) {
      seen |= coin_digits;
    }
    if (count >= 2 && at >= 2 && is_capital(at - 1) && is_capital(at - 2)) seen |= country_digits;
    if (seen == 0) return;
    for (std::size_t rule = 0; rule < rule_count; ++rule) {
      if ((rule_texts[rule].digits & seen) != 0) trigger(rule, at);
    }
  }

  static bool is_letter_or_digit(unsigned char b) noexcept { return is_letter(b) || is_digit(b); }
  bool is_capital(std::size_t at) const noexcept { return text_[at] >= 'A' && text_[at] <= 'Z'; }

  // 14 digits or more, with at most one blank or dash between two of them.
  bool enough_for_a_card(std::size_t at) const noexcept {
    for (std::size_t count = 0; count < 14; ++count) {
      if (!is_digit(peek(at)) && (peek(at) == ' ' || peek(at) == '-')) ++at;
      if (!is_digit(peek(at))) return false;
      ++at;
    }
    return true;
  }

  // Behind a number: does one of the next words start like "Street", "Ave" or "Road"?
  bool street_ahead(std::size_t at) const noexcept {
    for (int word = 0; word < 5; ++word) {
      std::size_t length = 0;
      for (; peek(at) == ' ' || peek(at) == '\t'; ++at) ++length;
      if (at == text_.size()) return !last_;
      if (length == 0 || length > 4) return false;
      if (word > 0 && std::string_view("SARBDLCWT").find(text_[at]) != std::string_view::npos) return true;
      for (length = 0; is_letter_or_digit(peek(at)) || peek(at) == '.'; ++at) ++length;
      if (at == text_.size()) return !last_;
      if (length == 0 || length > 20) return false;
    }
    return false;
  }

  bool worth_a_try(Look look, std::size_t at) const noexcept {
    switch (look) {
      case Look::nothing: return true;
      case Look::hardware: {  // 00:1A:2B...
        const unsigned char b = peek(at + 3);
        return at + 3 >= text_.size() || b == ':' || b == '-';
      }
      case Look::uuid: return at + 5 >= text_.size() || peek(at + 5) == '-';
      case Look::mail: {  // a name in front of the @, and a dot behind the first part of the address
        if (at == from_ || !(is_word(byte_at(text_, at - 1)) || peek(at - 1) == '.' || peek(at - 1) == '%' ||
                             peek(at - 1) == '+' || peek(at - 1) == '-')) {
          return false;
        }
        const std::size_t start = ++at;
        while (at - start < 63 && (is_letter_or_digit(peek(at)) || peek(at) == '-')) ++at;
        return at == text_.size() || (at > start && peek(at) == '.');
      }
      case Look::login:  // a colon behind the name, before the address goes on with a slash
        for (std::size_t n = at + 3; n < text_.size() && n < at + 3 + 64 * 4 + 1; ++n) {
          const unsigned char b = byte_at(text_, n);
          if (b == ':') return true;
          if (is_ascii_blank(b) || b == '\'' || b == '"' || b == '/' || b == '@') return false;
        }
        return true;
    }
    return true;
  }

  // A trigger of a rule stands at `at`: tries the pattern at each place where a match with it could begin.
  void trigger(std::size_t index, std::size_t at) {
    if (((plan_->active >> index) & 1) == 0 || tried_[index] > at) return;
    if (index == card_ && at < no_card_) return;
    const Rule& rule = library().rules[index];
    if (!everywhere_ && !worth_a_try(rule.text->look, at)) return;
    if (rule.text->kind == Kind::personal && !second_) {
      later_.push_back({index, at});
      return;
    }
    std::size_t start = at;
    for (std::size_t n = rule.text->back; n > 0 && start > tried_[index]; --n) {
      if (!rule.between.has(byte_at(text_, start - 1))) break;
      --start;
    }
    std::size_t& tried = tried_[index];
    for (tried = (std::max)(tried, start); tried <= at;) {
      const std::size_t here = tried;
      const bool fits = matcher_.match(rule.pattern, text_, here);
      if (matcher_.touched && !last_) {
        if (index == jwt_) {
          if (fits) {
            open_jwt = here;
          } else {
            hold_jwt(here);
          }
        } else if (fits && rule.text->check == Check::setting && matcher_.group[3] == text_.size()) {
          const std::size_t value = matcher_.group[2];
          const std::string_view token = text_.substr(value);
          if (value < open_value.start && !plan_->allows(token) && !plan_->allows(text_.substr(here))) {
            open_value = {value, text_.size(), index, weigh(token), {here, text_.size()}};
            valid_value = holds(Check::setting, token, value, here, false);
            open_setting = false;
          }
          if (value == open_value.start && index == rule_named("ENV_SECRET_ASSIGNMENT")) open_setting = true;
        }
        if (rule.text->kind == Kind::secret && rule.text->group == 0 && index != jwt_) started.push_back(here);
        undecided = (std::min)(undecided, here);
        tried = none;
      } else if (!fits || !take(index, rule, here)) {
        ++tried;
      }
    }
  }

  // The pattern of this rule fits at `start`. Notes the hit and where to go on, or says that it is none.
  bool take(std::size_t index, const Rule& rule, std::size_t start) {
    std::size_t& tried = tried_[index];
    Span value{start, matcher_.end};
    if (rule.text->kind == Kind::spared) {
      spared_.push_back(value);
      tried = value.end;
      return true;
    }
    if (index == block_) return key_block(start, value.end);
    std::size_t way = 0;  // which of several groups holds the value
    if (rule.text->group > 0) {
      const auto place = [&] { return 2U * (rule.text->group + way); };
      while (matcher_.group[place() + 1] == none) ++way;
      value = {matcher_.group[place()], matcher_.group[place() + 1]};
    }
    const std::string_view match = text_.substr(start, matcher_.end - start);
    std::size_t end = matcher_.end;
    if (rule.text->check == Check::iban) {
      value.end = end = iban_end(start);
      if (end == none) return false;
    }
    const std::string_view text = text_.substr(value.start, value.end - value.start);
    if (plan_->allows(text) || plan_->allows(match)) {
      whole.push_back({start, end});
      tried = end;
      return true;
    }
    if ((rule.text->kind == Kind::personal && is_spared(value)) ||
        !holds(rule.text->check, text, value.start, start, way < 2)) {
      if (index == card_) cards_beside_numbers(start, end);
      const Check check = rule.text->check;
      if (check != Check::phone && check != Check::hardware && check != Check::street) return false;
      tried = end;  // what starts in the middle of a time or of three numbers is no address and no phone number either
      return true;
    }
    hits.push_back({value.start, value.end, index, weigh(text), {start, end}});
    tried = end;
    return true;
  }

  // A private key: from its first line to its last one, or to the end of the text when the last one is missing.
  bool key_block(std::size_t start, std::size_t inside) {
    std::size_t end = text_.size();
    bool closed = false;
    for (std::size_t at = text_.find("-----END ", inside); at != std::string_view::npos && !closed;) {
      closed = side_.match(library().pem_end, text_, at);
      if (closed && at == inside) return false;  // nothing between the two lines
      if (closed) end = side_.end;
      at = text_.find("-----END ", at + 1);
    }
    if (!closed && !last_) {
      undecided = (std::min)(undecided, start);
      open_block = (std::min)(open_block, start);
      tried_[block_] = none;
      return true;
    }
    const std::string_view text = text_.substr(start, end - start);
    if (plan_->allows(text)) {
      whole.push_back({start, end});
    } else {
      hits.push_back({start, end, block_, weigh(text), {start, end}});
    }
    tried_[block_] = end;
    return true;
  }

  // The pattern reached the end before it found a complete signature.
  // More letters of the first or second part cannot settle the question yet.
  void hold_jwt(std::size_t at) {
    pending_jwt = at;
    const std::size_t dot = name_end(text_, at);
    if (dot == text_.size() && dot - at <= 8195) {
      token_room = 8195 - (dot - at);
    } else if (text_.substr(dot, 4) == ".eyJ" && name_end(text_, dot + 1) == text_.size()) {
      const std::size_t length = text_.size() - dot - 4;
      if (length <= 16384) token_room = 16384 - length;
    }
  }

  // Where the name ends in which `at` stands.
  static std::size_t name_end(std::string_view text, std::size_t at) noexcept {
    while (at < text.size() && (is_word(byte_at(text, at)) || text[at] == '-')) ++at;
    return at;
  }

  void own_words(const OwnWord& word, std::size_t rule) {
    std::size_t held = 0;  // so many letters of the word stand in front of `at`
    for (std::size_t at = from_; at < text_.size();) {
      const std::size_t length = char_length(text_, at);
      const char32_t letter = fold(code_point(text_, at, length));
      while (held > 0 && word.letters[held] != letter) held = word.again[held - 1];
      if (word.letters[held] == letter) ++held;
      at += length;
      if (held < word.letters.size()) continue;
      held = 0;
      const std::size_t start = steps_left(text_, at, word.letters.size());
      if (word.open_ended) {
        at = name_end(text_, at);
        if (at == text_.size() && !last_) {
          undecided = (std::min)(undecided, start);
          if (start < open_word) {
            open_word = start;
            open_word_rule = rule;
          }
          return;
        }
      }
      const std::string_view text = text_.substr(start, at - start);
      if (plan_->allows(text) || plan_->allows(word.text)) {
        whole.push_back({start, at});
      } else {
        hits.push_back({start, at, rule, weigh(text), {start, at}});
      }
    }
  }

  // The pattern takes as many digits as it can get, and then the reference goes on behind them. So it misses a card with its
  // date behind it, "4111 1111 1111 1111 12/28", or with a number in front of it. Trying every place would take lists such as
  // "1 2 3 4 5" for cards, because one in ten of all long numbers has the right check digit. So this looks once more for a card,
  // but only for one that is written as cards are.
  void cards_beside_numbers(std::size_t start, std::size_t end) {
    whole.push_back({start, end});
    no_card_ = end;
    for (std::size_t at = start; at < end; ++at) {
      const std::size_t stop = at > start && is_digit(byte_at(text_, at - 1)) ? none : card_end(at);
      if (stop == none) continue;
      const std::string_view card = text_.substr(at, stop - at);
      if (plan_->allows(card) || is_spared({at, stop}) || !luhn(only_digits(card))) continue;
      hits.push_back({at, stop, card_, weigh(card), {at, stop}});
      no_card_ = (std::max)(no_card_, stop);
      at = stop - 1;
    }
  }

  // Where a card ends that starts here with 3 to 6 and comes in groups of 4 4 4 4, 4 6 5 or 4 6 4 digits, or as one number. With a
  // fifth number of four digits beside it, 4 4 4 4 is part of a list.
  std::size_t card_end(std::size_t at) const noexcept {
    if (peek(at) < '3' || peek(at) > '6') return none;
    const bool in_list = at >= 5 && count_digits(at - 5) == 4 && (at == 5 || !is_digit(byte_at(text_, at - 6)));
    std::array<std::size_t, 4> group{};
    for (std::size_t n = 0; n < group.size(); ++n, ++at) {
      group[n] = count_digits(at);
      at += group[n];
      const unsigned char next = peek(at);
      const bool fours = n == 3 && group == std::array<std::size_t, 4>{{4, 4, 4, 4}};
      const bool complete = n == 0 ? group[0] >= 14 && group[0] <= 16
                                   : n == 2 && group[0] == 4 && group[1] == 6 && (group[2] == 4 || group[2] == 5);
      if (fours && (in_list || (next == ' ' && count_digits(at + 1) == 4))) return none;
      if (fours || complete) return is_word(next) || next == '.' || next == '-' ? none : at;
      if (next != ' ' && next != '-') return none;
    }
    return none;
  }

  std::size_t count_digits(std::size_t at) const noexcept {
    std::size_t count = 0;
    while (is_digit(peek(at + count))) ++count;
    return count;
  }

  // Sorts spans and puts those together that touch.
  static void join(std::vector<Span>& spans) {
    std::sort(spans.begin(), spans.end(), [](const Span& a, const Span& b) { return a.start < b.start; });
    std::size_t kept = 0;
    for (const Span& span : spans) {
      if (kept > 0 && span.start <= spans[kept - 1].end) {
        spans[kept - 1].end = (std::max)(spans[kept - 1].end, span.end);
      } else {
        spans[kept++] = span;
      }
    }
    spans.resize(kept);
  }

  bool is_spared(const Span& value) const {
    if (!plan_->spares) return false;
    const auto after = std::lower_bound(spared_.begin(), spared_.end(), value.end,
                                        [](const Span& span, std::size_t end) { return span.start < end; });
    if (after != spared_.begin() && std::prev(after)->end > value.start) return true;
    return in_hash(value.start);
  }

  // A word of 40 or 64 digits and letters from a to f: a commit, or a checksum.
  bool in_hash(std::size_t at) const noexcept {
    const auto part = [](unsigned char b) { return is_digit(b) || (b >= 'a' && b <= 'f'); };
    std::size_t start = at;
    while (start > 0 && at - start <= 64 && part(byte_at(text_, start - 1))) --start;
    std::size_t end = at;
    while (end < text_.size() && end - at <= 64 && part(byte_at(text_, end))) ++end;
    if (end == at || (end - start != 40 && end - start != 64)) return false;
    const unsigned char left = start > 0 ? byte_at(text_, start - 1) : 0;
    const unsigned char right = peek(end);
    return !is_word(left) && left != '=' && left != '-' && !is_word(right) && right != '=' && right != '@' &&
           right != '.' && right != '-';
  }

  // ---- What a value has to be beside its form.

  bool holds(Check check, std::string_view value, std::size_t at, std::size_t match_at, bool quoted) {
    const Library& lib = library();
    switch (check) {
      case Check::nothing:
      case Check::iban: return true;
      case Check::sample: return !side_.match(lib.placeholder, value, 0);
      case Check::aws_sample: return value != aws_sample;
      case Check::stripe_sample: return value != stripe_sample;
      case Check::twilio: return close_by(lib.near_twilio, at, 48, 48);
      case Check::setting: return !side_.match(lib.placeholder, value, 0) && !side_.match(lib.code, value, 0);
      case Check::password_setting: {
        const std::string_view name = text_.substr(matcher_.group[2], matcher_.group[3] - matcher_.group[2]);
        bool short_name = false;
        return names_password(name, short_name) &&
               is_password(value, quoted, short_name, side_.match(lib.setting_name, name, 0));
      }
      case Check::password_flag: return is_password(value, quoted, false, false);
      case Check::password_mysql: return close_by(lib.near_mysql, match_at, 64, 0) && is_password(value, quoted, false, false);
      case Check::password_url: return count_chars(value) <= 128 && is_password(value, false, false, false);
      case Check::card: return luhn(only_digits(value));
      case Check::routing: return close_by(lib.near_bank, at, 36, 0) && routing(value);
      case Check::tax_number: return tax_office(value) && close_by(lib.near_tax, at, 48, 0);
      case Check::npi: return close_by(lib.near_provider, at, 32, 0) && luhn("80840" + std::string(value));
      case Check::ssn: return social_security(value, at);
      case Check::email:
        if (side_.find(lib.example_mail, value) || side_.find(lib.picture_name, value)) return false;
        if (!starts_with(to_lower(value.substr(0, 4)), "git@")) return true;  // git@host:path and ssh://git@host/path
        return peek(at + value.size()) != ':' &&
               !(peek(at + value.size()) == '/' && at >= 6 && to_lower(text_.substr(at - 6, 6)) == "ssh://");
      case Check::four_digits: return side_.find(lib.digits4, value);
      case Check::wallet: return !starts_with(value, "0x") || close_by(lib.near_wallet, at, 48, 48);
      case Check::login: return is_login(value);
      case Check::phone: return !is_three_groups(value) || close_by(lib.near_phone, at, 40, 0);
      case Check::hardware: return !behind_a_year(at);
      case Check::street: return !side_.find(lib.often_no_street, value) || !side_.find(lib.no_street, value);
      case Check::handle: return value.front() != 'u' || !behind_a_folder(at);
    }
    return true;
  }

  // An address without a user, with a driver in front or with a host as short as db is mostly written with a value that is
  // filled in later, or with the default of a database on the same machine: redis://:${REDIS_PASSWORD}@redis.
  bool is_login(std::string_view value) {
    const std::size_t scheme = value.find("://");
    const std::size_t driver = value.substr(0, scheme).find('+');
    const bool is_plain = driver == std::string_view::npos || to_lower(value.substr(driver, scheme - driver)) == "+srv";
    const std::size_t user = scheme + 3;
    const std::size_t colon = value.find(':', user);
    const std::size_t host = value.find('@', colon) + 1;
    if (colon > user && is_plain && count_chars(value.substr(host)) > 2) return true;
    const std::string_view password = value.substr(colon + 1, host - colon - 2);
    return value.substr(user, colon - user) != password && !side_.find(library().filled_in_later, password);
  }

  // 256 512 1024: three numbers, or a phone number when a word such as "call" stands in front.
  static bool is_three_groups(std::string_view value) {
    const auto gap = [&](std::size_t n) { return value[n] == ' ' || value[n] == '\t'; };
    return value.size() == 12 && gap(3) && gap(7);
  }

  // 2026-12-31-23-59-59-01 is a time.
  bool behind_a_year(std::size_t at) const noexcept {
    if (at < 5 || text_[at - 1] != '-' || !is_digit(byte_at(text_, at - 2)) || !is_digit(byte_at(text_, at - 3))) return false;
    const std::string_view century = text_.substr(at - 5, 2);
    return (century == "19" || century == "20") && (at == 5 || !is_digit(byte_at(text_, at - 6)));
  }

  // src/u/name is a folder, reddit.com/u/name a person.
  bool behind_a_folder(std::size_t at) const noexcept {
    if (at < 2 || text_[at - 1] != '/') return false;
    const unsigned char before = byte_at(text_, at - 2);
    return (is_word(before) || before == '.' || before == '-') && !ends_with(text_.substr(0, at), "reddit.com/");
  }

  // Whether one of some words stands close by.
  bool close_by(const Pattern& words, std::size_t at, std::size_t left, std::size_t right) {
    const std::size_t start = steps_left(text_, at, left);
    return side_.find(words, text_.substr(start, steps_right(text_, at, right) - start));
  }

  // Whether a name such as "db_password" or "adminPwd" is one for a password.
  bool names_password(std::string_view name, bool& short_name) {
    const Library& lib = library();
    if (name == "PWD" || name == "OLDPWD") return false;
    const std::string lowered = to_lower(name);
    for (const std::string_view word : {"password", "passwd", "passphrase"}) {
      if (!ends_with(lowered, word)) continue;
      const std::size_t at = lowered.size() - word.size();
      if (at == 0 || lowered[at - 1] == '_' || lowered[at - 1] == '-' || lowered[at - 1] == '.') return true;
    }
    if (side_.match(lib.camel_password, name, 0)) return true;
    short_name = name == "pwd" || name == "Pwd" || side_.match(lib.short_password, lowered, 0) ||
                 side_.match(lib.short_camel_password, name, 0);
    return short_name;
  }

  // Leaves out placeholders, masks, references to a secret that stands elsewhere, and code. `short_name`: the name says only
  // "pwd", which is also the word for a folder. `setting`: the name is in capitals, as in DB_PASSWORD.
  bool is_password(std::string_view value, bool quoted, bool short_name, bool setting) {
    const Library& lib = library();
    const std::size_t length = count_chars(value);
    if (length < 8 || length > 256) return false;
    const char first = value.front();
    const char last = value.back();
    if (!quoted && (first == '=' || first == '>' || first == ':')) return false;
    if (side_.match(lib.placeholder, value, 0)) return false;
    const std::string lowered = to_lower(value);
    if (std::find(std::begin(placeholder_passwords), std::end(placeholder_passwords), lowered) !=
        std::end(placeholder_passwords)) {
      return false;
    }
    for (const std::string_view start : {"op://", "vault:", "arn:aws:", "/run/secrets/", "{{", "$"}) {
      if (starts_with(lowered, start)) return false;
    }
    if ((first == '<' && last == '>') || (first == '{' && last == '}') || (first == '[' && last == ']')) return false;
    if (side_.match(lib.percent_name, value, 0) || is_mask(value)) return false;
    if (side_.match(lib.reference, value, 0) || side_.match(lib.path_of_names, value, 0)) return false;
    if (!quoted && side_.match(lib.fixed_word, value, 0)) return false;
    if (!setting) {
      if (side_.match(lib.member_or_call, value, 0)) return false;
      if (!quoted && (side_.match(lib.code, value, 0) || value.find_first_of("()") != std::string_view::npos ||
                      side_.match(lib.camel_word, value, 0))) {
        return false;
      }
    }
    if (!short_name) return true;
    for (const std::string_view start : {"/", "./", "../", "~/"}) {
      if (starts_with(value, start)) return false;
    }
    return !(is_letter(byte_at(value, 0)) && value[1] == ':' && (value[2] == '\\' || value[2] == '/'));
  }

  // "********", "xxxxxxxx" and the like.
  static bool is_mask(std::string_view value) {
    const std::string_view sign = starts_with(value, "\xE2\x80\xA2") ? value.substr(0, 3) : value.substr(0, 1);
    if (sign.size() == 1 && std::string_view("*xX._-").find(sign) == std::string_view::npos) return false;
    for (std::size_t at = 0; at < value.size(); at += sign.size()) {
      const std::string_view here = value.substr(at, sign.size());
      if (here != sign && !(lower(byte_at(sign, 0)) == 'x' && lower(byte_at(here, 0)) == 'x')) return false;
    }
    return true;
  }

  static std::string only_digits(std::string_view text) {
    std::string out;
    for (const char c : text) {
      if (is_digit(static_cast<unsigned char>(c))) out += c;
    }
    return out;
  }

  // The check digit of cards, and of doctors in the USA.
  static bool luhn(const std::string& digits) {
    unsigned sum = 0;
    bool twice = false;
    for (std::size_t n = digits.size(); n > 0; --n) {
      unsigned digit = static_cast<unsigned>(digits[n - 1] - '0') * (twice ? 2U : 1U);
      if (digit > 9) digit -= 9;
      sum += digit;
      twice = !twice;
    }
    return digits.size() >= 13 && digits.size() <= 19 && sum % 10 == 0;
  }

  static unsigned number(std::string_view digits) {
    unsigned out = 0;
    for (const char c : digits) out = out * 10 + static_cast<unsigned>(c - '0');
    return out;
  }

  // The number of a bank in the USA.
  static bool routing(std::string_view digits) {
    const unsigned area = number(digits.substr(0, 2));
    if (!((area >= 1 && area <= 12) || (area >= 21 && area <= 32) || (area >= 61 && area <= 72) || area == 80)) return false;
    unsigned sum = 0;
    for (std::size_t n = 0; n < digits.size(); ++n) sum += number(digits.substr(n, 1)) * (n % 3 == 0 ? 3U : n % 3 == 1 ? 7U : 1U);
    return sum % 10 == 0;
  }

  // The first two digits of an employer's tax number say where it was given out. These were not.
  static bool tax_office(std::string_view value) {
    constexpr std::string_view unused = " 00 07 08 09 17 18 19 28 29 31 49 69 70 78 79 89 96 97 ";
    return unused.find(" " + std::string(value.substr(0, 2)) + " ") == std::string_view::npos;
  }

  bool social_security(std::string_view value, std::size_t at) {
    std::size_t middle = 3;
    if (value.size() == 9) {
      if (!close_by(library().near_ssn, at, 32, 0)) return false;
    } else {
      // Two gaps, and at least one of them is a dash or a plain blank.
      if (value.find_first_of("- ") == std::string_view::npos) return false;
      middle += char_length(value, 3);
    }
    const unsigned area = number(value.substr(0, 3));
    return area != 0 && area != 666 && area < 900 && number(value.substr(middle, 2)) != 0 &&
           number(value.substr(value.size() - 4)) != 0;
  }

  // Where the IBAN ends that starts here, or `none` when its length or its check number is wrong.
  std::size_t iban_end(std::size_t start) const {
    const std::string_view country = text_.substr(start, 2);
    const auto* const known = std::find_if(std::begin(iban_lengths), std::end(iban_lengths),
                                           [&](const IbanLength& l) { return country == l.country; });
    if (known == std::end(iban_lengths)) return none;
    std::string plain;
    bool blank = false;
    std::size_t at = start;
    for (; plain.size() < known->length && at < text_.size() && at - start < 48; ++at) {
      const unsigned char b = byte_at(text_, at);
      if (is_digit(b) || is_capital(at)) {
        plain += text_[at];
        blank = false;
      } else if (b == ' ' && !blank && plain.size() >= 4) {
        blank = true;
      } else {
        break;
      }
    }
    if (plain.size() != known->length || is_letter_or_digit(peek(at))) return none;
    unsigned rest = 0;
    for (std::size_t n = 0; n < plain.size(); ++n) {
      const char c = plain[(n + 4) % plain.size()];
      const unsigned digit = is_digit(static_cast<unsigned char>(c)) ? static_cast<unsigned>(c - '0')
                                                                     : static_cast<unsigned>(c - 'A') + 10U;
      rest = (rest * (digit > 9 ? 100U : 10U) + digit) % 97U;
    }
    return rest == 1 ? at : none;
  }

  static constexpr std::size_t block_ = rule_named("PEM_PRIVATE_KEY");
  static constexpr std::size_t jwt_ = rule_named("JWT_BEARER");
  static constexpr std::size_t card_ = rule_named("CREDIT_CARD");

  const Plan* plan_ = nullptr;
  std::string_view text_;
  std::size_t from_ = 0;
  bool last_ = true;
  bool second_ = false;
  bool everywhere_ = false;
  std::array<std::size_t, rule_count> tried_{};  // for each rule, the first place that is not decided
  std::size_t no_card_ = 0;                      // the end of the last number that was long enough for a card and was none
  std::vector<Trigger> later_;
  std::vector<Span> spared_;
  Matcher matcher_;
  Matcher side_;  // for the checks, so that the groups of the match stay
};

// ---- Marks in place of what was found.

// A short fingerprint that makes equal values look equal: FNV-1a over UTF-16, as in the other versions.
inline std::string fingerprint(std::string_view text) {
  std::uint32_t hash = 0x811C9DC5U;
  const auto add = [&hash](std::uint32_t unit) { hash = (hash ^ unit) * 0x01000193U; };
  for (std::size_t at = 0; at < text.size();) {
    const std::size_t length = char_length(text, at);
    const std::uint32_t c = code_point(text, at, length);
    if (c >= 0x10000) {
      add(0xD800 + ((c - 0x10000) >> 10));
      add(0xDC00 + ((c - 0x10000) & 0x3FF));
    } else {
      add(c);
    }
    at += length;
  }
  std::string out;
  for (int shift = 28; shift >= 0; shift -= 4) out += "0123456789abcdef"[(hash >> shift) & 15];
  return out;
}

// Writes marks, and counts them for the style that numbers them.
class Marker {
 public:
  void reset() { counts_.clear(); }

  void write(std::string& out, const Plan& plan, const Hit& hit, std::string_view value) {
    const bool secret = hit.secret();
    if (plan.style == "mask" && !secret) {
      out += value.substr(0, steps_right(value, 0, 3));
      out += "***";
      return;
    }
    out += '[';
    out += hit.category();
    if (plan.style == "category-tag") {
      out += ']';
    } else if (plan.style == "indexed-placeholder") {
      counts_.resize(rule_count + 1, 0);
      // Rules of one kind count together, and so do all words of the denylist.
      const std::size_t kind = hit.rule >= rule_count ? rule_count : rule_named(hit.category());
      out += '_' + std::to_string(++counts_[kind]) + ']';
    } else if (plan.style == "hash" && (!secret || hit.rule >= rule_count)) {
      // Not for keys and passwords: a short hash of a weak password can be guessed back.
      out += '_' + fingerprint(value) + ']';
    } else {
      out += secret ? "_REDACTED]" : "]";
    }
  }

 private:
  std::vector<std::size_t> counts_;
};

// Of hits that overlap, a secret stays before personal data, then the longer one, then the first. What a stronger hit leaves
// of a secret is taken out too; the reference lets it through. Leaves the hits in order.
inline void settle(std::vector<Hit>& hits) {
  std::sort(hits.begin(), hits.end(), [](const Hit& a, const Hit& b) { return a.start < b.start; });
  // A header or setting can include padding after a sign-in token. Keep the longer end with the sign-in label.
  constexpr std::size_t jwt = rule_named("JWT_BEARER");
  for (std::size_t first = 0; first < hits.size();) {
    std::size_t stop = first;
    bool token = false;
    while (stop < hits.size() && hits[stop].start == hits[first].start) {
      if (hits[stop].rule == jwt) token = true;
      ++stop;
    }
    if (token) {
      for (std::size_t i = first; i < stop; ++i) {
        if (hits[i].category() == "API_KEY" || hits[i].category() == "ENV_SECRET_ASSIGNMENT") hits[i].rule = jwt;
      }
    }
    first = stop;
  }
  std::vector<Hit> kept;
  for (std::size_t n = 0; n < hits.size();) {
    std::size_t stop = n + 1;  // the hits that hang together
    std::size_t end = hits[n].end;
    for (; stop < hits.size() && hits[stop].start < end; ++stop) end = (std::max)(end, hits[stop].end);
    if (stop == n + 1) {
      kept.push_back(hits[n]);
    } else {
      const auto first = hits.begin() + static_cast<std::ptrdiff_t>(n);
      const auto last = hits.begin() + static_cast<std::ptrdiff_t>(stop);
      std::sort(first, last, [](const Hit& a, const Hit& b) {
        if (a.secret() != b.secret()) return a.secret();
        if (a.weight != b.weight) return a.weight > b.weight;
        if (a.start != b.start) return a.start < b.start;
        return a.rule < b.rule;
      });
      std::map<std::size_t, Hit> chosen;
      for (auto hit = first; hit != last; ++hit) {
        auto next = chosen.upper_bound(hit->start);
        if (next != chosen.begin() && std::prev(next)->second.end > hit->start) --next;
        const bool taken = next != chosen.end() && next->second.start < hit->end;
        if (taken && !hit->secret()) continue;
        for (Hit part = *hit; part.start < hit->end;) {
          const bool no_more = next == chosen.end() || next->second.start >= hit->end;
          part.end = no_more ? hit->end : next->second.start;
          if (part.start < part.end) chosen.emplace(part.start, part);
          part.start = no_more ? hit->end : (next++)->second.end;
        }
      }
      for (const auto& one : chosen) kept.push_back(one.second);
    }
    n = stop;
  }
  hits.swap(kept);
}

// A colour code of a terminal: ESC [ digits and semicolons, m. Gives back its length, 0 when none starts here, and `none` when
// the text ends in the middle of one.
inline std::size_t colour_code(std::string_view text, std::size_t at) noexcept {
  constexpr std::size_t longest = 256;
  if (text[at] != '\x1b') return 0;
  for (std::size_t n = at + 1; n < at + longest; ++n) {
    if (n == text.size()) return none;
    const char c = text[n];
    if (n == at + 1 ? c == '[' : is_digit(static_cast<unsigned char>(c)) || c == ';') continue;
    return n > at + 1 && c == 'm' ? n + 1 - at : 0;
  }
  return 0;
}

// Takes colour codes out. What may be the start of one at the end of the text goes to `rest`, or stays when that is null.
inline std::string without_colours(std::string_view text, std::string* rest) {
  std::string out;
  for (std::size_t at = 0; at < text.size();) {
    const std::size_t escape = (std::min)(text.find('\x1b', at), text.size());
    out += text.substr(at, escape - at);
    at = escape;
    if (at == text.size()) break;
    const std::size_t length = colour_code(text, at);
    if (length == none && rest != nullptr) {
      *rest = text.substr(at);
      break;
    }
    if (length == 0 || length == none) out += text[at++];
    if (length != 0 && length != none) at += length;
  }
  return out;
}

inline std::string redact_all(std::string_view text, const Plan& plan) {
  Scanner scanner;
  scanner.scan(plan, text, 0, true);
  settle(scanner.hits);
  Marker marker;
  std::string out;
  out.reserve(text.size());
  std::size_t at = 0;
  for (const Hit& hit : scanner.hits) {
    out += text.substr(at, hit.start - at);
    marker.write(out, plan, hit, text.substr(hit.start, hit.end - hit.start));
    at = hit.end;
  }
  out += text.substr(at);
  return out;
}

}  // namespace detail

// ---------------------------------------------------------------------------------------------------------------------
// A text in pieces
// ---------------------------------------------------------------------------------------------------------------------

// The text that is here is `text`: first some characters that are out already, to look back at, and from `base` on what is
// held back. After each piece the whole of it is looked through again. Everything can go out that stands in front of
//   - the last `holdback` characters,
//   - the first place where more text could still change what is found (the matcher knows when it has touched the end), and
//   - anything that is found and would be cut in two.
// So it does not matter where the pieces were cut. Three things have no end of their own, and are cut out as they come when
// they get too long: a private key without a last line, a JWT, and a word of the denylist that takes a name with it.
struct StreamRedactor::State {
  enum class Dropping { nothing, block, word, bearer, aws, assignment };

  StreamOptions options;
  detail::Plan plan;
  detail::Scanner scanner;
  detail::Marker marker;
  std::size_t holdback;
  std::size_t left;
  std::size_t longest;
  std::size_t longest_block;

  std::string text;
  std::size_t base = 0;
  std::size_t from = 0;  // matches are looked for from here on: `base`, or further left behind something that was dropped
  std::size_t token_room = 0;
  std::size_t held = 0;  // the characters from `base` on
  std::string colour;    // the start of a colour code
  std::string bytes;     // the start of a character
  Dropping dropping = Dropping::nothing;
  bool behind_equals = false;  // in a Basic value, where a full stop is no part of it any more

  explicit State(StreamOptions given) : options(std::move(given)), plan(options.scan_options) {
    holdback = (std::max)(options.holdback_chars, std::size_t{64});
    longest = options.max_token_chars;
    for (const detail::OwnWord& word : plan.words) holdback = (std::max)(holdback, word.letters.size());
    for (const std::string& allowed : plan.allowed) longest = (std::max)(longest, detail::count_chars(allowed) + 1);
    longest = (std::max)(longest, holdback);
    longest_block = (std::max)({options.max_block_chars, longest, std::size_t{100}});  // an empty block is no longer than that
    left = (std::max)(options.left_context_chars, std::size_t{64});
  }

  void reset() {
    text.clear();
    colour.clear();
    bytes.clear();
    base = held = from = token_room = 0;
    dropping = Dropping::nothing;
    marker.reset();
  }

  std::string push(std::string_view piece) {
    bytes += piece;
    const std::size_t part = detail::unfinished(bytes);
    std::string next = bytes.substr(0, bytes.size() - part);
    bytes.erase(0, next.size());
    if (options.scan_options.strip_ansi) {
      colour += next;
      next = detail::without_colours(std::exchange(colour, std::string()), &colour);
    }
    if (!plan.enabled) return next;
    return take(next, false);
  }

  std::string flush() {
    std::string next = std::exchange(colour, std::string()) + bytes;
    std::string out = plan.enabled ? take(next, true) : next;
    reset();
    return out;
  }

  // Adds text and gives back what can go out.
  std::string take(std::string_view next, bool last) {
    text += next;
    held += detail::count_chars(next);
    if (dropping != Dropping::nothing && !end_of_drop(last)) return {};
    if (!last && next.size() < token_room &&
        std::all_of(next.begin(), next.end(), [](unsigned char b) { return detail::is_word(b) || b == '-'; })) {
      token_room -= next.size();
      return {};
    }
    token_room = 0;
    if (!last && held <= holdback) return {};
    // While the text in front of the last `holdback` characters ends in the first word, nothing can go out.
    if (!last && held <= longest && word_start(far_enough()) == base) return {};
    std::string out;
    scanner.scan(plan, text, from, last, base);  // no JWT begins in what was dropped
    if (from < base) leave_out_what_was_dropped();
    if (!last && drop_what_is_too_long(out)) return out;
    token_room = scanner.token_room;
    write(out, last ? text.size() : cut());
    return out;
  }

  // A word of the denylist can be dropped before all of it is here, so its fingerprint never counts more than `longest`.
  void mark(std::string& out, const detail::Hit& hit, std::string_view value) {
    if (hit.rule >= detail::rule_count) value = value.substr(0, detail::steps_right(value, 0, longest));
    marker.write(out, plan, hit, value);
  }

  // Writes the text up to `end`, with marks in it, and moves on.
  void write(std::string& out, std::size_t end) {
    if (end == base) return;
    std::vector<detail::Hit>& hits = scanner.hits;
    hits.erase(std::remove_if(hits.begin(), hits.end(), [&](const detail::Hit& hit) { return hit.end > end; }), hits.end());
    detail::settle(hits);
    const std::string_view all = text;
    std::size_t at = base;
    for (const detail::Hit& hit : hits) {
      out += all.substr(at, hit.start - at);
      mark(out, hit, all.substr(hit.start, hit.end - hit.start));
      at = hit.end;
    }
    out += all.substr(at, end - at);
    move_to(end);
  }

  void move_to(std::size_t end) {
    held -= detail::count_chars(std::string_view(text).substr(base, end - base));
    const std::size_t start = detail::steps_left(text, end, left);
    text.erase(0, start);
    from = base = end - start;
  }

  // A name at the end of what was dropped can have its value behind it, and so can the first line of a private key. So the
  // search starts a little further left. Here goes what it finds in the part that is out already.
  void leave_out_what_was_dropped() {
    std::vector<detail::Hit>& hits = scanner.hits;
    const auto is_out = [&](const detail::Hit& hit) { return hit.end <= base || (hit.start < base && !hit.secret()); };
    hits.erase(std::remove_if(hits.begin(), hits.end(), is_out), hits.end());
    for (detail::Hit& hit : hits) {
      hit.start = (std::max)(hit.start, base);
      hit.match.start = (std::max)(hit.match.start, base);
    }
    for (detail::Span& span : scanner.whole) span.start = (std::max)(span.start, base);
    for (std::size_t& start : scanner.started) start = (std::max)(start, base);
    for (std::size_t* const start : {&scanner.undecided, &scanner.open_block, &scanner.open_jwt,
                                     &scanner.open_value.start, &scanner.open_word}) {
      *start = (std::max)(*start, base);
    }
  }

  std::size_t far_enough() const { return detail::steps_right(text, base, held - holdback); }

  // How far the text can go out.
  std::size_t cut() const {
    const std::size_t end = word_start((std::min)(far_enough(), scanner.undecided));
    std::vector<detail::Hit> hits = scanner.hits;
    const std::size_t out = in_front_of_what_hangs_together(hits, scanner.whole, end);
    if (out > base || held < longest_block + holdback) return out;
    // Matches can overlap each other in a chain that has no end, in a very long row of numbers for one. Then only the hits
    // that stay are kept whole.
    detail::settle(hits);
    return in_front_of_what_hangs_together(hits, {}, end);
  }

  // Goes back to the start of a word when that is not far, so that words come out whole.
  std::size_t word_start(std::size_t end) const {
    const auto blank = [&](std::size_t at) { return detail::is_blank(text, at, detail::char_length(text, at)); };
    if (end <= base || end >= text.size() || blank(end)) return end;
    std::size_t at = end;
    for (int n = 0; n <= 64; ++n) {
      if (at == base) return at;
      const std::size_t before = detail::char_before(text, at);
      if (blank(before)) return at;
      at = before;
    }
    return end;
  }

  // Moves a cut in front of everything that it would go through.
  static std::size_t in_front_of_what_hangs_together(const std::vector<detail::Hit>& hits, std::vector<detail::Span> spans,
                                                     std::size_t end) {
    for (const detail::Hit& hit : hits) spans.push_back(hit.match);
    std::sort(spans.begin(), spans.end(), [](const detail::Span& a, const detail::Span& b) { return a.start < b.start; });
    std::size_t start = 0;
    std::size_t stop = 0;
    for (const detail::Span& span : spans) {
      if (span.start >= end) break;
      if (span.start >= stop) start = span.start;
      stop = (std::max)(stop, span.end);
    }
    return stop > end ? start : end;
  }

  // What is still going on and already too long: writes its mark, and drops the rest of it as it comes.
  bool drop_what_is_too_long(std::string& out) {
    const auto length = [&](std::size_t start) {
      return start == detail::none ? 0 : detail::count_chars(std::string_view(text).substr(start));
    };
    detail::Hit hit;
    hit.end = text.size();
    if (length(scanner.open_block) > longest_block) {
      hit.start = scanner.open_block;
      hit.rule = detail::rule_named("PEM_PRIVATE_KEY");
      dropping = Dropping::block;
    } else if (scanner.pending_jwt != detail::none && scanner.pending_jwt <= scanner.open_value.start) {
      return false;
    } else if ((scanner.valid_value || scanner.open_jwt == scanner.open_value.start) &&
               length(scanner.open_value.start) > longest) {
      // API_KEY=sk-ant-...: a known key that begins where the value does, and is as long, gives the mark its name.
      const std::vector<std::size_t>& started = scanner.started;
      if (std::find(started.begin(), started.end(), scanner.open_value.start) != started.end()) return false;
      hit = scanner.open_value;
      dropping = scanner.open_setting ? Dropping::assignment : hit.category() == "API_KEY" ? Dropping::bearer : Dropping::aws;
      behind_equals = text.find('=', hit.start) != std::string::npos;
      if (scanner.open_jwt == hit.start) hit.rule = detail::rule_named("JWT_BEARER");
    } else if (length(scanner.open_jwt) > longest) {
      hit.start = scanner.open_jwt;
      hit.rule = detail::rule_named("JWT_BEARER");
      dropping = Dropping::word;
    } else if (length(scanner.open_word) > longest) {
      hit.start = scanner.open_word;
      hit.rule = scanner.open_word_rule;
      dropping = Dropping::word;
    } else {
      return false;
    }
    if (dropping == Dropping::block || dropping == Dropping::word) hit.match = {hit.start, hit.end};
    hit.weight = detail::weigh(std::string_view(text).substr(hit.start));
    std::vector<detail::Hit>& hits = scanner.hits;
    hits.push_back(hit);
    detail::settle(hits);
    if (hits.back().start == hit.start && hits.back().category() == "JWT_BEARER") hit.rule = hits.back().rule;
    const bool covered = hits.back().start != hit.start || hits.back().rule != hit.rule;
    if (covered || scanner.undecided < hit.match.start) {
      if (!covered) hits.pop_back();
      dropping = Dropping::nothing;  // something that started before is stronger, or can still be
      return false;
    }
    hits.pop_back();
    write(out, hit.start);
    const std::size_t size = hit.end - hit.start;
    mark(out, hit, std::string_view(text).substr(base, size));
    move_to(base + size);
    return true;
  }

  // Looks for the end of what is being dropped.
  bool end_of_drop(bool last) {
    const std::string_view all = text;
    std::size_t end = all.size();
    bool over = false;
    if (dropping == Dropping::block) {
      // The last line can have started before this piece.
      detail::Matcher matcher;
      std::size_t at = all.find("-----END ", base - (std::min)(base, std::size_t{60}));
      for (; at != std::string_view::npos && !over; at = all.find("-----END ", at + 1)) {
        over = matcher.match(detail::library().pem_end, all, at);
        if (over) end = matcher.end;
      }
    } else {
      end = base;
      while (end < all.size()) {
        const std::size_t length = detail::char_length(all, end);
        const unsigned char b = detail::byte_at(all, end);
        if (dropping == Dropping::assignment) {
          if (detail::is_blank(all, end, length) || std::string_view("'\"`,;").find(all[end]) != std::string_view::npos) break;
        } else if (!detail::is_word(b) && b != '-') {
          const std::string_view more = dropping == Dropping::aws ? "+/=" : dropping == Dropping::bearer ? "+/=~." : "";
          if (more.find(all[end]) == std::string_view::npos || (b == '.' && behind_equals)) break;
          behind_equals = behind_equals || b == '=';
        }
        end += length;
      }
      over = end < all.size() || last;
    }
    if (over) dropping = Dropping::nothing;
    move_to(end);
    if (over) from = 0;
    return over;
  }
};

inline StreamRedactor::StreamRedactor() : StreamRedactor(StreamOptions{}) {}
inline StreamRedactor::StreamRedactor(StreamOptions options) : state_(std::make_unique<State>(std::move(options))) {}
inline StreamRedactor::StreamRedactor(const Policy& policy) : StreamRedactor(StreamOptions::from_policy(policy)) {}
inline StreamRedactor::StreamRedactor(StreamRedactor&&) noexcept = default;
inline StreamRedactor& StreamRedactor::operator=(StreamRedactor&&) noexcept = default;
inline StreamRedactor::~StreamRedactor() = default;

// An object that was moved away from starts anew with all detectors, so that it never lets text through unread.
inline StreamRedactor::State& StreamRedactor::state() {
  if (!state_) state_ = std::make_unique<State>(StreamOptions{});
  return *state_;
}
inline std::string StreamRedactor::push(std::string_view piece) { return state().push(piece); }
inline std::string StreamRedactor::flush() { return state().flush(); }
inline void StreamRedactor::reset() { state().reset(); }

// ---------------------------------------------------------------------------------------------------------------------
// A whole text
// ---------------------------------------------------------------------------------------------------------------------

inline ScanOptions ScanOptions::from_policy(const Policy& policy) {
  ScanOptions options;
  options.enabled = policy.pii_redaction.enabled;
  options.categories = policy.effective_categories();
  options.code_diff_immunity = policy.pii_redaction.code_diff_immunity;
  options.style = policy.pii_redaction.style;
  options.allowlist = policy.pii_redaction.allowlist;
  options.denylist = policy.pii_redaction.denylist;
  return options;
}

inline StreamOptions StreamOptions::from_policy(const Policy& policy) {
  StreamOptions options;
  options.holdback_chars = policy.pii_redaction.holdback_chars;
  options.max_token_chars = policy.pii_redaction.max_token_chars;
  options.max_block_chars = policy.pii_redaction.max_block_chars;
  options.scan_options = ScanOptions::from_policy(policy);
  return options;
}

inline std::vector<Detection> scan(std::string_view text, const ScanOptions& options) {
  const std::string plain = options.strip_ansi ? detail::without_colours(text, nullptr) : std::string();
  const detail::Plan plan(options);
  detail::Scanner scanner;
  scanner.scan(plan, options.strip_ansi ? std::string_view(plain) : text, 0, true);
  detail::settle(scanner.hits);
  std::vector<Detection> out;
  for (const detail::Hit& hit : scanner.hits) out.push_back({hit.category(), hit.secret(), hit.start, hit.end});
  return out;
}

inline std::string redact(std::string_view text, const ScanOptions& options) {
  const detail::Plan plan(options);
  if (options.strip_ansi) return detail::redact_all(detail::without_colours(text, nullptr), plan);
  return detail::redact_all(text, plan);
}

inline std::string redact(std::string_view text, const Policy& policy) {
  return redact(text, ScanOptions::from_policy(policy));
}

// ---------------------------------------------------------------------------------------------------------------------
// Reading a GUARDS.md
// ---------------------------------------------------------------------------------------------------------------------
namespace detail {

inline constexpr std::string_view secret_kinds[] = {
    "PEM_PRIVATE_KEY", "OPENAI_KEY", "ANTHROPIC_KEY", "GITHUB_PAT", "AWS_KEY", "GCP_API_KEY", "STRIPE_KEY", "SLACK_TOKEN",
    "JWT_BEARER", "DATABASE_URI", "NPM_TOKEN", "SENDGRID_KEY", "HUGGINGFACE_TOKEN", "DOCKER_PAT", "DIGITALOCEAN_TOKEN",
    "TWILIO_KEY", "ENV_SECRET_ASSIGNMENT", "PASSWORD", "API_KEY"};
inline constexpr std::string_view financial_kinds[] = {"CREDIT_CARD", "IBAN", "ROUTING_NUMBER", "TIN_EIN"};
inline constexpr std::string_view clinical_kinds[] = {"NPI", "MRN"};
inline constexpr std::string_view personal_kinds[] = {
    "SSN", "EMAIL", "PHONE", "IP_ADDRESS", "MAC_ADDRESS", "DATE_OF_BIRTH", "PASSPORT", "DRIVERS_LICENSE", "STREET_ADDRESS",
    "SOCIAL_HANDLE", "CRYPTO_ADDRESS"};
// The keys of each part of the file. A file from before 1.0 was final says pii_redaction for redaction, with deny_paths in
// it, and can hold seven keys more that do nothing in the format.
inline constexpr std::string_view top_keys[] = {
    "$schema", "guards_spec",   "mode",    "deny_paths", "boundaries",         "redaction",     "pii_redaction",
    "issuer",  "standard",      "license", "preset",     "allow_subdir_relax", "premise_guard", "anti_gaslighting",
    "actions"};
inline constexpr std::string_view boundary_keys[] = {"input", "tool_call", "tool_output", "stream_output", "memory_write"};
inline constexpr std::string_view redaction_keys[] = {
    "enabled",         "presets",         "categories",    "style",             "code_diff_immunity", "holdback_chars",
    "max_token_chars", "max_block_chars", "vault_enabled", "vault_allow_tools", "allowlist",          "denylist"};
inline constexpr std::string_view premise_keys[] = {"enabled", "cue_gate", "min_confidence", "revisions", "fail_open"};

using Words = std::initializer_list<std::string_view>;

template <typename List>
bool one_of(const List& list, std::string_view item) {
  return std::find(std::begin(list), std::end(list), item) != std::end(list);
}

// A scalar or a list on one line. Keep a number's spelling until its type has been checked.
struct Value {
  enum class Kind { truth, number, text, list };
  Kind kind = Kind::text;
  bool truth = false;
  double number = 0;
  std::string text;
  std::vector<std::string> list;
};

inline std::string in_quotes(std::string_view text) { return '"' + std::string(text) + '"'; }

inline std::string normal_pattern(std::string_view pattern);

// A file name can contain arbitrary bytes. A policy file has to be UTF-8 throughout.
inline bool valid_utf8(std::string_view text) {
  for (std::size_t at = 0; at < text.size();) {
    const std::size_t length = char_length(text, at);
    if (length == 1 && byte_at(text, at) >= 0x80) return false;
    at += length;
  }
  return true;
}

inline std::vector<std::string> unique_paths(const std::vector<std::string>& first, const std::vector<std::string>& second) {
  std::vector<std::string> out;
  std::set<std::string> seen;
  for (const auto* list : {&first, &second}) {
    for (const std::string& pattern : *list) {
      std::string normal = normal_pattern(pattern);
      const std::string key = to_lower(std::string_view(normal).substr(normal.front() == '/' ? 1 : 0));
      if (seen.insert(key).second) out.push_back(std::move(normal));
    }
  }
  return out;
}

class PolicyReader {
  using List = std::vector<std::string>;
  struct Row {
    std::string_view raw;
    std::size_t indent;
    std::size_t line;
  };
  struct Setting {
    std::string_view text;
    std::size_t colon;
  };

 public:
  explicit PolicyReader(std::string_view text) {
    if (starts_with(text, "\xEF\xBB\xBF")) text.remove_prefix(3);
    std::size_t line = 1;
    for (std::size_t at = 0; at <= text.size(); ++line) {
      const std::size_t end = (std::min)(text.find('\n', at), text.size());
      std::string_view raw = text.substr(at, end - at);
      if (end < text.size() && ends_with(raw, "\r")) raw.remove_suffix(1);
      if (!bad_byte_ && !valid_utf8(raw)) bad_byte_ = line;
      at = end + 1;
      if (line == 1) {
        opened_ = raw == "---";
      } else if (!opened_ || closed_) {
        continue;  // Only the encoding of the rest matters.
      } else if (raw == "---") {
        closed_ = true;
      } else {
        const std::size_t indent = raw.find_first_not_of(' ');
        if (indent == none) continue;
        raw.remove_prefix(indent);
        if (raw[0] == '#' && !bad_blank(raw)) continue;
        rows_.push_back({raw, indent, line});
      }
    }
    last_ = line - 1;
  }

  Policy read(bool below = false) {
    if (opened_ && !below) look_ahead();
    if (bad_byte_) throw ParseError("Save the file as UTF-8", bad_byte_);
    if (!opened_ && !below) throw ParseError("Missing opening YAML frontmatter delimiter \"---\"", 1);
    if (below) {
      read_lower();
    } else {
      if (!has_version_) throw ParseError("Missing required guards_spec: \"1.0\"", 1);
      read_map("", 0);
    }
    if (opened_ && !closed_) throw ParseError("Missing closing YAML frontmatter delimiter \"---\"", last_);
    policy_.written.defaults = !below && !paths_[0] && !paths_[1];
    if (!policy_.written.defaults) {
      const List empty;
      policy_.pii_redaction.deny_paths = unique_paths(paths_[0] ? *paths_[0] : empty, paths_[1] ? *paths_[1] : empty);
    }
    return std::move(policy_);
  }

  static std::string_view without_comment(std::string_view raw) { return scan_line(spaces(raw), 0).text; }

  // The converter also reads the lists of the older GUARDRAILS.md.
  static Value scalar(std::string_view raw, std::size_t line, std::string_view list, std::size_t limit = 2048) {
    const std::string_view text = without_comment(raw);
    Value value;
    if (starts_with(text, "[") && ends_with(text, "]")) {
      value.kind = Value::Kind::list;
      std::string_view inner = spaces(text.substr(1, text.size() - 2));
      if (inner.empty()) return value;
      std::set<std::string> seen;
      for (;;) {
        const auto end = quoted_end(inner);
        if (end == none) throw ParseError("Unterminated quote inside inline array", line);
        const auto comma = inner.find(',', end);
        add_item(value.list, seen, spaces(inner.substr(0, comma)), line, list, limit);
        if (comma == none) break;
        inner.remove_prefix(comma + 1);
        while (!inner.empty() && inner.front() == ' ') inner.remove_prefix(1);
      }
      return value;
    }
    value.text = unquoted(text, line);
    const std::string folded = to_lower(text);
    if (folded == "true" || folded == "false") {
      value.kind = Value::Kind::truth;
      value.truth = folded == "true";
    } else if (is_number(text, value.number)) {
      value.kind = Value::Kind::number;
    }
    return value;
  }

  // These look like rules and would close nothing, so each is a mistake with a line, and never a pattern.
  static void check_pattern(std::string_view pattern, std::size_t line) {
    const auto wrong = [line](const char* what_to_write) { return ParseError(std::string("deny_paths: ") + what_to_write, line); };
    if (spaces(pattern).empty()) throw wrong("write a non-empty pattern");
    if (starts_with(pattern, "!")) throw wrong("there are no exceptions. List only the files to close");
    if (pattern.find_first_of("{}") != std::string_view::npos) throw wrong("write one entry for each name, without braces");
    if (pattern.find('\\') != std::string_view::npos) throw wrong("write / between the names of folders");
    std::string_view path = pattern;
    if (starts_with(path, "./")) path.remove_prefix(2);
    if (path.empty() || path == "/" || pattern.find("//") != std::string_view::npos) {
      throw wrong("write a name between two slashes, as in config/keys");
    }
    for (std::size_t at = 0; at <= path.size();) {
      const std::size_t end = (std::min)(path.find('/', at), path.size());
      const std::string_view name = path.substr(at, end - at);
      if (name != "**" && name.find("**") != std::string_view::npos) {
        throw wrong("write * inside a name, and ** as a whole folder, as in **/keys");
      }
      if (name == "." || name == "..") throw wrong("write the path from this folder on, without . or .. in it");
      at = end + 1;
    }
  }

 private:
  static std::string_view spaces(std::string_view text) {
    const auto first = text.find_first_not_of(' ');
    if (first == none) return {};
    return text.substr(first, text.find_last_not_of(' ') - first + 1);
  }

  static bool bad_blank(std::string_view text) {
    for (std::size_t at = 0; at < text.size();) {
      const std::size_t length = char_length(text, at);
      const char32_t c = code_point(text, at, length);
      if (c < 32 || (c >= 127 && c <= 159) || (is_wide_blank(c) && c != 0xFEFF)) return true;
      at += length;
    }
    return false;
  }

  // Only the beginning of a key, value or entry can open a quote.
  static std::size_t quoted_end(std::string_view text) {
    if (text.empty() || (text[0] != '"' && text[0] != '\'')) return 0;
    for (std::size_t i = 1; i < text.size(); ++i) {
      if (text[0] == '"' && text[i] == '\\') {
        ++i;
      } else if (text[i] == text[0]) {
        if (text[0] != '\'' || i + 1 == text.size() || text[i + 1] != '\'') return i + 1;
        ++i;
      }
    }
    return none;
  }

  static Setting scan_line(std::string_view raw, std::size_t line) {
    if (line && raw.find('\r') != none) throw ParseError("End each line with LF or CR LF", line);
    bool start = true, flow = false;
    std::size_t colon = none;
    for (std::size_t at = 0; at < raw.size();) {
      const char c = raw[at];
      if (c == ' ') {
        ++at;
        continue;
      }
      if (c == '#' && (at == 0 || raw[at - 1] == ' ')) {
        if (line && bad_blank(raw.substr(at))) throw ParseError("Use only spaces outside quotes", line);
        raw = raw.substr(0, at);
        break;
      }
      if (start && (c == '"' || c == '\'')) {
        const auto end = quoted_end(raw.substr(at));
        if (end == none) break;  // unquoted reports the unfinished text
        at += end;
        start = false;
        continue;
      }
      if (start && c == '[') {
        flow = true;
      } else if (flow && c == ',') {
        start = true;
      } else if (!flow && colon == none && c == ':' && (at + 1 == raw.size() || raw[at + 1] == ' ')) {
        colon = at;
        start = true;
      } else if (!(start && c == '-' && at + 1 < raw.size() && raw[at + 1] == ' ')) {
        const auto length = char_length(raw, at);
        if (line && bad_blank(raw.substr(at, length))) {
          throw ParseError(c == '\t' ? "Write spaces in place of the tab" : "Use only spaces outside quotes", line);
        }
        start = false;
        at += length;
        continue;
      }
      ++at;
    }
    return {spaces(raw), colon};
  }

  // Recognize a fixed key without interpreting the rest of a line that might belong to a newer format.
  static std::string_view simple_key(std::string_view name) {
    if (name.size() >= 2 && (name.front() == '\'' || name.front() == '"') && name.front() == name.back()) {
      return name.substr(1, name.size() - 2);
    }
    return name;
  }

  // Look ahead only for the version and the limit needed to check a denylist in file order.
  void look_ahead() {
    bool redaction = false, got_limit = false;
    for (const Row& row : rows_) {
      if (row.indent && (row.indent != 2 || !redaction || got_limit)) continue;
      if (!row.indent) redaction = false;
      const auto setting = scan_line(row.raw, 0);
      if (setting.colon == none) continue;
      const auto name = simple_key(spaces(setting.text.substr(0, setting.colon)));
      const auto value = spaces(setting.text.substr(setting.colon + 1));
      if (!row.indent) {
        redaction = value.empty() && (name == "redaction" || name == "pii_redaction");
        if (name != "guards_spec") continue;
        has_version_ = true;
        if (value.empty() || bad_blank(value) || std::string_view("[{*&!|>@%`").find(value[0]) != none) continue;
        const auto end = quoted_end(value);
        if (end && end != value.size()) continue;
        read_version(value, row.line);
      } else if (name == "max_token_chars" && value.find_first_not_of("0123456789") == none) {
        double number = 0;
        if (is_number(value, number) && number >= 64 && number <= 16384) {
          limit_ = static_cast<std::size_t>(number);
          got_limit = true;
        }
      }
    }
  }

  void read_version(std::string_view rest, std::size_t line) {
    if (rest.empty()) throw ParseError("Write \"1.0\" behind guards_spec:", line);
    const std::string name = unquoted(rest, line);
    if (name == "1.0" || name == "1.1") {
      policy_.guards_spec = name;
      return;
    }
    const bool number = !name.empty() && name.find_first_not_of("0123456789.") == std::string::npos &&
                        name.front() != '.' && name.back() != '.' && name.find("..") == std::string::npos;
    throw ParseError("this file is written for " + (number ? name : std::string("an unknown version")) +
                         ", and this program reads 1.0 and 1.1. Update the program", line);
  }

  // YAML also reads spellings such as +1 and .5 as numbers. Only x and o in the radix prefix are case sensitive.
  static bool no_text(std::string_view raw) {
    if (raw.empty() || raw[0] == '"' || raw[0] == '\'') return false;
    if (raw[0] == '[' || raw[0] == '{' || raw.find(": ") != none || (raw.size() > 1 && raw.back() == ':')) return true;
    if (starts_with(raw, "0x") && raw.size() > 2 && raw.find_first_not_of("0123456789abcdefABCDEF", 2) == none) return true;
    if (starts_with(raw, "0o") && raw.size() > 2 && raw.find_first_not_of("01234567", 2) == none) return true;
    const auto folded = to_lower(raw);
    if (one_of(Words{"true", "false", "null", "~", ".inf", "-.inf", "+.inf", ".nan"}, folded)) return true;
    if (raw.find_first_not_of("0123456789+-.eE") != none) return false;
    static const Pattern numeric(R"(^(?:[-+]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?)$)", false);
    return Matcher().match(numeric, folded, 0);
  }

  static bool needs_quotes(std::string_view raw, bool paths) {
    return (raw[0] == '*' && !paths) || std::string_view("&!|>@`%{").find(raw[0]) != none ||
           ((raw[0] == '-' || raw[0] == '?') && (raw.size() == 1 || raw[1] == ' '));
  }

  static void add_item(List& out, std::set<std::string>& seen, std::string_view raw, std::size_t line,
                       std::string_view key, std::size_t limit) {
    const std::string place = key.empty() ? std::string() : " in " + std::string(key);
    const std::string empty = "Remove the empty entry" + place + ", or write [] for a list with nothing in it";
    if (raw.empty()) throw ParseError(empty, line);
    if (!key.empty() && (needs_quotes(raw, key == "deny_paths") || no_text(raw))) {
      if (key == "deny_paths" && (raw[0] == '!' || raw[0] == '{')) check_pattern(raw, line);
      throw ParseError("Each " + std::string(key) + " entry must be a string. Put quotes around it", line);
    }
    std::string value = unquoted(raw, line);
    if (spaces(value).empty()) throw ParseError(empty, line);
    if ((key == "commands" || key == "tools") && value.find_first_not_of("* ") == none) {
      throw ParseError("Add a character other than a star or space to the pattern", line);
    }
    if (key == "deny_paths") check_pattern(value, line);
    if (key == "presets" && !one_of(Words{"pii", "financial", "clinical", "secrets"}, value)) {
      throw ParseError("Unknown PII preset " + in_quotes(value), line);
    }
    if (key == "categories" && value != own_word && !one_of(secret_kinds, value) && !one_of(financial_kinds, value) &&
        !one_of(clinical_kinds, value) && !one_of(personal_kinds, value)) {
      throw ParseError("Unknown PII category " + in_quotes(value), line);
    }
    if (key == "denylist" && value.size() > limit) {
      const auto length = count_chars(value);
      if (length > limit) {
        throw ParseError("denylist literal length (" + std::to_string(length) + ") exceeds max_token_chars (" +
                             std::to_string(limit) + ")", line);
      }
    }
    if (seen.insert(value).second) out.push_back(std::move(value));
  }

  // In double quotes \" and \\ stand for the sign behind the stroke, in single quotes '' stands for one. A quote of the
  // same kind in the middle ends the text too early, and is a mistake.
  static std::string unquoted(std::string_view text, std::size_t line) {
    if (text.empty() || (text[0] != '"' && text[0] != '\'')) return std::string(text);
    const char quote = text[0];
    const auto unclosed = [quote, line] {
      return ParseError(quote == '"' ? "Unterminated double-quoted string" : "Unterminated single-quoted string", line);
    };
    if (text.size() < 2 || text.back() != quote) throw unclosed();
    const std::string_view inner = text.substr(1, text.size() - 2);
    std::string out;
    for (std::size_t at = 0; at < inner.size(); ++at) {
      const bool last = at + 1 == inner.size();
      if (quote == '"' && inner[at] == '\\') {
        if (last) throw unclosed();
        ++at;
        if (inner[at] != '"' && inner[at] != '\\') out += '\\';
      } else if (inner[at] == quote) {
        if (quote == '"' || last || inner[at + 1] != quote) throw unclosed();
        ++at;
      }
      out += inner[at];
    }
    return out;
  }

  // Check the spelling first. Convert fractions in the classic locale so the point always means the same thing.
  static bool is_number(std::string_view text, double& number) {
    const bool minus = starts_with(text, "-");
    if (minus) text.remove_prefix(1);
    if (text.empty()) return false;
    const auto dot = text.find_first_not_of("0123456789");
    double out = 0;
    if (dot == none) {
      for (const char c : text) out = out * 10 + (c - '0');
    } else {
      if (!dot || text[dot] != '.' || dot + 1 == text.size() || text.find_first_not_of("0123456789", dot + 1) != none) return false;
      std::istringstream input{std::string(text)};
      input.imbue(std::locale::classic());
      if (!(input >> out)) return false;
    }
    number = minus && out != 0 ? -out : out;
    return true;
  }

  static bool dash(std::string_view raw) { return raw == "-" || starts_with(raw, "- "); }

  List read_list(const Row& row, std::string_view rest, const std::string& name, const std::string& field) {
    if (!rest.empty()) {
      if (!starts_with(rest, "[") || !ends_with(rest, "]")) throw ParseError("Expected string array for " + field, row.line);
      return scalar(rest, row.line, name, limit_).list;
    }
    List out;
    std::set<std::string> seen;
    while (next_ < rows_.size() && dash(rows_[next_].raw)) {
      const Row& entry = rows_[next_++];
      if (entry.indent != row.indent + 2) {
        throw ParseError("Indent the entries of " + name + " by " + std::to_string(row.indent + 2) + " spaces", entry.line);
      }
      const auto text = scan_line(entry.raw, entry.line).text;
      add_item(out, seen, spaces(text.substr(1)), entry.line, name, limit_);
    }
    if (out.empty()) {
      if (next_ < rows_.size()) scan_line(rows_[next_].raw, rows_[next_].line);
      if (next_ < rows_.size() && rows_[next_].indent > row.indent) {
        throw ParseError("Use - before each entry of " + name, rows_[next_].line);
      }
      throw ParseError("Add entries under " + name + ", or write " + name + ": []", row.line);
    }
    return out;
  }

  void read_paths(const Row& row, std::string_view rest) {
    auto& list = paths_[row.indent == 0 ? 0 : 1];
    if (list) throw ParseError("Duplicate key \"deny_paths\"", row.line);
    list = read_list(row, rest, "deny_paths", "deny_paths");
    if (next_ < rows_.size() && (rows_[next_].indent > row.indent || dash(rows_[next_].raw))) {
      throw ParseError("Indent each deny_paths entry two spaces and use -", rows_[next_].line);
    }
  }

  // Below the top, skip unrelated settings before trying to read their values.
  void read_lower() {
    bool legacy = false;
    while (next_ < rows_.size()) {
      const Row& row = rows_[next_++];
      if (row.raw.find('\r') != none) throw ParseError("End each line with LF or CR LF", row.line);
      if (!row.indent) legacy = false;
      else if (!legacy || row.indent != 2) continue;
      const auto colon = row.raw.find(':');
      const auto written = spaces(row.raw.substr(0, colon));
      const auto name = simple_key(written);
      if (colon != none && !row.indent && name == "pii_redaction") {
        legacy = without_comment(row.raw.substr(colon + 1)).empty();
        if (!legacy) policy_.written.extra = true;
        continue;
      }
      if (colon == none || name != "deny_paths") {
        if (colon != none && bad_blank(written)) {
          // A tab or control next to the key must not hide the list.
          auto key = written;
          while (!key.empty()) {
            const auto size = char_length(key, 0);
            if (key.front() != ' ' && !bad_blank(key.substr(0, size))) break;
            key.remove_prefix(size);
          }
          while (!key.empty()) {
            const auto at = char_before(key, key.size());
            if (key.back() != ' ' && !bad_blank(key.substr(at))) break;
            key = key.substr(0, at);
          }
          if (simple_key(key) == "deny_paths") throw ParseError("Use spaces around deny_paths", row.line);
        }
        if (row.indent || (name != "guards_spec" && name != "$schema")) policy_.written.extra = true;
        continue;
      }
      const auto setting = scan_line(row.raw, row.line);
      if (setting.colon == none) throw ParseError("Use a space after deny_paths:", row.line);
      if (setting.colon != colon) {
        policy_.written.extra = true;
        continue;
      }
      read_paths(row, spaces(setting.text.substr(colon + 1)));
    }
  }

  static std::string decision(std::string_view raw, std::size_t line) {
    const auto value = unquoted(raw, line);
    if (value != "ask" && value != "deny") throw ParseError("Choose ask or deny for this action", line);
    return value;
  }

  void read_action(const std::string& name, std::string_view rest, std::size_t line) {
    if (name.size() > 64 || name.front() < 'a' || name.front() > 'z' ||
        name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789_") != none) {
      throw ParseError("Start the action name with a lowercase letter and use up to 64 lowercase letters, digits or underscores", line);
    }
    ActionRule rule;
    if (rest.empty()) read_map("actions." + name, 4, &rule);
    else rule.decision = decision(rest, line);
    if (rule.decision.empty()) throw ParseError("Give " + name + " a decision of ask or deny", line);
    if (rule.commands.empty() && rule.tools.empty() &&
        !one_of(Words{"publish_package", "push_code", "deploy", "delete_data", "delete_files",
                      "spend_money", "post_public", "send_email", "send_message"}, name)) {
      throw ParseError("Give " + name + " at least one command or tool pattern", line);
    }
    policy_.actions.emplace(name, std::move(rule));
    policy_.action_order.push_back(name);
  }

  void read_map(const std::string& section, std::size_t indent, ActionRule* rule = nullptr) {
    std::set<std::string> seen;
    const bool tool = section == "vault_allow_tools";
    const bool redaction = section == "redaction" || section == "pii_redaction";
    while (next_ < rows_.size() && rows_[next_].indent >= indent) {
      const Row& row = rows_[next_++];
      const auto line = row.line;
      const auto setting = scan_line(row.raw, line);
      const auto text = setting.text;
      if (row.indent % 2 != 0) throw ParseError("Indentation must use multiples of 2 spaces", line);
      if (dash(text)) throw ParseError("Unexpected list item without a parent key", line);
      if (!setting.colon || setting.colon == none) throw ParseError("Malformed key-value line " + in_quotes(text), line);
      const auto name = spaces(text.substr(0, setting.colon));
      if (name.empty() || needs_quotes(name, false) || name[0] == '[' || ((tool || section == "actions") && no_text(name))) {
        throw ParseError("Write a plain key, or put its name in quotes", line);
      }
      const std::string key = unquoted(name, line);
      if (row.indent != indent) {
        if (row.indent == 2) throw ParseError("Indented key " + in_quotes(key) + " has no parent section", line);
        if (row.indent == 4) throw ParseError("Deeply indented key " + in_quotes(key) + " has no nested map parent", line);
        throw ParseError("Maximum nesting depth (4 spaces) exceeded", line);
      }
      if (spaces(key).empty() || one_of(Words{"__proto__", "prototype", "constructor"}, key)) {
        throw ParseError("Forbidden key " + in_quotes(key), line);
      }
      const std::string field = section.empty() ? key : section + "." + key;
      if (!seen.insert(key).second) throw ParseError("Duplicate key " + in_quotes(field), line);
      const auto rest = spaces(text.substr(setting.colon + 1));
      if (rule) {
        if (key == "decision") rule->decision = decision(rest, line);
        else if (key == "commands") rule->commands = read_list(row, rest, key, field);
        else if (key == "tools") rule->tools = read_list(row, rest, key, field);
        else throw ParseError("Use only decision, commands or tools under an action", line);
        continue;
      }
      if (section == "actions") {
        read_action(key, rest, line);
        continue;
      }
      if (!indent && key == "actions" && policy_.guards_spec != "1.1") {
        throw ParseError("actions needs guards_spec: \"1.1\"", line);
      }
      if (tool) {
        policy_.pii_redaction.vault_allow_tools[key] = read_list(row, rest, field, field);
        continue;
      }
      const bool known = !indent                   ? one_of(top_keys, key)
                         : section == "boundaries" ? one_of(boundary_keys, key)
                         : redaction               ? one_of(redaction_keys, key) || key == "deny_paths"
                                                   : one_of(premise_keys, key);
      if (!known) throw ParseError("Unknown " + (indent ? section : "top-level") + " key " + in_quotes(key), line);
      if (!indent) {
        if (seen.count("redaction") && seen.count("pii_redaction")) {
          throw ParseError("Use redaction alone, and put deny_paths at the top: pii_redaction is its older name", line);
        }
        if (seen.count("premise_guard") && seen.count("anti_gaslighting")) {
          throw ParseError("Use one of premise_guard and anti_gaslighting, and remove the other", line);
        }
      }
      if (key == "deny_paths") {
        if (section == "redaction") throw ParseError("Put deny_paths at the top of the file, outside redaction", line);
        read_paths(row, rest);
      } else if (one_of(Words{"presets", "categories", "allowlist", "denylist"}, key)) {
        auto& p = policy_.pii_redaction;
        auto list = read_list(row, rest, key, field);
        if (key == "categories") p.categories = std::move(list);
        else if (key == "presets") p.presets = std::move(list);
        else if (key == "allowlist") p.allowlist = std::move(list);
        else p.denylist = std::move(list);
      } else if (one_of(Words{"actions", "boundaries", "redaction", "pii_redaction", "premise_guard", "anti_gaslighting", "vault_allow_tools"}, key)) {
        if (rest == "{}") continue;
        if (!rest.empty()) {
          if (key == "vault_allow_tools") throw ParseError(field + " must map tool names to explicit argument-key arrays", line);
          throw ParseError(field + " must be a mapping", line);
        }
        if (next_ == rows_.size() || rows_[next_].indent <= indent) {
          if (next_ < rows_.size()) scan_line(rows_[next_].raw, rows_[next_].line);
          throw ParseError("Add settings under " + key + ", or remove the key", line);
        }
        try {
          read_map(key, indent + 2);
        } catch (const ParseError& wrong) {
          if ((key != "redaction" && key != "pii_redaction") || wrong.message().find(key) != none) throw;
          throw ParseError(key + ": " + std::string(wrong.message()), wrong.line());
        }
      } else {
        read_setting(section, key, rest, line);
      }
    }
  }

  void read_setting(const std::string& section, const std::string& key, std::string_view raw, std::size_t line) {
    if (key == "guards_spec") return read_version(raw, line);
    if (raw.empty()) throw ParseError("Write a value behind " + key + ":, or remove the key", line);
    if (needs_quotes(raw, false)) throw ParseError("Write one plain value behind " + key + ":, or put it in quotes", line);
    const std::string field = section.empty() ? key : section + "." + key;
    if (one_of(Words{"holdback_chars", "max_token_chars", "max_block_chars"}, key) &&
        raw.find_first_not_of("0123456789") != none) {
      throw ParseError("Expected positive integer for " + field, line);
    }
    const Value value = scalar(raw, line, "");
    const auto boolean = [&] {
      if (value.kind != Value::Kind::truth) throw ParseError("Expected boolean for " + field, line);
      return value.truth;
    };
    const auto length = [&](std::size_t low, std::size_t high) {
      if (value.kind != Value::Kind::number || value.number < 1) {
        throw ParseError("Expected positive integer for " + field, line);
      }
      if (value.number < static_cast<double>(low) || value.number > static_cast<double>(high)) {
        throw ParseError(field + " must be in [" + std::to_string(low) + ", " + std::to_string(high) + "]", line);
      }
      return static_cast<std::size_t>(value.number);
    };
    const auto choose = [&](Words known, const std::string& message) {
      if (value.kind != Value::Kind::text || !one_of(known, value.text)) {
        throw ParseError(message + in_quotes(value.text), line);
      }
      return value.text;
    };
    if (section.empty()) {
      if (key == "mode") policy_.mode = choose({"enforce", "dry-run"}, "Invalid mode ");
      else if (key == "preset") policy_.preset = choose({"coding-agent", "support-vault", "clinical-building-block", "custom"}, "Invalid preset ");
      else if (key == "allow_subdir_relax") policy_.allow_subdir_relax = boolean();
      else {
        if (value.kind != Value::Kind::text || spaces(value.text).empty() || no_text(raw)) {
          throw ParseError("Expected non-empty string for " + key, line);
        }
        if (key == "issuer") policy_.issuer = value.text;
        if (key == "license") policy_.license = value.text;
        if (key == "standard") policy_.standard = value.text;
      }
    } else if (section == "boundaries") {
      auto& b = policy_.boundaries;
      const std::string message = "Invalid " + field + " action ";
      if (key == "tool_call") b.tool_call = choose({"off", "flag", "block_secrets", "redact", "block"}, message);
      else if (key == "memory_write" && value.text == "verify_and_redact") b.memory_write = "redact";
      else {
        auto action = choose({"off", "flag", "redact", "block"}, message);
        if (key == "memory_write") b.memory_write = action;
        if (key == "input") b.input = action;
        if (key == "tool_output") b.tool_output = action;
        if (key == "stream_output") b.stream_output = action;
      }
    } else if (section == "redaction" || section == "pii_redaction") {
      auto& p = policy_.pii_redaction;
      if (key == "enabled") p.enabled = boolean();
      if (key == "code_diff_immunity") p.code_diff_immunity = boolean();
      if (key == "vault_enabled") p.vault_enabled = boolean();
      if (key == "holdback_chars") p.holdback_chars = length(64, 1024);
      if (key == "max_token_chars") p.max_token_chars = length(64, 16384);
      if (key == "max_block_chars") p.max_block_chars = length(256, 65536);
      if (key == "style") {
        p.style = choose({"placeholder", "indexed-placeholder", "mask", "hash", "category-tag"}, "Unknown " + section + " style ");
      }
    } else {
      auto& guard = policy_.premise_guard;
      if (key == "enabled") guard.enabled = boolean();
      if (key == "cue_gate") guard.cue_gate = boolean();
      if (key == "fail_open") guard.fail_open = boolean();
      if (key == "revisions") guard.revisions = choose({"allow", "deny"}, "Invalid " + field + " ");
      if (key == "min_confidence") {
        if (value.kind != Value::Kind::number || !(value.number >= 0 && value.number <= 1)) {
          throw ParseError(field + " must be in [0, 1]", line);
        }
        guard.min_confidence = value.number;
      }
    }
  }

  Policy policy_;
  std::vector<Row> rows_;
  std::size_t next_ = 0;
  std::size_t last_ = 0;
  std::size_t bad_byte_ = 0;
  std::size_t limit_ = 2048;
  bool opened_ = false;
  bool closed_ = false;
  bool has_version_ = false;
  std::optional<List> paths_[2];
};

// ---- Paths

// A pattern reads as in .gitignore: a name alone counts in every folder, a slash in front or inside ties it to the top, and
// one at the end means the folder with everything in it. A single name at the top keeps its slash in front, so that reading
// the result again changes nothing.
inline std::string normal_pattern(std::string_view pattern) {
  std::string path(pattern);
  std::replace(path.begin(), path.end(), '\\', '/');
  if (starts_with(path, "./")) path.erase(0, 1);
  const bool folder = path.size() > 1 && path.back() == '/';
  const std::string_view name = std::string_view(path).substr(0, path.size() - (folder ? 1 : 0));
  if (!path.empty() && name.find('/') == std::string_view::npos) path.insert(0, "**/");
  if (folder) {
    path += "**";
  } else if (starts_with(path, "/")) {
    return path;  // a file at the top keeps its slash
  }
  path.erase(0, (std::min)(path.find_first_not_of('/'), path.size()));
  return path == "**" || path.find('/') != std::string::npos ? path : '/' + path;
}

// A name such as .env.example stays open unless the pattern names its ending or closes the whole folder.
inline constexpr std::string_view shown_endings[] = {".example", ".sample", ".template", ".defaults",
                                                     ".dist",    ".schema", ".d.ts",     ".pub"};
inline bool left_open(std::string_view path, std::string_view normal) {
  if (normal == "**" || ends_with(normal, "/**")) return false;
  const auto ends = [](std::string_view text, std::string_view ending) {
    return text.size() >= ending.size() && to_lower(text.substr(text.size() - ending.size())) == ending;
  };
  for (const std::string_view ending : shown_endings) {
    if (ends(path, ending)) return !ends(normal, ending);
  }
  return false;
}

// "a/./b//../c" becomes "a/c".
inline std::string normal_path(std::string_view path, bool folder = false) {
  std::string all(path);
  std::replace(all.begin(), all.end(), '\\', '/');
  std::vector<std::string_view> names;
  const std::string_view text = all;
  for (std::size_t at = 0; at <= text.size();) {
    const std::size_t end = (std::min)(text.find('/', at), text.size());
    const std::string_view name = text.substr(at, end - at);
    at = end + 1;
    if (name.empty() || name == ".") continue;
    if (folder && name == "..") throw ParseError("Use a folder path without ..");
    if (name != "..") {
      names.push_back(name);
    } else if (!names.empty() && names.back() != "..") {
      names.pop_back();
    } else if (!starts_with(text, "/")) {
      names.push_back(name);
    }
  }
  std::string out;
  for (const std::string_view name : names) out += (out.empty() ? "" : "/") + std::string(name);
  return out;
}

// Goes through the path once and keeps all places in the pattern where it can be, so that no pattern takes long: the time
// grows with the length of the pattern times the length of the path. A pattern that fits a folder of the path closes the
// path, as in .gitignore.
inline bool fits_pattern(std::string_view path, std::string_view pattern, bool bytes) {
  enum class Part { letter, any_letter, name, anything, folders };
  struct Place {
    Part part;
    char32_t letter;
  };
  // Only A to Z have a second form in a path, on every system.
  const auto lowered = [](char32_t letter) -> char32_t { return letter < 0x80 ? lower(static_cast<unsigned char>(letter)) : letter; };
  std::string normal = normal_pattern(pattern);
  if (normal[0] == '/') normal.erase(0, 1);
  std::vector<Place> places;
  for (std::size_t at = 0; at < normal.size();) {
    const std::string_view rest = std::string_view(normal).substr(at);
    std::size_t length = 1;
    if (starts_with(rest, "**/")) {
      places.push_back({Part::folders, 0});  // (?:.*/)?
      length = 3;
    } else if (starts_with(rest, "**")) {
      places.push_back({Part::anything, 0});
      length = 2;
    } else if (rest[0] == '*') {
      places.push_back({Part::name, 0});
    } else if (rest[0] == '?') {
      places.push_back({Part::any_letter, 0});
    } else {
      length = bytes ? 1 : char_length(normal, at);
      places.push_back({Part::letter, lowered(bytes ? byte_at(normal, at) : code_point(normal, at, length))});
    }
    at += length;
  }

  // here[n]: the path so far fits the first n places. inside[n]: it is in the middle of the folders of place n.
  std::vector<bool> here(places.size() + 1, false);
  std::vector<bool> inside(places.size() + 1, false);
  const auto pass = [&](std::vector<bool>& now) {  // these places can also stand for nothing
    for (std::size_t n = 0; n < places.size(); ++n) {
      const Part part = places[n].part;
      if (now[n] && (part == Part::name || part == Part::anything || part == Part::folders)) now[n + 1] = true;
    }
  };
  here[0] = true;
  pass(here);
  for (std::size_t at = 0; at < path.size();) {
    const std::size_t length = bytes ? 1 : char_length(path, at);
    const char32_t letter = lowered(bytes ? byte_at(path, at) : code_point(path, at, length));
    std::vector<bool> next(places.size() + 1, false);
    for (std::size_t n = 0; n < places.size(); ++n) {
      const Part part = places[n].part;
      if (part == Part::folders) {
        if (here[n]) inside[n] = true;
        if (inside[n] && letter == '/') next[n + 1] = true;
        continue;
      }
      if (!here[n]) continue;
      if (part == Part::letter && places[n].letter == letter) next[n + 1] = true;
      if (part == Part::any_letter && letter != '/') next[n + 1] = true;
      if (part == Part::anything || (part == Part::name && letter != '/')) next[n] = true;
    }
    here.swap(next);
    pass(here);
    at += length;
    if (here[places.size()] && at < path.size() && path[at] == '/') return true;  // it fits a folder above the file
  }
  return here[places.size()] && !left_open(path, normal);
}

// ---- Two files together

inline std::vector<std::string> together(const std::vector<std::string>& a, const std::vector<std::string>& b) {
  std::vector<std::string> out;
  for (const auto* list : {&a, &b}) {
    for (const std::string& item : *list) {
      if (!contains(out, item)) out.push_back(item);
    }
  }
  return out;
}

inline std::vector<std::string> expanded(const PiiRedaction& redaction) {
  std::vector<std::string> out;
  const auto add = [&out](const auto& kinds) {
    for (const std::string_view kind : kinds) {
      if (!contains(out, kind)) out.emplace_back(kind);
    }
  };
  if (redaction.categories) {
    add(*redaction.categories);
    if (contains(out, "ENV_SECRET_ASSIGNMENT")) add(Words{"PASSWORD"});
    return out;
  }
  for (const std::string& preset : redaction.presets) {
    if (preset == "secrets") add(secret_kinds);
    if (preset == "financial") add(financial_kinds);
    if (preset == "clinical") add(clinical_kinds);
    if (preset == "pii") add(personal_kinds);
  }
  return out;
}

inline std::string stricter(const std::string& a, const std::string& b, Words from_weak_to_strict) {
  const auto rank = [&](const std::string& action) {
    return std::find(from_weak_to_strict.begin(), from_weak_to_strict.end(), action) - from_weak_to_strict.begin();
  };
  return rank(a) >= rank(b) ? a : b;
}

}  // namespace detail

inline std::vector<std::string> Policy::effective_categories() const {
  std::vector<std::string> out = detail::expanded(pii_redaction);
  if (!pii_redaction.denylist.empty() && !detail::contains(out, detail::own_word)) out.emplace_back(detail::own_word);
  return out;
}

inline Policy parse_policy(std::string_view markdown) { return detail::PolicyReader(markdown).read(); }

inline Policy parse_subfolder_policy(std::string_view markdown) { return detail::PolicyReader(markdown).read(true); }

inline ParseResult try_parse_policy(std::string_view markdown) noexcept {
  ParseResult result;
  try {
    try {
      result.policy = parse_policy(markdown);
    } catch (const ParseError& wrong) {
      result.line = wrong.line();
      result.error = wrong.what();
    }
  } catch (...) {
    result.policy.reset();
    result.error.assign("no memory", 9);  // short enough to need none
  }
  return result;
}

namespace detail {

inline std::string subfolder(std::string_view child_folder) {
  const std::string folder = normal_path(child_folder, true);
  if (starts_with(folder, "!") || folder.find_first_of("*?{}") != std::string::npos) {
    throw ParseError("Use a literal folder name without *, ?, braces or a leading !");
  }
  return folder;
}

inline Policy join(const Policy& parent, const Policy& child, const std::string& folder) {
  Policy out = parent;
  if (child.written.defaults || child.pii_redaction.deny_paths.empty()) return out;
  std::vector<std::string> below;
  for (const std::string& pattern : child.pii_redaction.deny_paths) {
    detail::PolicyReader::check_pattern(pattern, 0);
    const std::string normal = detail::normal_pattern(pattern);
    below.push_back(folder.empty() ? normal : folder + '/' + normal.substr(detail::starts_with(normal, "/") ? 1 : 0));
  }
  out.pii_redaction.deny_paths = detail::unique_paths(parent.pii_redaction.deny_paths, below);
  out.written.defaults = false;
  return out;
}

}  // namespace detail

inline Policy merge_policies(const Policy& parent, const Policy& child, std::string_view child_folder) {
  return detail::join(parent, child, detail::subfolder(child_folder));
}

inline Policy merge_policies(const Policy& parent, std::string_view child_markdown, std::string_view child_folder) {
  const std::string folder = detail::subfolder(child_folder);
  return detail::join(parent, parse_subfolder_policy(child_markdown), folder);
}

inline Policy merge_policies(const Policy& parent, const Policy& child) {
  return merge_policies(parent, child, "");
}

inline Policy combine_policies(const Policy& parent, const Policy& child) {
  Policy out = parent;
  if (child.guards_spec == "1.1") out.guards_spec = "1.1";
  // Policies made by callers may have rules without a recorded file order.
  if (!parent.actions.empty() || !child.actions.empty()) {
    std::set<std::string> names;
    out.action_order.clear();
    for (const Policy* source : {&parent, &child}) {
      for (const auto& name : source->action_order) {
        if (source->actions.count(name) && names.insert(name).second) out.action_order.push_back(name);
      }
      for (const auto& entry : source->actions) {
        if (names.insert(entry.first).second) out.action_order.push_back(entry.first);
      }
    }
    for (const auto& [name, rule] : child.actions) {
      auto [it, added] = out.actions.emplace(name, rule);
      if (added) continue;
      auto& current = it->second;
      if (rule.decision == "deny") current.decision = "deny";
      current.commands = detail::together(current.commands, rule.commands);
      current.tools = detail::together(current.tools, rule.tools);
    }
  }
  out.allow_subdir_relax = false;
  out.written = Written();
  if (child.mode == "enforce") out.mode = "enforce";
  if (child.preset == "custom") out.preset = "custom";

  const Boundaries& a = parent.boundaries;
  const Boundaries& b = child.boundaries;
  const detail::Words text = {"off", "flag", "redact", "block"};
  out.boundaries.input = detail::stricter(a.input, b.input, text);
  out.boundaries.tool_output = detail::stricter(a.tool_output, b.tool_output, text);
  out.boundaries.stream_output = detail::stricter(a.stream_output, b.stream_output, text);
  out.boundaries.memory_write =
      detail::stricter(a.memory_write, b.memory_write, {"off", "flag", "redact", "verify_and_redact", "block"});
  // One file stops secrets, the other takes personal data out: only "block" does both.
  const bool both = (a.tool_call == "block_secrets" && b.tool_call == "redact") ||
                    (a.tool_call == "redact" && b.tool_call == "block_secrets");
  out.boundaries.tool_call =
      both ? "block" : detail::stricter(a.tool_call, b.tool_call, {"off", "flag", "block_secrets", "redact", "block"});

  PiiRedaction& pii = out.pii_redaction;
  const PiiRedaction& lower = child.pii_redaction;
  if (pii.categories || lower.categories) {
    // A preset with a denylist brings its kind with it, as in the other versions.
    std::vector<std::string> upper_kinds = pii.categories ? detail::expanded(pii) : parent.effective_categories();
    std::vector<std::string> lower_kinds = lower.categories ? detail::expanded(lower) : child.effective_categories();
    pii.categories = detail::together(upper_kinds, lower_kinds);
  }
  pii.enabled = pii.enabled || lower.enabled;
  pii.presets = detail::together(pii.presets, lower.presets);
  pii.code_diff_immunity = pii.code_diff_immunity && lower.code_diff_immunity;
  pii.holdback_chars = (std::max)(pii.holdback_chars, lower.holdback_chars);
  pii.max_token_chars = (std::max)(pii.max_token_chars, lower.max_token_chars);
  pii.max_block_chars = (std::max)(pii.max_block_chars, lower.max_block_chars);
  pii.vault_enabled = pii.vault_enabled && lower.vault_enabled;
  pii.deny_paths = detail::unique_paths(pii.deny_paths, lower.deny_paths);
  pii.denylist = detail::together(pii.denylist, lower.denylist);
  const auto in_both = [](const std::vector<std::string>& list, const std::vector<std::string>& other) {
    std::vector<std::string> kept;
    for (const std::string& item : list) {
      if (detail::contains(other, item)) kept.push_back(item);
    }
    return kept;
  };
  pii.allowlist = in_both(lower.allowlist, parent.pii_redaction.allowlist);
  pii.vault_allow_tools.clear();
  for (const auto& [tool, keys] : parent.pii_redaction.vault_allow_tools) {
    const auto other = lower.vault_allow_tools.find(tool);
    if (other == lower.vault_allow_tools.end()) continue;
    std::vector<std::string> kept = in_both(keys, other->second);
    if (!kept.empty()) pii.vault_allow_tools[tool] = std::move(kept);
  }

  PremiseGuard& guard = out.premise_guard;
  const PremiseGuard& guard_below = child.premise_guard;
  guard.enabled = guard.enabled || guard_below.enabled;
  guard.cue_gate = guard.cue_gate && guard_below.cue_gate;
  guard.min_confidence = (std::min)(guard.min_confidence, guard_below.min_confidence);
  if (guard_below.revisions == "deny") guard.revisions = "deny";
  guard.fail_open = guard.fail_open && guard_below.fail_open;
  return out;
}

inline bool match_deny_path(std::string_view path, const std::vector<std::string>& patterns) {
  const std::string normal = detail::normal_path(path);
  const bool bytes = !detail::valid_utf8(path);
  bool matched = false;
  for (const auto& pattern : patterns) {
    detail::PolicyReader::check_pattern(pattern, 0);
    if (!matched && !normal.empty()) matched = detail::fits_pattern(normal, pattern, bytes);
  }
  return matched;
}

inline std::string convert_guardrails(std::string_view markdown) {
  using detail::PolicyReader;
  if (detail::starts_with(markdown, "\xEF\xBB\xBF")) markdown.remove_prefix(3);  // a byte order mark
  std::string source;
  for (std::size_t at = 0; at < markdown.size(); ++at) {
    if (markdown.substr(at, 2) != "\r\n") source += markdown[at];
  }
  std::string_view body = source;
  std::string mode = "enforce";
  std::vector<std::string> paths = PiiRedaction().deny_paths;
  // A pattern of the old file, in the form that this format reads. One that would close nothing is a mistake there too.
  const auto taken = [&paths](const std::vector<std::string>& patterns, std::size_t line) {
    for (const std::string& pattern : patterns) {
      PolicyReader::check_pattern(pattern, line);
      paths = detail::together(paths, {detail::normal_pattern(pattern)});
    }
  };
  const auto after = [](std::string_view line, std::string_view key) { return PolicyReader::without_comment(line.substr(key.size())); };
  if (detail::starts_with(body, "---\n")) {
    std::vector<std::string_view> head;
    std::string_view rest = body.substr(4);
    bool closed = false;
    while (!rest.empty() && !closed) {
      const std::size_t end = (std::min)(rest.find('\n'), rest.size());
      const std::string_view line = detail::trim(rest.substr(0, end));
      rest.remove_prefix((std::min)(end + 1, rest.size()));
      closed = line == "---";
      if (!closed) head.push_back(line);
    }
    if (!closed) head.clear();
    if (closed) body = rest;
    bool in_paths = false;
    for (std::size_t n = 0; n < head.size(); ++n) {
      const std::string_view line = head[n];
      if (detail::starts_with(line, "mode:")) {
        const detail::Value value = PolicyReader::scalar(after(line, "mode:"), n + 2, "");
        if (value.text == "enforce" || value.text == "dry-run") mode = value.text;
        in_paths = false;
      } else if (detail::starts_with(line, "deny_paths:")) {
        const detail::Value value = PolicyReader::scalar(after(line, "deny_paths:"), n + 2, "");
        in_paths = value.text.empty() && value.kind == detail::Value::Kind::text;
        if (value.kind == detail::Value::Kind::list) taken(value.list, n + 2);
      } else if (in_paths && detail::starts_with(line, "- ")) {
        const detail::Value value = PolicyReader::scalar(line.substr(2), n + 2, "");
        if (value.kind != detail::Value::Kind::text) throw ParseError("Invalid deny_paths item in source policy", n + 2);
        taken({value.text}, n + 2);
      } else if (!line.empty() && line[0] != '#') {
        in_paths = false;
      }
    }
  }
  // The new file says only what differs from the defaults, in the short form: ".env" for "**/.env".
  std::string out = "---\nguards_spec: \"1.0\"\nmode: " + mode + "\ndeny_paths:\n";
  for (const std::string& path : paths) {
    const bool any_folder = detail::starts_with(path, "**/") && path.find('/', 3) == std::string::npos;
    out += "  - \"";
    for (const char c : std::string_view(path).substr(any_folder ? 3 : 0)) out += c == '"' ? std::string("\\\"") : std::string{c};
    out += "\"\n";
  }
  body = detail::trim(body);
  out += "---\n\n";
  out += body.empty() ? "# Guardrails for this repository\n\nNever print a value from a file that `deny_paths` matches." : body;
  out += '\n';
  parse_policy(out);  // throws when the result is no right GUARDS.md
  return out;
}

}  // namespace guards

#endif  // GUARDS_HPP_INCLUDED
