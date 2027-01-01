// guards-md: looks for mistakes in GUARDS.md files, and takes keys, passwords and personal data out of what goes through it.
// The words and the exit codes are those of the other guards-md programs.

#include <guards.hpp>

#include "conformance.hpp"
#include "json.hpp"

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#else
#include <unistd.h>
#endif

#ifdef GUARDS_MD_FIXTURES
// Made by CMake from conformance/guards-md-v1/fixtures.json, so that verify-conformance works everywhere.
extern const unsigned char guards_md_fixtures[];
extern const unsigned long guards_md_fixtures_size;
#endif

namespace fs = std::filesystem;
using guards_md::Json;

namespace {

void print(std::FILE* out, const std::string& text) { std::fwrite(text.data(), 1, text.size(), out); }

int print_help() {
  print(stdout, "guards-md v" + std::string(guards::version) +
                    " (C++ CLI)\n\n"
                    "Usage:\n"
                    "  guards-md check [dir] [--dir <path>] [--json]\n"
                    "  guards-md redact [--dir <path>] [--keep-ansi]\n"
                    "  guards-md verify-conformance [file]\n"
                    "  guards-md --version\n"
                    "  guards-md --help\n");
  return 0;
}

int unknown_option(const std::string& option, const std::string& command) {
  print(stderr, "Unknown option \"" + option + "\" for " + command + "\n");
  return 1;
}

std::optional<std::string> read_file(const fs::path& path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) return std::nullopt;
  return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

// A path for people and for JSON, from u8string(), which is a std::string in C++17 and a std::u8string in C++20. string() would
// throw on Windows when a name has a letter that the code page lacks.
template <class Text>
std::string utf8(const Text& text) {
  return std::string(text.begin(), text.end());
}

fs::path full_path(const fs::path& path) {
  std::error_code error;
  const fs::path out = fs::absolute(path, error).lexically_normal();
  return error ? path : out;
}

// Without the slash that "folder/" leaves at the end.
fs::path folder(const fs::path& path) {
  const fs::path out = full_path(path);
  return out.has_filename() || !out.has_relative_path() ? out : out.parent_path();
}

// "--dir x" and "--dir=x".
bool takes_dir(const std::vector<std::string>& args, std::size_t& n, fs::path& dir) {
  if (args[n] == "--dir" && n + 1 < args.size()) {
    dir = folder(args[++n]);
    return true;
  }
  if (args[n].compare(0, 6, "--dir=") == 0) {
    dir = folder(args[n].substr(6));
    return true;
  }
  return false;
}

// ---- check

std::vector<fs::path> guards_files(const fs::path& root) {
  const std::vector<fs::path> left_out = {".git",   "node_modules", "dist",        "build", ".next", "coverage",
                                          ".turbo", ".cache",       "__pycache__", ".venv", "venv"};
  std::vector<fs::path> out;
  std::error_code error;
  fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied, error);
  for (; !error && it != fs::recursive_directory_iterator(); it.increment(error)) {
    std::error_code ignored;
    const fs::path name = it->path().filename();
    if (it->is_directory(ignored)) {
      if (std::find(left_out.begin(), left_out.end(), name) != left_out.end()) it.disable_recursion_pending();
    } else if (name == "GUARDS.md") {
      out.push_back(it->path());
    }
  }
  std::sort(out.begin(), out.end(), [](const fs::path& a, const fs::path& b) {
    const auto depth = [](const fs::path& path) { return std::distance(path.begin(), path.end()); };
    return depth(a) != depth(b) ? depth(a) < depth(b) : a < b;
  });
  return out;
}

int check(const std::vector<std::string>& args) {
  fs::path root = folder(".");
  bool json = false;
  for (std::size_t n = 0; n < args.size(); ++n) {
    if (takes_dir(args, n, root)) continue;
    if (args[n] == "--json") {
      json = true;
    } else if (args[n].empty() || args[n][0] != '-') {
      root = folder(args[n]);
    } else {
      return unknown_option(args[n], "check");
    }
  }

  const std::vector<fs::path> files = guards_files(root);
  std::vector<std::string> errors;
  if (files.empty()) errors.push_back("No GUARDS.md found");
  std::map<fs::path, guards::Policy> by_folder;
  Json policies;
  policies.kind = Json::Kind::list;
  for (const fs::path& file : files) {
    const std::string name = utf8(file.lexically_relative(root).generic_u8string());
    const std::optional<std::string> text = read_file(file);
    if (!text) {
      errors.push_back(name + ": cannot be read");
      continue;
    }
    const guards::ParseResult result = guards::try_parse_policy(*text);
    if (!result) {
      errors.push_back(name + ": " + result.error);
      continue;
    }
    // The nearest file above counts as well.
    guards::Policy policy = *result.policy;
    for (fs::path above = file.parent_path(); above != root && above.has_relative_path();) {
      above = above.parent_path();
      const auto found = by_folder.find(above);
      if (found == by_folder.end()) continue;
      policy = guards::merge_policies(found->second, policy);
      break;
    }
    Json summary = Json::object();
    summary.set("file", Json::of(std::string_view(name))).set("mode", Json::of(std::string_view(policy.mode)));
    summary.set("boundaries", guards_md::boundaries_json(policy.boundaries));
    summary.set("denyPathsCount", Json::of(static_cast<double>(policy.pii_redaction.deny_paths.size())));
    summary.set("vaultEnabled", Json::of(policy.pii_redaction.vault_enabled));
    policies.list.push_back(summary);
    by_folder[file.parent_path()] = std::move(policy);
  }

  const std::string where = utf8(root.u8string());
  if (json) {
    Json report = Json::object();
    report.set("ok", Json::of(errors.empty())).set("rootDir", Json::of(std::string_view(where)));
    report.set("filesChecked", Json::of(static_cast<double>(files.size())));
    report.set("errors", Json::of(errors)).set("policies", policies);
    std::string out;
    guards_md::write_json(out, report);
    print(stdout, out + "\n");
  } else if (errors.empty()) {
    print(stdout, "PASS: Verified " + std::to_string(files.size()) + " GUARDS.md file(s) under " + where + "\n");
  } else {
    print(stderr, "FAIL: " + std::to_string(errors.size()) + " error(s) in GUARDS.md files under " + where + "\n");
    for (const std::string& error : errors) print(stderr, "  - " + error + "\n");
  }
  return errors.empty() ? 0 : 1;
}

// ---- redact

// The policy for a folder: its own GUARDS.md with those above it, up to the top of the repository. The search stops below the
// home folder and the folder for temporary files.
guards::Policy policy_for(const fs::path& dir) {
  std::error_code error;
  fs::path here = fs::weakly_canonical(dir, error);
  if (error) here = dir;
  const auto real = [](const fs::path& path) {
    std::error_code ignored;
    const fs::path out = fs::weakly_canonical(path, ignored);
    return ignored ? path : folder(out);
  };
  const fs::path temporary = real(fs::temp_directory_path(error));
  const char* const home = std::getenv(
#ifdef _WIN32
      "USERPROFILE"
#else
      "HOME"
#endif
  );
  const fs::path own = home == nullptr || *home == '\0' ? fs::path() : real(home);

  std::vector<fs::path> chain = {here};
  while (!fs::exists(chain.back() / ".git", error)) {
    const fs::path above = chain.back().parent_path();
    if (above == chain.back() || above.empty() || above == temporary || above == own) break;
    chain.push_back(above);
  }
  std::optional<guards::Policy> policy;
  for (auto place = chain.rbegin(); place != chain.rend(); ++place) {
    const fs::path file = *place / "GUARDS.md";
    if (!fs::exists(file, error)) continue;
    const std::optional<std::string> text = read_file(file);
    if (!text) throw std::runtime_error("cannot read " + utf8(file.u8string()));
    const guards::Policy next = guards::parse_policy(*text);
    policy = policy ? guards::merge_policies(*policy, next) : next;
  }
  return policy.value_or(guards::Policy());
}

// Reads what is there, and waits only when there is nothing. So text goes on as it comes.
int read_some(char* buffer, unsigned size) {
#ifdef _WIN32
  return _read(_fileno(stdin), buffer, size);
#else
  for (;;) {
    const auto count = ::read(STDIN_FILENO, buffer, size);
    if (count >= 0 || errno != EINTR) return static_cast<int>(count);
  }
#endif
}

// False when nobody reads any more, or when the text cannot be written.
bool write_all(const std::string& text) {
  return std::fwrite(text.data(), 1, text.size(), stdout) == text.size() && std::fflush(stdout) == 0;
}

int redact(const std::vector<std::string>& args) {
  fs::path dir = folder(".");
  bool keep_ansi = false;
  for (std::size_t n = 0; n < args.size(); ++n) {
    if (takes_dir(args, n, dir)) continue;
    if (args[n] != "--keep-ansi") return unknown_option(args[n], "redact");
    keep_ansi = true;
  }
#ifdef _WIN32
  _setmode(_fileno(stdin), _O_BINARY);
  _setmode(_fileno(stdout), _O_BINARY);
#endif
#ifdef SIGPIPE
  std::signal(SIGPIPE, SIG_IGN);
#endif

  guards::StreamOptions options;
  try {
    options = guards::StreamOptions::from_policy(policy_for(dir));
  } catch (const std::exception& error) {
    print(stderr, "Malformed GUARDS.md: " + std::string(error.what()) + "\n");
    return 2;
  }
  options.scan_options.strip_ansi = options.scan_options.enabled && !keep_ansi;
  guards::StreamRedactor redactor(options);

  const auto failed = [](const char* what) {
    const int reason = errno;
    if (reason == EPIPE) return 0;  // the program behind it has read enough
    print(stderr, "redact I/O error: " + std::string(what) + ": " + std::strerror(reason) + "\n");
    return 1;
  };
  std::vector<char> buffer(4096);
  for (;;) {
    const int count = read_some(buffer.data(), static_cast<unsigned>(buffer.size()));
    if (count < 0) return failed("read");
    if (count == 0) break;
    if (!write_all(redactor.push(std::string_view(buffer.data(), static_cast<std::size_t>(count))))) return failed("write");
  }
  return write_all(redactor.flush()) ? 0 : failed("write");
}

// ---- verify-conformance

int verify_conformance(const std::vector<std::string>& args) {
  fs::path file;
  for (std::size_t n = 0; n < args.size(); ++n) {
    if (args[n] == "--fixtures" && n + 1 < args.size()) {
      file = full_path(args[++n]);
    } else if (args[n].compare(0, 11, "--fixtures=") == 0) {
      file = full_path(args[n].substr(11));
    } else if (!args[n].empty() && args[n][0] != '-' && file.empty()) {
      file = full_path(args[n]);
    } else {
      return unknown_option(args[n], "verify-conformance");
    }
  }
  std::string name;
  std::optional<std::string> text;
#ifdef GUARDS_MD_FIXTURES
  if (file.empty()) {
    name = "embedded:conformance/guards-md-v1/fixtures.json";
    text = std::string(guards_md_fixtures, guards_md_fixtures + guards_md_fixtures_size);
  }
#endif
  if (!text) {
    if (file.empty()) file = full_path("conformance/guards-md-v1/fixtures.json");
    name = utf8(file.u8string());
    text = read_file(file);
  }
  if (!text) {
    print(stderr, "Fixtures file not found: " + name + "\n");
    return 1;
  }

  guards_md::Report report;
  try {
    report = guards_md::verify_conformance(guards_md::read_json(*text));
  } catch (const std::exception& error) {
    print(stderr, "Malformed fixtures JSON: " + std::string(error.what()) + "\n");
    return 1;
  }
  if (!report.failures.empty()) {
    print(stderr, "CONFORMANCE FAIL (" + std::to_string(report.failures.size()) + " failure(s)):\n");
    for (const std::string& failure : report.failures) print(stderr, "  - " + failure + "\n");
    return 1;
  }
  if (report.passed == 0) {
    print(stderr, "Incomplete conformance fixtures in " + name + "\n");
    return 1;
  }
  print(stdout, "CONFORMANCE PASS: " + std::to_string(report.passed) + " checks verified against " + name + "\n");
  return 0;
}

int run(const std::vector<std::string>& args) {
  const std::string command = args.empty() ? "--help" : args[0];
  const std::vector<std::string> rest(args.begin() + (args.empty() ? 0 : 1), args.end());
  if (command == "-h" || command == "--help" || command == "help") return print_help();
  if (command == "-v" || command == "--version" || command == "version") {
    print(stdout, std::string(guards::version) + "\n");
    return 0;
  }
  if (command == "check") return check(rest);
  if (command == "redact") return redact(rest);
  if (command == "verify-conformance") return verify_conformance(rest);
  print(stderr, "Unknown subcommand \"" + command + "\"\n");
  return 1;
}

}  // namespace

int main(int argc, char** argv) {
  try {
    return run(std::vector<std::string>(argv + (argc > 0 ? 1 : 0), argv + argc));
  } catch (const std::exception& error) {
    print(stderr, "guards-md: " + std::string(error.what()) + "\n");
    return 1;
  }
}
