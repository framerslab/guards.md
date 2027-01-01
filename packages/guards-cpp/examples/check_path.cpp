// Asks a GUARDS.md whether a model may read a file.
#include <guards.hpp>

#include <iostream>

int main() {
  const guards::ParseResult result = guards::try_parse_policy(R"(---
guards_spec: "1.0"
pii_redaction:
  deny_paths:
    - "**/.env"
    - secrets/
---
)");
  if (!result) {
    std::cerr << result.error << "\n";  // closed until the file is right
    return 1;
  }
  for (const char* path : {".env", "src/../secrets/stripe.json", "src/main.cpp"}) {
    const bool closed = guards::match_deny_path(path, result.policy->pii_redaction.deny_paths);
    std::cout << path << ": " << (closed ? "blocked" : "allowed") << "\n";
  }
}
