// A made-up key that arrives in two pieces, and two paths.
#include <guards.hpp>

#include <iostream>

int main() {
  const guards::Policy policy = guards::parse_policy(R"(---
guards_spec: "1.0"
pii_redaction:
  deny_paths:
    - "**/.env"
---
)");

  guards::StreamRedactor redactor(policy);
  for (const char* chunk : {"sk-" "proj-" "9K8mN7pQ6rS5tU4v", "W3xY2zA1bC0dE9fG8hJ7kL6m"}) std::cout << redactor.push(chunk);
  std::cout << redactor.flush() << "\n";

  for (const char* path : {".env", "src/index.ts"}) {
    const bool blocked = guards::match_deny_path(path, policy.pii_redaction.deny_paths);
    std::cout << path << ": " << (blocked ? "blocked" : "allowed") << "\n";
  }
}
