// Takes keys and personal data out of a reply while the model writes it.
#include <guards.hpp>

#include <iostream>

int main() {
  // A made-up key that arrives in two pieces, as tokens do.
  const char* const pieces[] = {"Use sk-", "proj-9K8mN7pQ6rS5tU4v", "W3xY2zA1bC0dE9fG8hJ7kL6m and write",
                                " to alice@company.rs."};
  guards::StreamRedactor redactor;  // or guards::StreamRedactor redactor(policy);
  for (const char* piece : pieces) std::cout << redactor.push(piece);
  std::cout << redactor.flush() << "\n";
}
