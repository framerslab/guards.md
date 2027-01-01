# GUARDS.md for C++

Reads a [GUARDS.md](https://www.guards.md/) file, says whether a path is closed, and takes keys, passwords and personal data out of text, also while a model is writing it. One header for C++17 and newer, without other libraries. It is for programs that run a model themselves or call one: local inference, desktop apps, games, devices.

[Set it up step by step](https://www.guards.md/docs/)

It reads GUARDS.md 1.0. `mode` and `boundaries` are read and handed to your program as data: the library does not stop a call.

The library passes `actions` (1.1) to your program. It does not stop commands on its own.

To set up a coding agent, use `npx guards-md init --hooks`; this package is for your own program.

## Install

Copy [`guards.hpp`](./include/guards.hpp) into your project, and include it:

```bash
curl -LO https://raw.githubusercontent.com/framerslab/guards.md/master/packages/guards-cpp/include/guards.hpp
```

Or let CMake 3.18 or newer fetch it:

```cmake
include(FetchContent)
FetchContent_Declare(guards
  GIT_REPOSITORY https://github.com/framerslab/guards.md.git
  GIT_TAG master
  SOURCE_SUBDIR packages/guards-cpp)
FetchContent_MakeAvailable(guards)

target_link_libraries(your_program PRIVATE guards::guards)
```

`add_subdirectory` works too, and so does `find_package(guards)` after `cmake --install`.

## Example

```cpp
// A made-up key that arrives in two pieces, and two paths.
#include <guards.hpp>

#include <iostream>

int main() {
  const guards::Policy policy = guards::parse_policy(R"(---
guards_spec: "1.0"
deny_paths:
  - ".env"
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
```

```text
[OPENAI_KEY_REDACTED]
.env: blocked
src/index.ts: allowed
```

## Is this path closed?

```cpp
// Asks a GUARDS.md whether a model may read a file.
#include <guards.hpp>

#include <iostream>

int main() {
  const guards::ParseResult result = guards::try_parse_policy(R"(---
guards_spec: "1.0"
deny_paths:
  - ".env"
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
```

```text
.env: blocked
src/../secrets/stripe.json: blocked
src/main.cpp: allowed
```

`parse_policy` does the same and throws a `guards::ParseError` that names the line. The path is compared as text. When links can lead to a closed file, hand over what `std::filesystem::weakly_canonical` makes of the path, relative to the top of your project.

A pattern that fits a folder closes everything in it, as in `.gitignore`: `secrets` closes `secrets/a` and `app/secrets/b/c`. The letters A to Z match in either case, and every other character matches only itself.

A file that is made to be shown, such as `.env.example`, is closed only by a pattern that ends in its ending, such as `*.example`, or by one that closes the folder it is in, such as `secrets`, `config/**` or `**` alone. `.env.*` and `config/*` leave it open. The endings are `.example`, `.sample`, `.template`, `.defaults`, `.dist`, `.schema`, `.d.ts` and `.pub`.

The list is `policy.pii_redaction.deny_paths`, whether the file has `deny_paths` at the top or, as files from before 1.0 was final, under `pii_redaction`. `redaction` in the file is read into `policy.pii_redaction` too.

## A GUARDS.md in a subfolder

Only the two lists of closed files count in a subfolder. The reader takes `deny_paths` at the top of the file first, then any new entries under `pii_redaction.deny_paths`. It skips other settings, including the version. A file with no header or no list adds nothing.

```cpp
const guards::Policy top = guards::parse_policy(text_of_the_file_at_the_top);
const guards::Policy policy = guards::merge_policies(top, text_of_apps_pay_GUARDS_md, "apps/pay");
```

`ledger.csv` in the lower file becomes `apps/pay/**/ledger.csv`. The upper file keeps its mode, boundaries and redaction settings. If the folder or list is invalid, `merge_policies` throws `guards::ParseError`. Refuse calls that reach that folder until the error is fixed.

To read the lower file separately, use `guards::parse_subfolder_policy(text)` or `guards_policy_parse_subfolder` in C. With a parsed policy, use `guards::merge_policies(top, lower, "apps/pay")`. The two-argument call `guards::merge_policies(top, lower)` adds the lower list at the top.

## A reply in pieces

```cpp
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
```

```text
Use [OPENAI_KEY_REDACTED] and write to [EMAIL].
```

The pieces can be cut anywhere, also in the middle of a character. The last 256 characters are held back until it is sure that no secret starts in them, and a key that has begun waits for its end. `flush` gives back the rest and starts a new text, `reset` drops it. Call `flush` in a statement of its own, as here: in `redactor.push(text) + redactor.flush()` C++ leaves open which of the two runs first.

For a text that is there as a whole: `guards::redact(text)` or `guards::redact(text, policy)`. `guards::scan(text)` only says what it found, and where.

## From C, Swift, Zig and others

[`guards.h`](./include/guards.h) has the same as plain C functions. Link `guards::c`.

```c
/* The same from C. Link guards::c. */
#include <guards.h>

#include <stdio.h>
#include <string.h>

int main(void) {
  const char *markdown = "---\nguards_spec: \"1.0\"\ndeny_paths: [\".env\"]\n---\n";
  const char *text = "DB_PASSWORD=Tr0ub4dor&3!xK#9 for alice@company.rs";
  guards_policy *policy = NULL;
  guards_text out = {NULL, 0};
  int closed = 1;

  if (guards_policy_parse(markdown, strlen(markdown), &policy, &out) != GUARDS_OK) {
    fprintf(stderr, "%s\n", out.data ? out.data : "no memory");
    guards_text_free(&out);
    return 1;
  }
  if (guards_match_deny_path(policy, "app/.env", 8, &closed) == GUARDS_OK) {
    printf("app/.env: %s\n", closed ? "blocked" : "allowed");
  }
  if (guards_redact(policy, text, strlen(text), &out) == GUARDS_OK) printf("%s\n", out.data);
  guards_text_free(&out);
  guards_policy_free(policy);
  return 0;
}
```

```text
app/.env: blocked
DB_PASSWORD=[PASSWORD_REDACTED] for [EMAIL]
```

## What to know

- It finds the 36 kinds of keys and personal data that the [specification](https://www.guards.md/spec/) names, by their form. It does not find names of people or companies. Put your own words into `denylist`.
- Two threads can use two objects at once. One object belongs to one thread at a time.
- The patterns are those of the JavaScript version, and the time grows with the length of the text. In a few places this library takes out more: a card number with its date or another number beside it (`4111 1111 1111 1111 12/28`), a second IBAN behind the first, everything behind the first line of a private key when its last line is missing, and the rest of a secret that another one covers in part.

## The program

CMake also builds `guards-md`:

```bash
# Look for mistakes in every GUARDS.md of the repository
guards-md check .

# Take secrets out of what a command prints
your-command | guards-md redact
```

## Test it

The program includes the [shared cases](../../conformance/guards-md-v1/fixtures.json). The tests also run the examples above.

```bash
git clone https://github.com/framerslab/guards.md.git
cmake -S guards.md/packages/guards-cpp -B build
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

## License

Apache-2.0, made by [Framers Lab](https://www.guards.md/about/).
