// The C interface. No exception leaves it.

#include <guards.h>
#include <guards.hpp>

#include "conformance.hpp"
#include "json.hpp"

#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <new>
#include <string>
#include <string_view>
#include <vector>

struct guards_policy {
  guards::Policy policy;
};

struct guards_stream {
  guards::StreamRedactor redactor;
  bool failed = false;
};

namespace {

// Runs something and turns an exception into a code.
template <typename Run>
int guarded(Run run) noexcept {
  try {
    return run();
  } catch (const std::bad_alloc&) {
    return GUARDS_NO_MEMORY;
  } catch (...) {
    return GUARDS_FAILED;
  }
}

// A text of length 0 can come with NULL.
bool is_text(const char* text, std::size_t length) { return text != nullptr || length == 0; }
std::string_view view(const char* text, std::size_t length) {
  return length == 0 ? std::string_view() : std::string_view(text, length);
}

int give(guards_text* out, std::string_view text) {
  out->data = static_cast<char*>(std::malloc(text.size() + 1));
  if (out->data == nullptr) return GUARDS_NO_MEMORY;
  if (!text.empty()) std::memcpy(out->data, text.data(), text.size());
  out->data[text.size()] = '\0';
  out->length = text.size();
  return GUARDS_OK;
}

guards::ScanOptions options_of(const guards_policy* policy) {
  return policy == nullptr ? guards::ScanOptions() : guards::ScanOptions::from_policy(policy->policy);
}

// After a failure a piece of the text is missing, so what comes next could be read wrongly. Nothing goes out until a reset.
template <typename Run>
int streamed(guards_stream* stream, guards_text* out, Run run) noexcept {
  if (stream == nullptr || out == nullptr) return GUARDS_WRONG_ARGUMENT;
  *out = guards_text();
  if (stream->failed) return GUARDS_FAILED;
  const int code = guarded([&] { return give(out, run(stream->redactor)); });
  stream->failed = code != GUARDS_OK;
  return code;
}

// Makes a policy. A mistake in a file becomes GUARDS_WRONG_FILE, with its words in `error` when that is there.
template <typename Make>
int made(guards_policy** policy, guards_text* error, Make make) noexcept {
  *policy = nullptr;
  if (error != nullptr) *error = guards_text();
  return guarded([&] {
    try {
      *policy = new guards_policy{make()};
      return static_cast<int>(GUARDS_OK);
    } catch (const guards::ParseError& wrong) {
      if (error != nullptr && give(error, wrong.what()) != GUARDS_OK) return static_cast<int>(GUARDS_NO_MEMORY);
      return static_cast<int>(GUARDS_WRONG_FILE);
    }
  });
}

}  // namespace

const char* guards_version(void) { return guards::version.data(); }

int guards_policy_parse(const char* markdown, size_t length, guards_policy** policy, guards_text* error) {
  if (policy == nullptr || !is_text(markdown, length)) return GUARDS_WRONG_ARGUMENT;
  return made(policy, error, [&] { return guards::parse_policy(view(markdown, length)); });
}

int guards_policy_parse_subfolder(const char* markdown, size_t length, guards_policy** policy, guards_text* error) {
  if (policy == nullptr || !is_text(markdown, length)) return GUARDS_WRONG_ARGUMENT;
  return made(policy, error, [&] { return guards::parse_subfolder_policy(view(markdown, length)); });
}

int guards_policy_merge(const guards_policy* parent, const guards_policy* child, const char* child_folder, size_t length,
                        guards_policy** merged, guards_text* error) {
  const bool all = parent != nullptr && child != nullptr && merged != nullptr;
  if (!all || !is_text(child_folder, length)) return GUARDS_WRONG_ARGUMENT;
  return made(merged, error, [&] { return guards::merge_policies(parent->policy, child->policy, view(child_folder, length)); });
}

int guards_policy_json(const guards_policy* policy, guards_text* json) {
  if (policy == nullptr || json == nullptr) return GUARDS_WRONG_ARGUMENT;
  *json = guards_text();
  return guarded([&] {
    std::string out;
    guards_md::write_json(out, guards_md::policy_json(policy->policy));
    return give(json, out);
  });
}

void guards_policy_free(guards_policy* policy) { delete policy; }

int guards_match_deny_path(const guards_policy* policy, const char* path, size_t length, int* closed) {
  if (policy == nullptr || closed == nullptr || !is_text(path, length)) return GUARDS_WRONG_ARGUMENT;
  *closed = 1;  // also when this fails
  return guarded([&] {
    *closed = guards::match_deny_path(view(path, length), policy->policy.pii_redaction.deny_paths) ? 1 : 0;
    return GUARDS_OK;
  });
}

int guards_redact(const guards_policy* policy, const char* text, size_t length, guards_text* redacted) {
  if (redacted == nullptr || !is_text(text, length)) return GUARDS_WRONG_ARGUMENT;
  *redacted = guards_text();
  return guarded([&] { return give(redacted, guards::redact(view(text, length), options_of(policy))); });
}

int guards_scan(const guards_policy* policy, const char* text, size_t length, guards_detection** found, size_t* count) {
  if (found == nullptr || count == nullptr || !is_text(text, length)) return GUARDS_WRONG_ARGUMENT;
  *found = nullptr;
  *count = 0;
  return guarded([&] {
    const std::vector<guards::Detection> all = guards::scan(view(text, length), options_of(policy));
    if (all.empty()) return static_cast<int>(GUARDS_OK);
    auto* const list = static_cast<guards_detection*>(std::malloc(all.size() * sizeof(guards_detection)));
    if (list == nullptr) return static_cast<int>(GUARDS_NO_MEMORY);
    for (std::size_t n = 0; n < all.size(); ++n) {
      // The names are literals in guards.hpp, so there is a zero behind each of them.
      list[n] = guards_detection{all[n].category.data(), all[n].is_secret ? 1 : 0, all[n].start, all[n].end};
    }
    *found = list;
    *count = all.size();
    return static_cast<int>(GUARDS_OK);
  });
}

int guards_stream_new(const guards_policy* policy, guards_stream** stream) {
  if (stream == nullptr) return GUARDS_WRONG_ARGUMENT;
  *stream = nullptr;
  return guarded([&] {
    *stream = policy == nullptr ? new guards_stream() : new guards_stream{guards::StreamRedactor(policy->policy), false};
    return GUARDS_OK;
  });
}

int guards_stream_push(guards_stream* stream, const char* piece, size_t length, guards_text* ready) {
  if (!is_text(piece, length)) return GUARDS_WRONG_ARGUMENT;
  return streamed(stream, ready, [&](guards::StreamRedactor& redactor) { return redactor.push(view(piece, length)); });
}

int guards_stream_flush(guards_stream* stream, guards_text* rest) {
  return streamed(stream, rest, [](guards::StreamRedactor& redactor) { return redactor.flush(); });
}

int guards_stream_reset(guards_stream* stream) {
  if (stream == nullptr) return GUARDS_WRONG_ARGUMENT;
  stream->redactor.reset();
  stream->failed = false;
  return GUARDS_OK;
}

void guards_stream_free(guards_stream* stream) { delete stream; }

void guards_text_free(guards_text* text) {
  if (text == nullptr) return;
  std::free(text->data);
  *text = guards_text();
}

void guards_detections_free(guards_detection* found) { std::free(found); }
