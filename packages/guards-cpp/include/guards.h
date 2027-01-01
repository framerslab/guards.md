/* guards.h: guards.hpp for C, and for every language that can call C.
 *
 * Link the library guards_c (CMake: guards::c). Texts are UTF-8 and come with a length; they need no zero at the end.
 * Every function that can fail gives back a code. What the library makes, it also frees: call the free function that is
 * named with it. A policy can be read by several threads at once. A stream belongs to one thread at a time.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef GUARDS_H_INCLUDED
#define GUARDS_H_INCLUDED

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
  GUARDS_OK = 0,
  GUARDS_WRONG_FILE = 1,     /* the GUARDS.md has a mistake in it */
  GUARDS_WRONG_ARGUMENT = 2, /* a pointer is NULL that must not be */
  GUARDS_NO_MEMORY = 3,
  GUARDS_FAILED = 4          /* a stream that ran out of memory; reset it to go on */
};

typedef struct guards_policy guards_policy;
typedef struct guards_stream guards_stream;

/* A text that the library made, with a zero behind it. Free it with guards_text_free. */
typedef struct guards_text {
  char *data;
  size_t length;
} guards_text;

/* One thing that was found, with its place in the text in bytes. `category` stays valid, it is not to be freed. */
typedef struct guards_detection {
  const char *category;
  int is_secret;
  size_t start;
  size_t end;
} guards_detection;

/* The version, such as "1.5.2". */
const char *guards_version(void);

/* Reads the text of a GUARDS.md file. On GUARDS_WRONG_FILE `error` says what is wrong and in which line; it can be NULL. */
int guards_policy_parse(const char *markdown, size_t length, guards_policy **policy, guards_text *error);

/* Reads only the closed files listed in a GUARDS.md below the top. Use the result with guards_policy_merge. */
int guards_policy_parse_subfolder(const char *markdown, size_t length, guards_policy **policy, guards_text *error);

/* The policy for a folder that has a GUARDS.md of its own below the one at the top: the upper policy with the patterns of
 * the lower file behind its own. `child_folder` is the folder of the lower file as seen from the top, such as "apps/pay".
 * An empty folder means the top. A bad folder gives GUARDS_WRONG_FILE. The error text is optional. */
int guards_policy_merge(const guards_policy *parent, const guards_policy *child, const char *child_folder, size_t length,
                        guards_policy **merged, guards_text *error);

/* Everything the file says, as JSON, with the names that the shared test cases use, such as piiRedaction.denyPaths. */
int guards_policy_json(const guards_policy *policy, guards_text *json);

void guards_policy_free(guards_policy *policy);

/* Sets `closed` to 1 when one of the deny_paths patterns closes this path, and to 0 when none does. */
int guards_match_deny_path(const guards_policy *policy, const char *path, size_t length, int *closed);

/* Gives the text back with a mark in place of each key, password and piece of personal data. Without a policy (NULL) all
 * detectors are on. */
int guards_redact(const guards_policy *policy, const char *text, size_t length, guards_text *redacted);

/* Finds without changing anything. Free the list with guards_detections_free. */
int guards_scan(const guards_policy *policy, const char *text, size_t length, guards_detection **found, size_t *count);

/* A text that arrives in pieces. Push gives back what can go out now, which is often nothing. Flush ends the text and gives
 * back the rest; the next push starts a new text. Reset starts again and drops what was held back. */
int guards_stream_new(const guards_policy *policy, guards_stream **stream);
int guards_stream_push(guards_stream *stream, const char *piece, size_t length, guards_text *ready);
int guards_stream_flush(guards_stream *stream, guards_text *rest);
int guards_stream_reset(guards_stream *stream);
void guards_stream_free(guards_stream *stream);

/* Each of these takes NULL too. guards_text_free frees the text, not the struct, and sets it to nothing. */
void guards_text_free(guards_text *text);
void guards_detections_free(guards_detection *found);

#ifdef __cplusplus
}
#endif

#endif /* GUARDS_H_INCLUDED */
