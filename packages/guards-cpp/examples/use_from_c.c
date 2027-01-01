/* The same from C. Link guards::c. */
#include <guards.h>

#include <stdio.h>
#include <string.h>

int main(void) {
  const char *markdown = "---\nguards_spec: \"1.0\"\npii_redaction:\n  deny_paths: [\"**/.env\"]\n---\n";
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
