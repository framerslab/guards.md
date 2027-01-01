# GUARDS.md for PHP

The library passes `actions` (1.1) to your program. It does not stop commands itself.

## Install

Copy `src/Guards.php` into your project under `src/`. Save this as `example.php` next to the `src` directory and run `php example.php` with PHP 8.1 or newer.

```php
<?php
require_once __DIR__ . '/src/Guards.php';

use GuardsMd\Guards;

$policy = Guards::parsePolicy(<<<'POLICY'
---
guards_spec: "1.0"
deny_paths:
  - ".env"
---
POLICY);
$chunks = [
    'sk-' . 'proj-' . '9K8mN7pQ6rS5tU4v',
    'W3xY2zA1bC0dE9fG8hJ7kL6m',
];
$safe = Guards::guardStream($chunks, $policy);
echo implode('', iterator_to_array($safe, false)), PHP_EOL;

foreach (['.env', 'src/index.ts'] as $path) {
    $closed = $policy['piiRedaction']['denyPaths'];
    $blocked = Guards::matchDenyPath($path, $closed);
    echo $path, ': ', ($blocked ? 'blocked' : 'allowed'), PHP_EOL;
}
```

```text
[OPENAI_KEY_REDACTED]
.env: blocked
src/index.ts: allowed
```

An invalid pattern raises `GuardsMd\GuardsPolicyParseException` even when you
call `Guards::matchDenyPath` directly. The matcher compares each name that
cannot be decoded as UTF-8 byte by byte.

From this package directory in the repository, run `php test_guards.php` for
the package tests and all 268 shared cases.

## Subfolders

Parse the root file and pass the child file's Markdown directly to
`Guards::mergePolicies($parent, $childMarkdown, 'apps/pay')`.
The folder is relative to the project root. A child rule for `ledger.csv` covers
only `apps/pay` and its subfolders. Omit the folder to add the child's
patterns at the project root.

The merge reads `deny_paths` first, then adds any new patterns from
`pii_redaction.deny_paths`. It ignores all other child settings, including the
version. Only the root supplies defaults. A child with no front matter or no list
adds nothing. An unreadable list closes that folder until the file is fixed.
The merge rejects a folder with `*`, `?`, braces, a backslash, a leading `!`
or a `..` path component. Brackets and parentheses are literal.

If you already parsed the child, the merge also accepts its array with `_sourceLines`.
