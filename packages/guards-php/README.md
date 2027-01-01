# GUARDS.md for PHP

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

## Subfolders

Pass the two parsed files and the child folder relative to the repository root to
`Guards::mergePolicies($parent, $child, 'apps/pay')`. A child rule for `ledger.csv` then covers only
`apps/pay` and its subfolders. The parent keeps its settings. A child with no
`deny_paths` adds nothing. Put settings such as `mode` and `redaction` in the root file.

The parsed array includes `_sourceLines` so the merger can tell which keys the child supplied.
