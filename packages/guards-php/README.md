# GUARDS.md for PHP

Reads a [GUARDS.md](https://www.guards.md/) file (v1.3.7), says whether a path is closed, and takes keys, passwords and personal data out of text, also while a model is still writing it. For PHP 8.1 and newer, without other packages.

`actions` is read and handed to your program as data. This library does not stop a call.

## Install

Copy `src/Guards.php` into your project under `src/`. Save this as `example.php` next to the `src` directory and run `php example.php` with PHP 8.1 or newer.

```php
<?php
require_once __DIR__ . '/src/Guards.php';

use GuardsMd\Guards;

$policy = Guards::parsePolicy(<<<'POLICY'
---
guards_spec: "1.0"
pii_redaction:
  deny_paths:
    - "**/.env"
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
