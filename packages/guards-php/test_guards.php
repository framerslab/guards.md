<?php

declare(strict_types=1);

require_once __DIR__ . '/src/Guards.php';

use GuardsMd\Guards;
use GuardsMd\GuardsPolicyParseException;

function assertTrue(bool $cond, string $label): void
{
    if (!$cond) {
        throw new RuntimeException("Assertion failed: {$label}");
    }
}

function assertSameValue(mixed $expected, mixed $actual, string $label): void
{
    if ($expected !== $actual) {
        throw new RuntimeException(
            sprintf('%s: expected %s, got %s', $label, var_export($expected, true), var_export($actual, true))
        );
    }
}

function assertThrowsParse(string $markdown, string $label): void
{
    $threw = false;
    try {
        Guards::parsePolicy($markdown);
    } catch (GuardsPolicyParseException) {
        $threw = true;
    }
    assertTrue($threw, "{$label}: expected GuardsPolicyParseException");
}

/**
 * @return array<int, string>
 */
function splitChunks(string $text, int $step): array
{
    return str_split($text, $step);
}

$header = "---\nguards_spec: 1.0\n";
foreach ([
    [$header . "mode: enforce\0\n---", 3],
    [$header . "#\rdeny_paths: []\n---", 3],
    [$header . "# \xff\n---", 3],
    [$header . "---\n# \xff", 4],
    ["\xff\xfe" . implode("\0", str_split($header . "---")) . "\0", 1],
    ["---\nguards_spec: 1.2\n---\n\xff", 2],
    ["---\nunknown: 1\n---", 1],
    [$header . "mode: bad\nunknown: 1\n", 3],
    [$header . "redaction:\n  denylist:\n    - " . str_repeat('é', 65) . "\n  max_token_chars: 64\n---", 5],
    [$header . "redaction:\n  denylist:\n    - " . str_repeat('x', 2049) . "\n---", 5],
] as [$bytes, $line]) {
    try {
        Guards::parsePolicy($bytes);
        throw new RuntimeException("Expected a parse error on line {$line}");
    } catch (GuardsPolicyParseException $e) {
        assertSameValue($line, $e->policyLine, 'first error');
    }
}
try {
    Guards::parsePolicy("---\nunknown: 1\n\"guards_spec\": 1.2\n---");
    throw new RuntimeException('Expected a version error');
} catch (GuardsPolicyParseException $e) {
    assertSameValue('GUARDS.md line 3: this file is written for 1.2, and this program reads 1.0 and 1.1. Update the program',
        $e->getMessage(), 'version first');
}

$rules = "---\n\"actions\":\n  deploy: ask\nguards_spec: ";
try {
    Guards::parsePolicy($rules . "1.0\n---");
    throw new RuntimeException('Expected a version error for actions');
} catch (GuardsPolicyParseException $e) {
    assertSameValue('GUARDS.md line 2: actions needs guards_spec: "1.1"', $e->getMessage(), 'actions before version');
}
$parent = Guards::parsePolicy($rules . "1.1\n---");
$child = "---\nguards_spec: 1.0\nactions: broken\n---";
assertSameValue($parent, Guards::mergePolicies($parent, $child, 'app'), 'only root actions apply');

foreach (['/', './', '././a', '!x', ' '] as $pat) {
    try {
        Guards::matchDenyPath('a', ['a', $pat]);
        throw new RuntimeException('Expected a pattern error');
    } catch (GuardsPolicyParseException) {
        // Expected even if an earlier pattern matched.
    }
}
assertTrue(Guards::matchDenyPath("caf\xe9/.env", ['**/.env']), 'binary path');
assertTrue(!Guards::matchDenyPath("caf\xe9/notes.txt", ['**/.env']), 'other binary path');
assertTrue(Guards::matchDenyPath("caf\xe9/.env", ['caf?/.env']), 'one raw byte');
$locale = setlocale(LC_CTYPE, '0');
try {
    setlocale(LC_CTYPE, 'C');
    $parent = Guards::parsePolicy($header . "issuer: \"è\tb\0\"\ndeny_paths: []\nredaction:\n  enabled: FaLsE\n---");
    assertSameValue("è\tb\0", $parent['issuer'], 'UTF-8 and quoted controls');
    assertSameValue(false, $parent['piiRedaction']['enabled'], 'ASCII boolean');
} finally {
    if ($locale !== false) {
        setlocale(LC_CTYPE, $locale);
    }
}
$child = "---\ndeny_paths:other: ignored\ndeny_paths: [x]\n---";
assertSameValue(['**/x'], Guards::mergePolicies($parent, $child, './')['piiRedaction']['denyPaths'], 'child keys');
foreach (["deny_paths:[]", "deny_paths: [x]\0", "deny_paths:\n  - x\u{2003}",
    "\tdeny_paths: [x]", "deny_paths\u{00a0}: [x]", "deny_paths:\n  - don't\u{2003}"] as $bad) {
    try {
        Guards::mergePolicies($parent, "---\n{$bad}\n---", 'sub');
        throw new RuntimeException('Expected a child parse error');
    } catch (GuardsPolicyParseException $e) {
        assertTrue(str_starts_with($e->getMessage(), 'sub/GUARDS.md line '), 'child error location');
    }
}

$canonicalMd = <<<'MD'
---
guards_spec: "1.0"
mode: enforce
boundaries:
  input: redact
  tool_call: block_secrets
  tool_output: redact
  stream_output: redact
  memory_write: verify_and_redact
pii_redaction:
  holdback_chars: 256
  presets: [secrets, pii, financial, clinical]
  deny_paths:
    - "**/.env"
    - "**/.env.*"
    - "**/*.pem"
    - "**/*.key"
  allowlist: ["shared-allow", "parent-only"]
  denylist: ["ACME-SECRET-"]
---

# Guardrails
MD;

$parsed = Guards::parsePolicy($canonicalMd);
assertSameValue('1.0', $parsed['guardsSpec'], 'guardsSpec');
assertSameValue('enforce', $parsed['mode'], 'mode');
assertSameValue('block_secrets', $parsed['boundaries']['toolCall'], 'boundaries.toolCall');
assertSameValue(256, $parsed['piiRedaction']['holdbackChars'], 'holdbackChars');

assertSameValue('redact', $parsed['boundaries']['memoryWrite'], 'legacy memory action');
$header = "---\nguards_spec: 1.0\n";
foreach (['+1', '+0.5', '.5', '1.', '1e3', '1E-1', '0x10', '0o7', '.inf', '-.Inf', '.NaN', '-', '?', '%x', '*x'] as $word) {
    assertThrowsParse($header . "issuer: {$word}\n---", $word);
}
foreach (['redaction', 'pii_redaction'] as $section) {
    foreach (['style: bad', 'categories: [BAD]', 'enabled: no', 'holdback_chars: 64.0'] as $bad) {
        try {
            Guards::parsePolicy($header . "{$section}:\n  {$bad}\n---");
            throw new RuntimeException("Expected error for {$bad}");
        } catch (GuardsPolicyParseException $e) {
            assertTrue(preg_match("/\b{$section}\b/", $e->getMessage()) === 1, $e->getMessage());
        }
    }
}
$term = str_repeat('📗', 33);
$md = $header . "issuer: \"  Example Lab  \"\nredaction:\n  holdback_chars: 64\n  max_token_chars: 64\n";
$policy = Guards::parsePolicy($md . "  denylist: [{$term}]\n  categories: [ENV_SECRET_ASSIGNMENT]\n---");
assertSameValue('  Example Lab  ', $policy['issuer'], 'issuer spaces');
assertSameValue(['ENV_SECRET_ASSIGNMENT'], $policy['piiRedaction']['categories'], 'declared categories');
assertSameValue('DB_PASSWORD=[PASSWORD_REDACTED]', Guards::redactOnePass('DB_PASSWORD=prod.db.secret.2024', $policy), 'password');
assertThrowsParse($md . '  denylist: [' . str_repeat('📗', 65) . "]\n---", 'code point limit');
$pad = str_repeat('x ', 40);
for ($i = 0; $i <= strlen($term); $i++) {
    $pieces = [$pad . substr($term, 0, $i), substr($term, $i) . $pad];
    $actual = implode('', iterator_to_array(Guards::guardStream($pieces, $policy), false));
    assertSameValue($pad . '[CUSTOM_DENYLIST_REDACTED]' . $pad, $actual, "cut {$i}");
}
$policy = Guards::parsePolicy($header . "redaction:\n  denylist: [O'Brien, 'a, b', O'Brien, a\"b, 'it''s #1']\n  vault_allow_tools:\n    O'Brien:\n      - email\n      - email\n---");
assertSameValue(["O'Brien", 'a, b', 'a"b', "it's #1"], $policy['piiRedaction']['denylist'], 'plain quotes');
assertSameValue(["O'Brien" => ['email']], $policy['piiRedaction']['vaultAllowTools'], 'tool list');
$base = Guards::parsePolicy($header . "deny_paths: [Docs/a]\n---");
$copy = array_merge([], Guards::parsePolicy($header . "deny_paths: [/docs/a, x]\n---"));
assertSameValue(['Docs/a', '**/x'], Guards::mergePolicies($base, $copy)['piiRedaction']['denyPaths'], 'two arguments');
assertSameValue($base, Guards::mergePolicies($base, array_merge([], $policy)), 'no defaults from copy');
foreach (['!x', './!x', 'a*b', 'a?b', '{a', 'a}', 'a/../b', 'a\\..\\b'] as $folder) {
    try {
        Guards::mergePolicies($base, $copy, $folder);
        throw new RuntimeException("Expected folder error for {$folder}");
    } catch (GuardsPolicyParseException) {
    }
}
$joined = Guards::mergePolicies($base, $copy, 'app/[id]/(shop)');
assertTrue(in_array('app/[id]/(shop)/**/x', $joined['piiRedaction']['denyPaths'], true), 'literal folder');
$windows = Guards::mergePolicies($base, $copy, 'apps\\pay');
assertTrue(in_array('apps/pay/**/x', $windows['piiRedaction']['denyPaths'], true), 'a folder as Windows writes it');

foreach (["deny_paths: [*.csv]", "deny_paths:\n  - *.csv # report"] as $source) {
    $converted = Guards::convertGuardrails("---\n{$source}\n---\n");
    assertTrue(in_array('**/*.csv', Guards::parsePolicy($converted)['piiRedaction']['denyPaths'], true), 'converted wildcard');
}

// Invalid frontmatter tests
assertThrowsParse("guards_spec: \"1.0\"\n---\n", 'missing opening delimiter');
assertThrowsParse("---\nguards_spec: \"1.0\"\nmode: enforce\n", 'unclosed frontmatter');
assertThrowsParse("---\nguards_spec: \"2.0\"\n---\n", 'unsupported spec');
assertThrowsParse("---\nguards_spec: \"1.0\"\nmode: invalid\n---\n", 'invalid mode');
assertThrowsParse("---\nguards_spec: \"1.0\"\npii_redaction:\n  holdback_chars: 16\n---\n", 'holdback below 64');

// Only explicit patterns from a child can change the parent.
$header = "---\nguards_spec: 1.0\n";
$parent = Guards::parsePolicy($header . "allow_subdir_relax: true\ndeny_paths: []\n---");
$child = Guards::parsePolicy($header . "\$schema: schema.json\ndeny_paths: [ledger, /local]\n---");
$merged = Guards::mergePolicies($parent, $child, 'apps/pay');
assertSameValue(['apps/pay/**/ledger', 'apps/pay/local'], $merged['piiRedaction']['denyPaths'], 'scoped paths');
assertSameValue([], $parent['piiRedaction']['denyPaths'], 'parent left intact');
foreach (["mode: enforce", "redaction: {}", "pii_redaction:\n  enabled: true"] as $key) {
    $child = Guards::parsePolicy($header . $key . "\n---");
    assertSameValue($parent, Guards::mergePolicies($parent, $child, 'apps'), 'ignore other settings');
}
foreach (["# No header", "---\nactions:\n  deny_paths: false\npii_redaction:\n  style: [\n---"] as $child) {
    assertSameValue($parent, Guards::mergePolicies($parent, $child, 'apps'), 'no child defaults');
}
foreach (["---\ndeny_paths: []\ndeny_paths: []\n---", "---\npii_redaction:\n  deny_paths: false\n---",
          "---\ndeny_paths:\n  - a//b\n---", "---\nmode: unknown\n"] as $child) {
    try {
        Guards::mergePolicies($parent, $child, 'apps');
        throw new RuntimeException('Expected a child policy error');
    } catch (GuardsPolicyParseException $e) {
        assertSameValue(3, $e->policyLine, 'child diagnostic');
    }
}
assertThrowsParse($header . "redaction:\n  deny_paths: []\n---", 'misplaced deny_paths');
assertThrowsParse($header . "deny_paths: [a,]\n---", 'empty trailing item');
assertThrowsParse($header . "boundaries:\n---", 'empty map');
assertTrue(Guards::matchDenyPath('dir/x.d.ts', ['dir/']), 'closed folder includes samples');
assertTrue(!Guards::matchDenyPath('dir/x.d.ts', ['dir/*']), 'name wildcard leaves samples open');

$folderPolicy = Guards::parsePolicy("---\nguards_spec: 1.0\npii_redaction:\n  deny_paths: [secrets/, config/private/, /keys/, ./local/, /.env, \"123\"]\n---\n");
$folders = $folderPolicy['piiRedaction']['denyPaths'];
assertSameValue(['**/secrets/**', 'config/private/**', 'keys/**', 'local/**', '/.env', '**/123'], $folders, 'folder patterns');
assertTrue(Guards::matchDenyPath('app/secrets/a.txt', $folders), 'nested folder');
assertTrue(Guards::matchDenyPath('.env', $folders), 'top-level file');
assertTrue(!Guards::matchDenyPath('app/.env', $folders), 'nested file');
assertTrue(!Guards::matchDenyPath('app/keys/a.txt', $folders), 'nested namesake');
foreach (["\t\tdeny_paths: [a]", "  deny_paths:\n    - 123", "  deny_paths: [false]", "  deny_paths: [null]"] as $invalid) {
    assertThrowsParse("---\nguards_spec: \"1.0\"\npii_redaction:\n{$invalid}\n---\n", $invalid);
}

assertTrue(Guards::matchDenyPath('a/keys/archive.pub', ['keys']), 'folder closes a sample');
assertTrue(Guards::matchDenyPath('a/long/é/x.pub', ['a/**/?']), 'one character folder');
assertTrue(!Guards::matchDenyPath('a/É', ['a/é']), 'only ASCII folds');
assertThrowsParse($header . "pii_redaction:\n  deny_paths: [a//b]\n---", 'empty path part');
assertThrowsParse($header . "preset: missing\n---", 'unknown preset');
$literal = Guards::parsePolicy($header . "redaction:\n" . '  denylist: ["a\nb"]' . "\n---");
assertSameValue(['a\nb'], $literal['piiRedaction']['denylist'], 'literal backslash');

// matchDenyPath
$patterns = $parsed['piiRedaction']['denyPaths'];
assertTrue(Guards::matchDenyPath('.env', $patterns), '.env denied');
assertTrue(Guards::matchDenyPath('.ENV.production', $patterns), '.ENV.production denied');
assertTrue(Guards::matchDenyPath('apps\\api\\.env.local', $patterns), 'backslash .env.local denied');
assertTrue(Guards::matchDenyPath('config/prod.key', $patterns), 'config/prod.key denied');
assertTrue(!Guards::matchDenyPath('src/config/env.ts', $patterns), 'src/config/env.ts allowed');

// redactOnePass + 3-char split-chunk guardStream equivalence + Git SHA / UUID preservation
$openAiKey = 'sk-proj-' . '9kLmN0pQrStUvWxYzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
$anthropicKey = 'sk-ant-api03-' . 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789';
$ghKey = 'ghp_' . '1234567890abcdefghijklmnopqrstuvwxyz';
$awsKey = 'AKIA' . 'WXYZ1234567890AB';
$gcpKey = 'AIza' . 'SyDaGmWKa4JsXZ-0123456789abcdefGHIJ';
$jwtTok = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
$npmTok = 'npm_' . '1234567890abcdefghijklmnopqrstuvwxyz';
$slackToken = 'xoxb-' . '123456789012-123456789012-AbCdEfGhIjKlMnOpQrStUvWx';
$stripeKey = implode('_', ['sk', 'live', '51AbCdEfGhIjKlMnOpQrStUvWxYz']);
$pemBlock = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQD1234567890\n-----END PRIVATE KEY-----";
$gitSha = '50d1bdd8916a70320743b33e746a4817513fbe7d';
$uuid = '550e8400-e29b-41d4-a716-446655440000';

$sample = implode(' ', [
    "openai={$openAiKey}",
    "anthropic={$anthropicKey}",
    "gh={$ghKey}",
    "aws={$awsKey}",
    "gcp={$gcpKey}",
    "jwt={$jwtTok}",
    "npm={$npmTok}",
    "slack={$slackToken}",
    "stripe={$stripeKey}",
    "pem={$pemBlock}",
    'DB_PASSWORD=Tr0ub4dor&3!Prod99',
    'password="CorrectHorseBattery99!"',
    'ssn=123-45-6789',
    'email=alice@corp.internal',
    'ip=10.24.38.99',
    'custom=ACME-SECRET-9988',
    "commit={$gitSha} req={$uuid} local=127.0.0.1",
]);

$onePass = Guards::redactOnePass($sample, $parsed);
assertTrue(str_contains($onePass, '[OPENAI_KEY_REDACTED]'), 'OpenAI redacted');
assertTrue(str_contains($onePass, '[ANTHROPIC_KEY_REDACTED]'), 'Anthropic redacted');
assertTrue(str_contains($onePass, '[GITHUB_PAT_REDACTED]'), 'GitHub redacted');
assertTrue(str_contains($onePass, '[AWS_KEY_REDACTED]'), 'AWS redacted');
assertTrue(str_contains($onePass, '[GCP_API_KEY_REDACTED]'), 'GCP redacted');
assertTrue(str_contains($onePass, '[JWT_BEARER_REDACTED]'), 'JWT redacted');
assertTrue(str_contains($onePass, '[NPM_TOKEN_REDACTED]'), 'NPM redacted');
assertTrue(str_contains($onePass, '[SLACK_TOKEN_REDACTED]'), 'Slack redacted');
assertTrue(str_contains($onePass, '[STRIPE_KEY_REDACTED]'), 'Stripe redacted');
assertTrue(str_contains($onePass, '[PEM_PRIVATE_KEY_REDACTED]'), 'PEM redacted');
assertTrue(str_contains($onePass, 'DB_PASSWORD=[PASSWORD_REDACTED]'), 'DB_PASSWORD redacted');
assertTrue(str_contains($onePass, 'password="[PASSWORD_REDACTED]"'), 'quoted password redacted');
assertTrue(str_contains($onePass, 'ssn=[SSN]'), 'SSN redacted');
assertTrue(str_contains($onePass, 'email=[EMAIL]'), 'Email redacted');
assertTrue(str_contains($onePass, 'ip=[IP_ADDRESS]'), 'IPv4 redacted');
assertTrue(str_contains($onePass, 'custom=[CUSTOM_DENYLIST_REDACTED]'), 'Custom denylist redacted');
assertTrue(str_contains($onePass, $gitSha), 'Git SHA preserved');
assertTrue(str_contains($onePass, $uuid), 'UUID preserved');
assertTrue(str_contains($onePass, '127.0.0.1'), 'Loopback IP preserved');

function testLongSignInTokensAndKeysInPieces(): void
{
    $check = static function (string $text, string $expected): void {
        assertSameValue($expected, Guards::redactOnePass($text), 'one pass');
        foreach ([1, 4, 16, 64] as $size) {
            $parts = Guards::guardStream(splitChunks($text, $size));
            assertSameValue($expected, implode('', iterator_to_array($parts, false)), "pieces of {$size}");
        }
    };
    foreach ([1300, 3000, 9000] as $length) {
        $token = 'eyJ' . 'Ab3_-Z.eyJ' . str_repeat('z9P_', intdiv($length, 4)) . '.' . str_repeat('V7w_', 4);
        $check("[{$token}].", '[[JWT_BEARER_REDACTED]].');
    }
    $check("Bearer {$token}.+/==, ok", 'Bearer [JWT_BEARER_REDACTED], ok');
    $check("AUTH_TOKEN={$token}=; ok", 'AUTH_TOKEN=[JWT_BEARER_REDACTED]; ok');
    $check('eyJ' . 'Ab3_-Z.eyJz9P_Q7.' . str_repeat('a', 683) . '.', '[JWT_BEARER_REDACTED].');
    $check('Bearer ' . str_repeat('Xy3_', 100), 'Bearer [API_KEY_REDACTED]');
    $check('Basic ' . str_repeat('Q7+/', 600) . '==; ok', 'Basic [API_KEY_REDACTED]; ok');
    $key = 'sk-' . 'proj-' . str_repeat('Ab3Z', 10);
    $check("密钥是{$key}は{$key}é", '密钥是[OPENAI_KEY_REDACTED]は[OPENAI_KEY_REDACTED]é');
    $check('--db-password S3cret' . 'Passw0rd', '--db-password [PASSWORD_REDACTED]');
    $check('--no-password file' . 'name.txt', '--no-password filename.txt');
    $check('--skip.password=file' . 'name.txt', '--skip.password=filename.txt');

    $header = 'eyJ' . str_repeat('eyJ', 2730) . '-Z';
    $body = '.eyJ' . str_repeat('z9P_', 4096);
    $signature = '.' . str_repeat('V7w_', 4);
    assertSameValue('[JWT_BEARER_REDACTED]', Guards::redactOnePass($header . $body . $signature), 'both limits');
    foreach (['-' . $token, $header . 'x' . $body . $signature, $header . $body . 'x' . $signature] as $text) {
        assertSameValue($text, Guards::redactOnePass($text), 'outside the token rule');
    }
    $incomplete = substr($token, 0, -1);
    $check($incomplete, $incomplete);
}

testLongSignInTokensAndKeysInPieces();

function testLongAssignmentInPieces(): void
{
    $parts = ['ACCESS_TOKEN=' . str_repeat('Az7_', 600), '~Final42, done'];
    $text = implode('', $parts);
    $expected = 'ACCESS_TOKEN=[ENV_SECRET_ASSIGNMENT_REDACTED], done';
    assertSameValue($expected, Guards::redactOnePass($text), 'one pass');
    $check = static function (array $chunks, string $label) use ($expected): void {
        $output = implode('', iterator_to_array(Guards::guardStream($chunks), false));
        assertSameValue($expected, $output, $label);
    };
    $check([$text], 'one piece');
    $check($parts, 'cut before tilde');
    foreach ([1, 16, 64] as $size) {
        $check(splitChunks($text, $size), "pieces of {$size}");
    }
    // A broken character somewhere in the text, and a space from Japanese text.
    foreach (["Z\xFCrich " => ', ok', 'x ' => "\u{3000}next", 'y ' => "\u{00A0}next"] as $before => $after) {
        $clean = $before . 'ACCESS_TOKEN=[ENV_SECRET_ASSIGNMENT_REDACTED]' . $after;
        $given = $before . 'ACCESS_TOKEN=' . str_repeat('Az7_', 5) . '~x' . $after;
        assertSameValue($clean, Guards::redactOnePass($given), 'the text around a value');
        $output = implode('', iterator_to_array(Guards::guardStream([$given]), false));
        assertSameValue($clean, $output, 'the text around a value, streamed');
    }
}

testLongAssignmentInPieces();

foreach (['Basic internationalization', 'Basic settings.service.key', 'Bearer process.env.ACCESS_TOKEN'] as $words) {
    assertSameValue($words, Guards::redactOnePass($words), 'words and code behind Basic and Bearer');
    $output = implode('', iterator_to_array(Guards::guardStream(splitChunks($words, 3)), false));
    assertSameValue($words, $output, 'the same in pieces');
}

$streamed3 = '';
foreach (Guards::guardStream(splitChunks($sample, 3), $parsed) as $piece) {
    $streamed3 .= $piece;
}
assertSameValue($onePass, $streamed3, '3-char guardStream equivalence');

$streamed1 = '';
foreach (Guards::guardStream(splitChunks($sample, 1), $parsed) as $piece) {
    $streamed1 .= $piece;
}
assertSameValue($onePass, $streamed1, '1-char guardStream equivalence');

$lists = "denylist: [\"acme-secret\"]\n  allowlist: [\"help.desk@acme.com\"]";
$contacts = 'ACME-secret help.desk@acme.com bob@acme.com';
$allowed = 'team_' . str_repeat('a', 130);
$tail = '-e29b-41d4-a716-446655440000' . str_repeat(' ', 40);
foreach ([
    [$lists, $contacts, '[CUSTOM_DENYLIST_REDACTED] help.desk@acme.com [EMAIL]'],
    [$lists . "\n  enabled: false", $contacts, $contacts],
    [$lists . "\n  categories: []", $contacts, '[CUSTOM_DENYLIST_REDACTED] help.desk@acme.com bob@acme.com'],
    ['presets: [financial]', 'bob@acme.com 4111111111111111', 'bob@acme.com [CREDIT_CARD]'],
    ['code_diff_immunity: false', '127.0.0.1', '[IP_ADDRESS]'],
    ["denylist: [\"🌍café-\"]\n  style: hash", '🌍CAFÉ-42', '[CUSTOM_DENYLIST_b4646830]'],
    ['style: hash', 'DB_PASSWORD=WinterOrbit9472! bob@acme.com', 'DB_PASSWORD=[PASSWORD_REDACTED] [EMAIL_e5078189]'],
    ["denylist: [\"team_\"]\n  allowlist: [\"{$allowed}\"]", $allowed . 'B.', '[CUSTOM_DENYLIST_REDACTED].'],
    ['denylist: ["x 550e8400"]', 'x 550e8400' . $tail, '[CUSTOM_DENYLIST_REDACTED]' . $tail],
] as [$settings, $input, $expected]) {
    $policy = Guards::parsePolicy("---\nguards_spec: \"1.0\"\npii_redaction:\n  holdback_chars: 64\n  {$settings}\n---\n");
    assertSameValue($expected, Guards::redactOnePass($input, $policy), "{$settings} one pass");
    $pieces = Guards::guardStream(splitChunks($input, 1), $policy);
    assertSameValue($expected, implode('', iterator_to_array($pieces, false)), "{$settings} stream");
}

$body = "-----BEGIN PRIVATE KEY-----\n" . str_repeat(str_repeat('A', 64) . "\n", 300);
$footer = '-----END PRIVATE KEY-----';
$complete = $body . $footer . ' done';
$expected = '[PEM_PRIVATE_KEY_REDACTED] done';
assertTrue(Guards::redactOnePass($complete) === $expected, 'long PEM in one pass');
foreach ([[$complete], [$body, substr($footer, 0, 10), substr($footer, 10) . ' done']] as $pieces) {
    assertTrue(implode('', iterator_to_array(Guards::guardStream($pieces), false)) === $expected, 'long PEM and split footer');
}

// Fail-closed oversized (>5000 char) unterminated PEM stream
$oversizedPem = "lead-in -----BEGIN PRIVATE KEY-----\n" . str_repeat('M', 5500);
$drainedPem = '';
foreach (Guards::guardStream(splitChunks($oversizedPem, 64), $parsed) as $piece) {
    $drainedPem .= $piece;
}
assertSameValue('lead-in [PEM_PRIVATE_KEY_REDACTED]', $drainedPem, 'Oversized unterminated PEM fails closed');
assertTrue(!str_contains($drainedPem, 'MMMM'), 'Zero PEM key body leaked');

// UTF-8 multi-byte character boundary safety across raw byte chunks (200 '€' chars = 600 bytes)
$euroText = str_repeat('€', 200);
$euroStreamed = '';
foreach (Guards::guardStream(splitChunks($euroText, 5), $parsed) as $piece) {
    assertTrue(preg_match('//u', $piece) === 1, 'Each emitted UTF-8 chunk must be valid UTF-8');
    $euroStreamed .= $piece;
}
assertSameValue($euroText, $euroStreamed, '200 Euro characters preserved across 5-byte chunks');

// Unfinished 389-byte RFC-valid email split at byte 321
$longEmail = 'a@' . implode('.', array_fill(0, 6, str_repeat('b', 63))) . '.com';
assertSameValue('[EMAIL]', Guards::redactOnePass($longEmail, $parsed), '389-byte email one-pass');
$longEmailChunks = [substr($longEmail, 0, 321), substr($longEmail, 321)];
$longEmailStreamed = '';
foreach (Guards::guardStream($longEmailChunks, $parsed) as $piece) {
    $longEmailStreamed .= $piece;
}
assertSameValue('[EMAIL]', $longEmailStreamed, '389-byte email split at byte 321 redacted without early leak');

// Large denylist holdback (>2048) and oversized denylist prefix drain
$longLiteral = 'LONG_LITERAL_' . str_repeat('Z', 3000) . '_END';
$longPolicy = Guards::parsePolicy("---\nguards_spec: \"1.0\"\npii_redaction:\n  max_token_chars: 4096\n  denylist: [\"{$longLiteral}\", \"ACME-\"]\n---\n");
$longLitOut = '';
foreach (Guards::guardStream(splitChunks("before {$longLiteral} after", 97), $longPolicy) as $piece) {
    $longLitOut .= $piece;
}
assertSameValue('before [CUSTOM_DENYLIST_REDACTED] after', $longLitOut, '3000-byte denylist literal held back');

$hugePrefixOut = '';
foreach (Guards::guardStream(splitChunks('head ACME-' . str_repeat('A', 12000) . ' tail', 128), $longPolicy) as $piece) {
    $hugePrefixOut .= $piece;
}
assertSameValue('head [CUSTOM_DENYLIST_REDACTED] tail', $hugePrefixOut, 'Oversized denylist prefix drains cleanly');

// Compare only the fields named by a fixture. Lists must also match in order.
function assertPolicyFields(array $expected, array $actual, string $label): void
{
    foreach ($expected as $key => $value) {
        assertTrue(array_key_exists($key, $actual), "{$label}.{$key}");
        if ($key !== 'actions' && is_array($value) && !array_is_list($value)) {
            assertPolicyFields($value, $actual[$key], "{$label}.{$key}");
        } else {
            assertTrue($value === $actual[$key], "{$label}.{$key}");
        }
    }
}

$fixtures = json_decode(file_get_contents(__DIR__ . '/../../conformance/guards-md-v1/fixtures.json'), true, 512, JSON_THROW_ON_ERROR);
$checks = 0;
foreach ($fixtures['parseValid'] as $case) {
    assertPolicyFields($case['expected'], Guards::parsePolicy($case['markdown']), $case['id']);
    $checks++;
}
foreach ($fixtures['parseInvalid'] as $case) {
    assertThrowsParse($case['markdown'], $case['id']);
    $checks++;
}
foreach ($fixtures['mergeMonotonic'] as $case) {
    $parent = Guards::parsePolicy($case['parentMarkdown']);
    try {
        $merged = Guards::mergePolicies($parent, $case['childMarkdown'], $case['childFolder']);
        assertTrue(empty($case['expectedError']), $case['id']);
        assertPolicyFields($case['expected'], $merged, $case['id']);
    } catch (GuardsPolicyParseException $error) {
        assertTrue(!empty($case['expectedError']), $case['id']);
    }
    $checks++;
}
// A quoted MySQL option may cross the holdback before the closing quote arrives.
$shortWindow = Guards::parsePolicy("---\nguards_spec: 1.0\nredaction:\n  holdback_chars: 64\n---\n");
foreach (['"', "'"] as $quote) {
    $input = 'mysqldump -p' . $quote . str_repeat('test ', 18) . 'end' . $quote . ' db';
    $expected = 'mysqldump -p' . $quote . '[PASSWORD_REDACTED]' . $quote . ' db';
    assertTrue(Guards::redactOnePass($input) === $expected, 'quoted MySQL option');
    $pieces = Guards::guardStream(splitChunks($input, 1), $shortWindow);
    assertTrue(implode('', iterator_to_array($pieces, false)) === $expected, 'split quoted MySQL option');
}
$otherCommand = 'mkdir -ppublic_assets';
assertTrue(Guards::redactOnePass($otherCommand) === $otherCommand, 'unrelated short option');

foreach ($fixtures['streamingVectors'] as $case) {
    $parts = $case['payloadParts'];
    assertTrue(Guards::redactOnePass(implode('', $parts)) === $case['expected'], $case['id']);
    assertTrue(implode('', iterator_to_array(Guards::guardStream($parts), false)) === $case['expected'], $case['id']);
    $checks++;
}
foreach ($fixtures['convertGuardrailsCases'] as $case) {
    $converted = Guards::convertGuardrails($case['sourceMarkdown']);
    $policy = Guards::parsePolicy($converted);
    assertSameValue($case['expectedMode'], $policy['mode'], $case['id']);
    assertTrue(str_contains($converted, $case['expectedBodyContains']), $case['id']);
    foreach ($case['expectedDenyPathsContain'] ?? [] as $pattern) {
        assertTrue(in_array($pattern, $policy['piiRedaction']['denyPaths'], true), $case['id']);
    }
    $checks++;
}
foreach ($fixtures['denyPathCases'] as $case) {
    assertSameValue($case['denied'], Guards::matchDenyPath($case['path'], $case['patterns']), $case['path']);
    $checks++;
}
$count = array_sum(array_map('count', array_filter($fixtures, 'is_array')));
assertSameValue($count, $checks, 'shared cases');
echo "CONFORMANCE PASS: {$checks} checks\n";
echo "PHP GUARDS.MD PASS\n";
