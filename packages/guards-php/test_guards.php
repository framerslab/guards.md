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

// Invalid frontmatter tests
assertThrowsParse("guards_spec: \"1.0\"\n---\n", 'missing opening delimiter');
assertThrowsParse("---\nguards_spec: \"1.0\"\nmode: enforce\n", 'unclosed frontmatter');
assertThrowsParse("---\nguards_spec: \"2.0\"\n---\n", 'unsupported spec');
assertThrowsParse("---\nguards_spec: \"1.0\"\nmode: invalid\n---\n", 'invalid mode');
assertThrowsParse("---\nguards_spec: \"1.0\"\npii_redaction:\n  holdback_chars: 16\n---\n", 'holdback below 64');

// Monotonic merge
$childMd = <<<'MD'
---
guards_spec: "1.0"
mode: dry-run
allow_subdir_relax: true
boundaries:
  input: off
  tool_call: redact
pii_redaction:
  enabled: false
  holdback_chars: 320
  deny_paths: ["**/*.p12"]
  allowlist: ["shared-allow", "child-only"]
  denylist: ["SUBDIR_TOKEN"]
---
MD;

$merged = Guards::mergePolicies($parsed, Guards::parsePolicy($childMd));
assertSameValue('enforce', $merged['mode'], 'merged mode');
assertSameValue(false, $merged['allowSubdirRelax'], 'merged allowSubdirRelax');
assertSameValue('redact', $merged['boundaries']['input'], 'merged input');
assertSameValue('block', $merged['boundaries']['toolCall'], 'merged toolCall');
assertSameValue(true, $merged['piiRedaction']['enabled'], 'merged enabled');
assertSameValue(320, $merged['piiRedaction']['holdbackChars'], 'merged holdbackChars');
assertTrue(
    in_array('**/.env', $merged['piiRedaction']['denyPaths'], true)
    && in_array('**/*.p12', $merged['piiRedaction']['denyPaths'], true),
    'merged denyPaths union'
);
assertTrue(
    in_array('ACME-SECRET-', $merged['piiRedaction']['denylist'], true)
    && in_array('SUBDIR_TOKEN', $merged['piiRedaction']['denylist'], true),
    'merged denylist union'
);
assertSameValue(['shared-allow'], $merged['piiRedaction']['allowlist'], 'merged allowlist intersection');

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

// actions: parsing, fail-closed validation, and monotonic merge
assertSameValue(7, count(Guards::BUILTIN_ACTION_NAMES), '7 built-in action names');
assertSameValue([], Guards::parsePolicy("---\nguards_spec: \"1.0\"\n---\n")['actions'], 'default empty actions');
assertSameValue([], Guards::parsePolicy("---\nguards_spec: \"1.0\"\nactions: {}\n---\n")['actions'], 'actions: {} empty');

$actionsPol = Guards::parsePolicy(<<<'MD'
---
guards_spec: "1.0"
actions:
  send_email: ask
  send_message: ask
  post_public: deny
  deploy:
    decision: ask
    commands:
      - "vercel --prod*"
  publish_package:
    decision: deny
  spend_money:
    decision: ask
    tools: ["stripe.create_*"]
    review: ["amount", "currency"]
  delete_data: deny
  rotate_keys:
    decision: ask
    tools:
    - "kms.rotate_*"
    commands: ["vault key rotate*"]
---
MD);
assertSameValue('ask', $actionsPol['actions']['send_email'], 'actions.send_email');
assertSameValue(['vercel --prod*'], $actionsPol['actions']['deploy']['commands'], 'actions.deploy.commands');
assertSameValue(['stripe.create_*'], $actionsPol['actions']['spend_money']['tools'], 'actions.spend_money.tools');
assertSameValue(['amount', 'currency'], $actionsPol['actions']['spend_money']['review'], 'actions.spend_money.review');
assertSameValue('deny', $actionsPol['actions']['publish_package'], 'actions.publish_package normalized shorthand');
assertSameValue('deny', $actionsPol['actions']['delete_data'], 'actions.delete_data');
assertSameValue(['kms.rotate_*'], $actionsPol['actions']['rotate_keys']['tools'], 'actions.rotate_keys.tools');
assertSameValue(['vault key rotate*'], $actionsPol['actions']['rotate_keys']['commands'], 'actions.rotate_keys.commands');

foreach ([
    "---\nguards_spec: \"1.0\"\nactions:\n  send_email: allow\n---\n",
    "---\nguards_spec: \"1.0\"\nactions:\n  send_email: true\n---\n",
    "---\nguards_spec: \"1.0\"\nactions:\n  send_email:\n    tools: [\"mail.send\"]\n---\n",
    "---\nguards_spec: \"1.0\"\nactions:\n  send_email: deny\n  send_email: ask\n---\n",
    "---\nguards_spec: \"1.0\"\nactions:\n  rotate_keys:\n    decision: ask\n    tools:\n        - \"kms.rotate_*\"\n---\n",
    "---\nguards_spec: \"1.0\"\nactions:\n  send_email:\n    decision: allow\n---\n",
    "---\nguards_spec: \"1.0\"\nactions:\n  send_emial: ask\n---\n",
    "---\nguards_spec: \"1.0\"\nactions:\n  rotate_keys:\n    decision: ask\n---\n",
    "---\nguards_spec: \"1.0\"\nactions:\n  send_email: {}\n---\n",
    "---\nguards_spec: \"1.0\"\nactions:\n  send_email:\n    decision: ask\n    extra: [\"x\"]\n---\n",
    "---\nguards_spec: \"1.0\"\nactions:\n  constructor: ask\n---\n",
    "---\nguards_spec: \"1.0\"\nactions:\n  __proto__:\n    decision: ask\n    tools: [\"x.*\"]\n---\n",
    "---\nguards_spec: \"1.0\"\nactions:\n  send_email:\n    decision: ask\n    __proto__: [\"x\"]\n---\n",
    "---\nguards_spec: \"1.0\"\nactions:\n  rotate_keys:\n    decision: ask\n    tools: [\"   \"]\n---\n",
] as $badActions) {
    assertThrowsParse($badActions, $badActions);
}

$actParent = Guards::parsePolicy(<<<'MD'
---
guards_spec: "1.0"
actions:
  send_email: ask
  spend_money: deny
  rotate_keys:
    decision: deny
    tools: ["kms.rotate_*"]
    review: ["key_id"]
---
MD);
$actChild = Guards::parsePolicy(<<<'MD'
---
guards_spec: "1.0"
actions:
  send_email: deny
  spend_money: ask
  deploy: ask
  rotate_keys:
    decision: ask
    tools: ["vault.rotate_*"]
    commands: ["vault key rotate*"]
    review: ["key_id", "reason"]
---
MD);
$actMerged = Guards::mergePolicies($actParent, $actChild);
assertSameValue('deny', $actMerged['actions']['send_email'], 'merged send_email');
assertSameValue('deny', $actMerged['actions']['spend_money'], 'merged spend_money');
assertSameValue('ask', $actMerged['actions']['deploy'], 'merged deploy');
assertSameValue('deny', $actMerged['actions']['rotate_keys']['decision'], 'merged rotate_keys.decision');
assertSameValue(['kms.rotate_*', 'vault.rotate_*'], $actMerged['actions']['rotate_keys']['tools'], 'merged rotate_keys.tools');
assertSameValue(['vault key rotate*'], $actMerged['actions']['rotate_keys']['commands'], 'merged rotate_keys.commands');
assertSameValue(['key_id', 'reason'], $actMerged['actions']['rotate_keys']['review'], 'merged rotate_keys.review');

echo "PHP GUARDS.MD PASS\n";
