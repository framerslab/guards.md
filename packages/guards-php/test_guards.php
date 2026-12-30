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

echo "PHP GUARDS.MD PASS\n";
