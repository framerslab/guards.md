<?php

declare(strict_types=1);

namespace GuardsMd;

/**
 * Exception thrown when a GUARDS.md 1.0 policy document fails frontmatter syntax or schema validation.
 */
final class GuardsPolicyParseException extends \RuntimeException
{
    public readonly int $policyLine;

    public function __construct(string $message, int $policyLine = 0, ?\Throwable $previous = null)
    {
        $this->policyLine = $policyLine;
        $prefix = $policyLine > 0 ? "GUARDS.md line {$policyLine}: " : 'GUARDS.md: ';
        parent::__construct($prefix . $message, 0, $previous);
    }
}

/**
 * Zero-dependency PHP 8.1+ policy parser, monotonic policy merger, deny_paths matcher,
 * and bounded-holdback streaming secret and PII redactor for GUARDS.md 1.0.
 */
final class Guards
{
    public const VERSION = '1.3.1';

    private const VALID_TOP_KEYS = [
        '$schema', 'guards_spec', 'issuer', 'standard', 'license', 'mode', 'preset',
        'allow_subdir_relax', 'boundaries', 'pii_redaction', 'premise_guard',
    ];

    private const FORBIDDEN_KEYS = ['__proto__', 'prototype', 'constructor'];

    private const VALID_BOUNDARY_KEYS = [
        'input', 'tool_call', 'tool_output', 'stream_output', 'memory_write',
    ];

    private const VALID_PII_KEYS = [
        'enabled', 'presets', 'categories', 'style', 'code_diff_immunity',
        'holdback_chars', 'max_token_chars', 'max_block_chars', 'vault_enabled',
        'vault_allow_tools', 'deny_paths', 'allowlist', 'denylist',
    ];

    private const VALID_PREMISE_KEYS = [
        'enabled', 'cue_gate', 'min_confidence', 'revisions', 'fail_open',
    ];

    private const VALID_PRESETS = ['secrets', 'pii', 'financial', 'clinical'];

    private const VALID_STYLES = [
        'placeholder', 'indexed-placeholder', 'mask', 'hash', 'category-tag',
    ];

    private const SECRET_CATEGORIES = [
        'PEM_PRIVATE_KEY', 'OPENAI_KEY', 'ANTHROPIC_KEY', 'GITHUB_PAT', 'AWS_KEY',
        'GCP_API_KEY', 'STRIPE_KEY', 'SLACK_TOKEN', 'JWT_BEARER', 'DATABASE_URI',
        'NPM_TOKEN', 'SENDGRID_KEY', 'HUGGINGFACE_TOKEN', 'DOCKER_PAT',
        'DIGITALOCEAN_TOKEN', 'TWILIO_KEY', 'ENV_SECRET_ASSIGNMENT', 'PASSWORD', 'API_KEY',
    ];

    private const FINANCIAL_CATEGORIES = ['CREDIT_CARD', 'IBAN', 'ROUTING_NUMBER', 'TIN_EIN'];
    private const CLINICAL_CATEGORIES = ['NPI', 'MRN'];
    private const PERSONAL_CATEGORIES = [
        'SSN', 'EMAIL', 'PHONE', 'IP_ADDRESS', 'MAC_ADDRESS', 'DATE_OF_BIRTH',
        'PASSPORT', 'DRIVERS_LICENSE', 'STREET_ADDRESS', 'SOCIAL_HANDLE', 'CRYPTO_ADDRESS',
    ];

    private const TEXT_RANK = ['off' => 0, 'flag' => 1, 'redact' => 2, 'block' => 3];
    private const TOOL_CALL_RANK = ['off' => 0, 'flag' => 1, 'block_secrets' => 2, 'redact' => 3, 'block' => 4];
    private const MEMORY_WRITE_RANK = ['off' => 0, 'flag' => 1, 'redact' => 2, 'verify_and_redact' => 3, 'block' => 4];

    private const PASSWORD_REJECT_LOWER = [
        'your_password' => true, 'your-password' => true, 'yourpassword' => true,
        'your_passwd' => true, 'your-passwd' => true, 'your_passphrase' => true,
        'your-passphrase' => true, 'example_password' => true, 'dummy_password' => true,
        'sample_password' => true, 'change_me_placeholder' => true, 'replace_me' => true,
        'replace-me' => true, 'current-password' => true, 'new-password' => true,
        'one-time-code' => true, 'redacted' => true, 'password' => true, 'passphrase' => true,
        'passwd' => true, 'secret' => true, 'string' => true, 'str' => true, 'int' => true,
        'integer' => true, 'float' => true, 'number' => true, 'bool' => true, 'boolean' => true,
        'bytes' => true, 'byte' => true, 'char' => true, 'varchar' => true, 'text' => true,
        'json' => true, 'jsonb' => true, 'uuid' => true, 'object' => true, 'any' => true,
        'unknown' => true, 'never' => true, 'void' => true, 'nil' => true, 'none' => true,
        'null' => true, 'undefined' => true, 'true' => true, 'false' => true,
        'optional' => true, 'required' => true, 'hidden' => true, 'masked' => true,
        'encrypted' => true, 'hashed' => true,
    ];

    private const IPV4_OCTET = '(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])';
    private const PEM_BEGIN_RE = '~-----BEGIN [A-Z0-9 ]{0,24}PRIVATE KEY-----~';
    private const PEM_END_RE = '~-----END [A-Z0-9 ]{0,24}PRIVATE KEY-----~';

    private const PENDING_QUOTED_PWD_RE = '~["\']?([A-Za-z0-9_.-]{0,32}(?:password|passwd|passphrase|pwd))["\']?[ \t]{0,16}(?::=|=|:)[ \t]{0,16}(?:"[^"\r\n]{0,256}|\'[^\'\r\n]{0,256})\z~i';
    private const PENDING_CLI_PWD_RE = '~--(?:password|passwd|passphrase|pwd)(?:=|[ \t]{1,8})(?:"[^"\r\n]{0,256}|\'[^\'\r\n]{0,256})\z~i';
    private const PENDING_URI_RE = '~(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?)://[^ \t\r\n\'"]{0,256}\z~i';

    private function __construct()
    {
    }

    /**
     * @return array<string, mixed>
     */
    public static function defaultPolicy(): array
    {
        return [
            'guardsSpec' => '1.0',
            'issuer' => 'Framers Lab, Inc.',
            'standard' => 'GUARDS.md 1.0',
            'license' => 'Apache-2.0',
            'mode' => 'enforce',
            'preset' => 'coding-agent',
            'allowSubdirRelax' => false,
            'boundaries' => [
                'input' => 'redact',
                'toolCall' => 'block_secrets',
                'toolOutput' => 'redact',
                'streamOutput' => 'redact',
                'memoryWrite' => 'verify_and_redact',
            ],
            'piiRedaction' => [
                'enabled' => true,
                'presets' => ['secrets', 'pii', 'financial', 'clinical'],
                'categories' => null,
                'style' => 'placeholder',
                'codeDiffImmunity' => true,
                'holdbackChars' => 256,
                'maxTokenChars' => 2048,
                'maxBlockChars' => 4096,
                'vaultEnabled' => false,
                'vaultAllowTools' => [],
                'denyPaths' => [
                    '**/.env',
                    '**/.env.*',
                    '**/*.pem',
                    '**/*.key',
                    '**/*id_rsa*',
                    '**/*id_ed25519*',
                    '**/*id_ecdsa*',
                ],
                'allowlist' => [],
                'denylist' => [],
            ],
            'premiseGuard' => [
                'enabled' => true,
                'cueGate' => true,
                'minConfidence' => 0.7,
                'revisions' => 'allow',
                'failOpen' => true,
            ],
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public static function parsePolicy(string $markdown): array
    {
        $norm = $markdown;
        if (str_starts_with($norm, "\xEF\xBB\xBF")) {
            $norm = substr($norm, 3);
        }
        $norm = str_replace(["\r\n", "\r"], "\n", $norm);
        $lines = explode("\n", $norm);

        if ($lines === [] || trim($lines[0]) !== '---') {
            throw new GuardsPolicyParseException("Missing opening YAML frontmatter delimiter '---'", 1);
        }

        $closeIdx = -1;
        $lineCount = count($lines);
        for ($i = 1; $i < $lineCount; $i++) {
            if (trim($lines[$i]) === '---') {
                $closeIdx = $i;
                break;
            }
        }
        if ($closeIdx < 0) {
            throw new GuardsPolicyParseException("Unclosed YAML frontmatter delimiter '---'", $lineCount);
        }

        $policy = self::defaultPolicy();
        $sawGuardsSpec = false;
        $seenTop = [];
        $seenNested = [];

        $currentSection = null;
        $activeListOwner = null;
        $activeListField = null;
        $inVaultAllowTools = false;
        $currentVaultTool = null;

        for ($i = 1; $i < $closeIdx; $i++) {
            $lineNo = $i + 1;
            $rawLine = $lines[$i];
            $stripped = self::stripInlineComment($rawLine);
            if (trim($stripped) === '') {
                continue;
            }

            $indent = self::countLeadingSpaces($rawLine, $lineNo);
            $trimmed = trim($stripped);

            if ($trimmed === '-' || str_starts_with($trimmed, '- ')) {
                $itemRaw = strlen($trimmed) > 1 ? trim(substr($trimmed, 1)) : '';
                if ($indent >= 6 && $inVaultAllowTools && $currentVaultTool !== null) {
                    $val = self::parseYamlString($itemRaw, $lineNo);
                    $policy['piiRedaction']['vaultAllowTools'][$currentVaultTool][] = $val;
                    continue;
                }
                if ($indent >= 4 && $activeListOwner !== null && $activeListField !== null) {
                    $val = self::parseYamlString($itemRaw, $lineNo);
                    self::validateListElement($activeListOwner, $val, $lineNo);
                    $policy['piiRedaction'][$activeListField][] = $val;
                    continue;
                }
                throw new GuardsPolicyParseException("Unexpected YAML list item '{$trimmed}'", $lineNo);
            }

            $colonIdx = self::findKeyColon($trimmed);
            if ($colonIdx <= 0) {
                throw new GuardsPolicyParseException("Malformed YAML entry '{$trimmed}'", $lineNo);
            }

            $rawKey = trim(substr($trimmed, 0, $colonIdx));
            $key = self::unquoteKeyIfNeeded($rawKey, $lineNo);
            $rawVal = trim(substr($trimmed, $colonIdx + 1));

            if (in_array($key, self::FORBIDDEN_KEYS, true)) {
                throw new GuardsPolicyParseException("Forbidden key '{$key}'", $lineNo);
            }

            if ($indent === 0) {
                $currentSection = null;
                $activeListOwner = null;
                $activeListField = null;
                $inVaultAllowTools = false;
                $currentVaultTool = null;

                if (!in_array($key, self::VALID_TOP_KEYS, true)) {
                    throw new GuardsPolicyParseException("Unknown top-level key '{$key}'", $lineNo);
                }
                if (isset($seenTop[$key])) {
                    throw new GuardsPolicyParseException("Duplicate top-level key '{$key}'", $lineNo);
                }
                $seenTop[$key] = true;

                switch ($key) {
                    case '$schema':
                        self::parseYamlString($rawVal, $lineNo);
                        break;
                    case 'guards_spec':
                        $spec = self::parseYamlString($rawVal, $lineNo);
                        if ($spec !== '1.0') {
                            throw new GuardsPolicyParseException("Unsupported guards_spec '{$spec}' (expected '1.0')", $lineNo);
                        }
                        $policy['guardsSpec'] = $spec;
                        $sawGuardsSpec = true;
                        break;
                    case 'issuer':
                        $policy['issuer'] = self::parseYamlString($rawVal, $lineNo);
                        break;
                    case 'standard':
                        $policy['standard'] = self::parseYamlString($rawVal, $lineNo);
                        break;
                    case 'license':
                        $policy['license'] = self::parseYamlString($rawVal, $lineNo);
                        break;
                    case 'mode':
                        $mode = self::parseYamlString($rawVal, $lineNo);
                        if ($mode !== 'enforce' && $mode !== 'dry-run') {
                            throw new GuardsPolicyParseException("Invalid mode '{$mode}' (expected 'enforce' or 'dry-run')", $lineNo);
                        }
                        $policy['mode'] = $mode;
                        break;
                    case 'preset':
                        $policy['preset'] = self::parseYamlString($rawVal, $lineNo);
                        break;
                    case 'allow_subdir_relax':
                        $policy['allowSubdirRelax'] = self::parseYamlBool($rawVal, $key, $lineNo);
                        break;
                    case 'boundaries':
                    case 'pii_redaction':
                    case 'premise_guard':
                        if ($rawVal !== '' && $rawVal !== '{}') {
                            throw new GuardsPolicyParseException("Section '{$key}' must be a mapping", $lineNo);
                        }
                        $currentSection = $key;
                        $seenNested[$key] = [];
                        break;
                }
                continue;
            }

            if ($currentSection === null) {
                throw new GuardsPolicyParseException("Unexpected indented key '{$key}' outside section", $lineNo);
            }

            if ($indent >= 4 && $currentSection === 'pii_redaction' && $inVaultAllowTools) {
                $currentVaultTool = $key;
                if (array_key_exists($key, $policy['piiRedaction']['vaultAllowTools'])) {
                    throw new GuardsPolicyParseException("Duplicate vault_allow_tools entry '{$key}'", $lineNo);
                }
                $policy['piiRedaction']['vaultAllowTools'][$key] = $rawVal === ''
                    ? []
                    : self::parseInlineList($rawVal, $lineNo);
                continue;
            }

            if ($indent !== 2) {
                throw new GuardsPolicyParseException("Unexpected indentation ({$indent} spaces) for '{$key}'", $lineNo);
            }

            $activeListOwner = null;
            $activeListField = null;
            $inVaultAllowTools = false;
            $currentVaultTool = null;

            if (isset($seenNested[$currentSection][$key])) {
                throw new GuardsPolicyParseException("Duplicate key '{$key}' in '{$currentSection}'", $lineNo);
            }
            $seenNested[$currentSection][$key] = true;

            if ($currentSection === 'boundaries') {
                if (!in_array($key, self::VALID_BOUNDARY_KEYS, true)) {
                    throw new GuardsPolicyParseException("Unknown boundaries key '{$key}'", $lineNo);
                }
                $action = self::parseYamlString($rawVal, $lineNo);
                self::applyBoundaryAction($policy['boundaries'], $key, $action, $lineNo);
            } elseif ($currentSection === 'pii_redaction') {
                if (!in_array($key, self::VALID_PII_KEYS, true)) {
                    throw new GuardsPolicyParseException("Unknown pii_redaction key '{$key}'", $lineNo);
                }
                switch ($key) {
                    case 'enabled':
                        $policy['piiRedaction']['enabled'] = self::parseYamlBool($rawVal, $key, $lineNo);
                        break;
                    case 'code_diff_immunity':
                        $policy['piiRedaction']['codeDiffImmunity'] = self::parseYamlBool($rawVal, $key, $lineNo);
                        break;
                    case 'style':
                        $style = self::parseYamlString($rawVal, $lineNo);
                        if (!in_array($style, self::VALID_STYLES, true)) {
                            throw new GuardsPolicyParseException("Invalid pii_redaction.style '{$style}'", $lineNo);
                        }
                        $policy['piiRedaction']['style'] = $style;
                        break;
                    case 'holdback_chars':
                        $hb = self::parseYamlInt($rawVal, $key, $lineNo);
                        if ($hb < 64 || $hb > 1024) {
                            throw new GuardsPolicyParseException("holdback_chars {$hb} out of range [64, 1024]", $lineNo);
                        }
                        $policy['piiRedaction']['holdbackChars'] = $hb;
                        break;
                    case 'max_token_chars':
                        $mt = self::parseYamlInt($rawVal, $key, $lineNo);
                        if ($mt < 64 || $mt > 16384) {
                            throw new GuardsPolicyParseException("max_token_chars {$mt} out of range [64, 16384]", $lineNo);
                        }
                        $policy['piiRedaction']['maxTokenChars'] = $mt;
                        break;
                    case 'max_block_chars':
                        $mb = self::parseYamlInt($rawVal, $key, $lineNo);
                        if ($mb < 256 || $mb > 65536) {
                            throw new GuardsPolicyParseException("max_block_chars {$mb} out of range [256, 65536]", $lineNo);
                        }
                        $policy['piiRedaction']['maxBlockChars'] = $mb;
                        break;
                    case 'vault_enabled':
                        $policy['piiRedaction']['vaultEnabled'] = self::parseYamlBool($rawVal, $key, $lineNo);
                        break;
                    case 'vault_allow_tools':
                        $policy['piiRedaction']['vaultAllowTools'] = [];
                        if ($rawVal === '') {
                            $inVaultAllowTools = true;
                        } elseif ($rawVal === '{}') {
                            $inVaultAllowTools = false;
                        } else {
                            throw new GuardsPolicyParseException('vault_allow_tools must be a mapping', $lineNo);
                        }
                        break;
                    case 'presets':
                    case 'categories':
                    case 'deny_paths':
                    case 'allowlist':
                    case 'denylist':
                        $field = $key === 'deny_paths' ? 'denyPaths' : $key;
                        if ($rawVal === '') {
                            $policy['piiRedaction'][$field] = [];
                            $activeListOwner = $key;
                            $activeListField = $field;
                        } else {
                            $parsedList = self::parseInlineList($rawVal, $lineNo);
                            foreach ($parsedList as $item) {
                                self::validateListElement($key, $item, $lineNo);
                            }
                            $policy['piiRedaction'][$field] = $parsedList;
                        }
                        break;
                }
            } elseif ($currentSection === 'premise_guard') {
                if (!in_array($key, self::VALID_PREMISE_KEYS, true)) {
                    throw new GuardsPolicyParseException("Unknown premise_guard key '{$key}'", $lineNo);
                }
                switch ($key) {
                    case 'enabled':
                        $policy['premiseGuard']['enabled'] = self::parseYamlBool($rawVal, $key, $lineNo);
                        break;
                    case 'cue_gate':
                        $policy['premiseGuard']['cueGate'] = self::parseYamlBool($rawVal, $key, $lineNo);
                        break;
                    case 'min_confidence':
                        if (preg_match('~\A[0-9]+(?:\.[0-9]+)?\z~', $rawVal) !== 1) {
                            throw new GuardsPolicyParseException("Invalid premise_guard.min_confidence '{$rawVal}'", $lineNo);
                        }
                        $mc = (float) $rawVal;
                        if ($mc < 0.0 || $mc > 1.0) {
                            throw new GuardsPolicyParseException("premise_guard.min_confidence {$mc} out of range [0, 1]", $lineNo);
                        }
                        $policy['premiseGuard']['minConfidence'] = $mc;
                        break;
                    case 'revisions':
                        $rev = self::parseYamlString($rawVal, $lineNo);
                        if ($rev !== 'allow' && $rev !== 'deny') {
                            throw new GuardsPolicyParseException("Invalid premise_guard.revisions '{$rev}'", $lineNo);
                        }
                        $policy['premiseGuard']['revisions'] = $rev;
                        break;
                    case 'fail_open':
                        $policy['premiseGuard']['failOpen'] = self::parseYamlBool($rawVal, $key, $lineNo);
                        break;
                }
            }
        }

        if (!$sawGuardsSpec) {
            throw new GuardsPolicyParseException("Missing required 'guards_spec: \"1.0\"' field in frontmatter", 1);
        }

        return $policy;
    }

    /**
     * @param array<string, mixed> $parent
     * @param array<string, mixed> $child
     * @return array<string, mixed>
     */
    public static function mergePolicies(array $parent, array $child): array
    {
        $p = array_replace_recursive(self::defaultPolicy(), $parent);
        $c = array_replace_recursive(self::defaultPolicy(), $child);
        if (array_key_exists('denyPaths', $parent['piiRedaction'] ?? [])) {
            $p['piiRedaction']['denyPaths'] = $parent['piiRedaction']['denyPaths'];
        }
        if (array_key_exists('presets', $parent['piiRedaction'] ?? [])) {
            $p['piiRedaction']['presets'] = $parent['piiRedaction']['presets'];
        }
        if (array_key_exists('denyPaths', $child['piiRedaction'] ?? [])) {
            $c['piiRedaction']['denyPaths'] = $child['piiRedaction']['denyPaths'];
        }
        if (array_key_exists('presets', $child['piiRedaction'] ?? [])) {
            $c['piiRedaction']['presets'] = $child['piiRedaction']['presets'];
        }

        if (!empty($p['allowSubdirRelax'])) {
            $relaxed = $c;
            $relaxed['allowSubdirRelax'] = !empty($p['allowSubdirRelax']) && !empty($c['allowSubdirRelax']);
            return $relaxed;
        }

        $pPr = $p['piiRedaction'];
        $cPr = $c['piiRedaction'];

        $parentAllow = array_fill_keys($pPr['allowlist'] ?? [], true);
        $mergedAllow = [];
        foreach (($cPr['allowlist'] ?? []) as $item) {
            if (isset($parentAllow[$item]) && !in_array($item, $mergedAllow, true)) {
                $mergedAllow[] = $item;
            }
        }

        $mergedVault = [];
        foreach (($pPr['vaultAllowTools'] ?? []) as $tool => $pFields) {
            if (!isset($cPr['vaultAllowTools'][$tool])) {
                continue;
            }
            $cFields = $cPr['vaultAllowTools'][$tool];
            $inter = array_values(array_filter($pFields, static fn(string $f): bool => in_array($f, $cFields, true)));
            if ($inter !== []) {
                $mergedVault[$tool] = $inter;
            }
        }

        $mergedCategories = null;
        if (($pPr['categories'] ?? null) !== null || ($cPr['categories'] ?? null) !== null) {
            $mergedCategories = self::unionPreserve(self::expandCategories($pPr), self::expandCategories($cPr));
        }

        $pB = $p['boundaries'];
        $cB = $c['boundaries'];
        $pPg = $p['premiseGuard'];
        $cPg = $c['premiseGuard'];

        return [
            'guardsSpec' => '1.0',
            'issuer' => $p['issuer'],
            'standard' => $p['standard'],
            'license' => $p['license'],
            'mode' => ($p['mode'] === 'enforce' || $c['mode'] === 'enforce') ? 'enforce' : 'dry-run',
            'preset' => $c['preset'] === 'custom' ? 'custom' : $p['preset'],
            'allowSubdirRelax' => false,
            'boundaries' => [
                'input' => self::stricterAction($pB['input'], $cB['input'], self::TEXT_RANK),
                'toolCall' => self::stricterToolCall($pB['toolCall'], $cB['toolCall']),
                'toolOutput' => self::stricterAction($pB['toolOutput'], $cB['toolOutput'], self::TEXT_RANK),
                'streamOutput' => self::stricterAction($pB['streamOutput'], $cB['streamOutput'], self::TEXT_RANK),
                'memoryWrite' => self::stricterAction($pB['memoryWrite'], $cB['memoryWrite'], self::MEMORY_WRITE_RANK),
            ],
            'piiRedaction' => [
                'enabled' => !empty($pPr['enabled']) || !empty($cPr['enabled']),
                'presets' => self::unionPreserve($pPr['presets'] ?? [], $cPr['presets'] ?? []),
                'categories' => $mergedCategories,
                'style' => $pPr['style'],
                'codeDiffImmunity' => !empty($pPr['codeDiffImmunity']) && !empty($cPr['codeDiffImmunity']),
                'holdbackChars' => max((int) $pPr['holdbackChars'], (int) $cPr['holdbackChars']),
                'maxTokenChars' => max((int) $pPr['maxTokenChars'], (int) $cPr['maxTokenChars']),
                'maxBlockChars' => max((int) $pPr['maxBlockChars'], (int) $cPr['maxBlockChars']),
                'vaultEnabled' => !empty($pPr['vaultEnabled']) && !empty($cPr['vaultEnabled']),
                'vaultAllowTools' => $mergedVault,
                'denyPaths' => self::unionPreserve($pPr['denyPaths'] ?? [], $cPr['denyPaths'] ?? []),
                'allowlist' => $mergedAllow,
                'denylist' => self::unionPreserve($pPr['denylist'] ?? [], $cPr['denylist'] ?? []),
            ],
            'premiseGuard' => [
                'enabled' => !empty($pPg['enabled']) || !empty($cPg['enabled']),
                'cueGate' => !empty($pPg['cueGate']) && !empty($cPg['cueGate']),
                'minConfidence' => min((float) $pPg['minConfidence'], (float) $cPg['minConfidence']),
                'revisions' => ($pPg['revisions'] === 'deny' || $cPg['revisions'] === 'deny') ? 'deny' : 'allow',
                'failOpen' => !empty($pPg['failOpen']) && !empty($cPg['failOpen']),
            ],
        ];
    }

    /**
     * @param array<int, string> $patterns
     */
    public static function matchDenyPath(string $path, array $patterns): bool
    {
        if ($path === '' || $patterns === []) {
            return false;
        }
        $norm = self::normalizePosixPath($path);
        if ($norm === '') {
            return false;
        }
        foreach ($patterns as $pat) {
            if (!is_string($pat) || trim($pat) === '') {
                continue;
            }
            $re = self::globToRegex($pat);
            if (preg_match($re, $norm) === 1) {
                return true;
            }
        }
        return false;
    }

    /**
     * @param array<string, mixed>|null $policy
     */
    public static function redactOnePass(string $text, ?array $policy = null): string
    {
        if ($text === '') {
            return '';
        }
        $active = $policy ?? self::defaultPolicy();
        $pr = $active['piiRedaction'] ?? self::defaultPolicy()['piiRedaction'];
        if (empty($pr['enabled'])) {
            return $text;
        }

        [$matches, ] = self::scanSpans($text, $pr);
        if ($matches === []) {
            return $text;
        }

        $style = (string) ($pr['style'] ?? 'placeholder');
        $counts = [];
        $out = '';
        $cur = 0;
        foreach ($matches as $m) {
            if ($m['start'] < $cur) {
                continue;
            }
            $out .= substr($text, $cur, $m['start'] - $cur);
            $rawVal = substr($text, $m['start'], $m['end'] - $m['start']);
            $out .= self::formatTag($m, $rawVal, $style, $counts);
            $cur = $m['end'];
        }
        $out .= substr($text, $cur);
        return $out;
    }

    /**
     * @param iterable<mixed> $chunks
     * @param array<string, mixed>|null $policy
     * @return \Generator<int, string>
     */
    public static function guardStream(iterable $chunks, ?array $policy = null): \Generator
    {
        $active = $policy ?? self::defaultPolicy();
        $pr = $active['piiRedaction'] ?? self::defaultPolicy()['piiRedaction'];
        if (empty($pr['enabled'])) {
            foreach ($chunks as $chunk) {
                $s = (string) $chunk;
                if ($s !== '') {
                    yield $s;
                }
            }
            return;
        }

        $hb = (int) ($pr['holdbackChars'] ?? 256);
        if ($hb <= 0) {
            $hb = 256;
        }
        foreach (($pr['denylist'] ?? []) as $term) {
            if (is_string($term) && strlen($term) > $hb && strlen($term) <= 2048) {
                $hb = strlen($term);
            }
        }
        $holdback = max(64, $hb);
        $maxBlockRaw = (int) ($pr['maxBlockChars'] ?? 4096);
        $maxBlock = max($holdback, $maxBlockRaw > 0 ? $maxBlockRaw : 4096);
        $leftLimit = 96;
        $style = (string) ($pr['style'] ?? 'placeholder');
        $counts = [];

        $leftContext = '';
        $buf = '';

        foreach ($chunks as $rawChunk) {
            $chunk = (string) $rawChunk;
            if ($chunk === '') {
                continue;
            }
            $buf .= $chunk;
            if (strlen($buf) <= $holdback) {
                continue;
            }

            $window = $leftContext . $buf;
            $base = strlen($leftContext);
            [$allMatches, $immuneSpans] = self::scanSpans($window, $pr);

            $bufMatches = [];
            foreach ($allMatches as $m) {
                if ($m['start'] >= $base) {
                    $bufMatches[] = $m;
                }
            }

            $safeCut = max(0, strlen($buf) - $holdback);

            $pemPos = 0;
            while (preg_match(self::PEM_BEGIN_RE, $window, $pm, PREG_OFFSET_CAPTURE, $pemPos) === 1) {
                $bStart = $pm[0][1];
                $bEnd = $bStart + strlen($pm[0][0]);
                if ($bStart >= $base && preg_match(self::PEM_END_RE, $window, $unused, 0, $bEnd) !== 1) {
                    if (strlen($window) - $bStart <= $maxBlock) {
                        $safeCut = min($safeCut, $bStart - $base);
                    }
                }
                $pemPos = $bEnd;
            }

            foreach ($bufMatches as $m) {
                if ($m['end'] === strlen($window)) {
                    $safeCut = min($safeCut, $m['start'] - $base);
                }
            }

            foreach ([self::PENDING_QUOTED_PWD_RE, self::PENDING_CLI_PWD_RE, self::PENDING_URI_RE] as $pendingRe) {
                if (preg_match($pendingRe, $window, $pm, PREG_OFFSET_CAPTURE) === 1) {
                    $pIdx = $pm[0][1];
                    if ($pIdx >= $base) {
                        $safeCut = min($safeCut, $pIdx - $base);
                    }
                }
            }

            if ($safeCut > 0 && $safeCut < strlen($buf) && !self::isStreamSpace($buf[$safeCut - 1]) && !self::isStreamSpace($buf[$safeCut])) {
                $probe = $safeCut;
                while ($probe > 0 && !self::isStreamSpace($buf[$probe - 1]) && ($safeCut - $probe <= 64)) {
                    $probe--;
                }
                if (($safeCut - $probe <= 64) && ($probe === 0 || self::isStreamSpace($buf[$probe - 1]))) {
                    $safeCut = $probe;
                }
            }

            if ($safeCut > 0) {
                $cutW = $base + $safeCut;
                foreach ($bufMatches as $m) {
                    if ($m['start'] < $cutW && $cutW < $m['end']) {
                        $safeCut = $m['end'] < strlen($window)
                            ? ($m['end'] - $base)
                            : min($safeCut, $m['start'] - $base);
                        break;
                    }
                }
                $nextCutW = $base + $safeCut;
                foreach ($immuneSpans as $sp) {
                    if ($sp[0] < $nextCutW && $nextCutW < $sp[1] && $sp[0] >= $base && ($sp[1] - $sp[0] <= 128)) {
                        $safeCut = min($safeCut, $sp[0] - $base);
                        break;
                    }
                }
            }

            if ($safeCut <= 0) {
                continue;
            }

            $piece = self::renderStreamPrefix($buf, $safeCut, $bufMatches, $base, $style, $counts);
            $combinedLeft = $leftContext . substr($buf, 0, $safeCut);
            $leftContext = strlen($combinedLeft) > $leftLimit
                ? substr($combinedLeft, -$leftLimit)
                : $combinedLeft;
            $buf = substr($buf, $safeCut);
            if ($piece !== '') {
                yield $piece;
            }
        }

        if ($buf !== '') {
            $window = $leftContext . $buf;
            $base = strlen($leftContext);
            [$allMatches, ] = self::scanSpans($window, $pr);
            $bufMatches = [];
            foreach ($allMatches as $m) {
                if ($m['start'] >= $base) {
                    $bufMatches[] = $m;
                }
            }
            $tail = self::renderStreamPrefix($buf, strlen($buf), $bufMatches, $base, $style, $counts);
            if ($tail !== '') {
                yield $tail;
            }
        }
    }

    /**
     * @param array<int, array{category: string, secret: bool, start: int, end: int}> $bufMatches
     * @param array<string, int> $counts
     */
    private static function renderStreamPrefix(
        string $buf,
        int $prefixLen,
        array $bufMatches,
        int $base,
        string $style,
        array &$counts
    ): string {
        if ($prefixLen <= 0) {
            return '';
        }
        $cutW = $base + $prefixLen;
        $out = '';
        $cur = 0;
        foreach ($bufMatches as $m) {
            if ($m['end'] > $cutW) {
                continue;
            }
            $rs = $m['start'] - $base;
            $re = $m['end'] - $base;
            if ($rs < $cur || $re > $prefixLen) {
                continue;
            }
            $out .= substr($buf, $cur, $rs - $cur);
            $out .= self::formatTag($m, substr($buf, $rs, $re - $rs), $style, $counts);
            $cur = $re;
        }
        $out .= substr($buf, $cur, $prefixLen - $cur);
        return $out;
    }

    /**
     * @param array<string, mixed> $pr
     * @return array{0: array<int, array{category: string, secret: bool, start: int, end: int}>, 1: array<int, array{0: int, 1: int}>}
     */
    private static function scanSpans(string $text, array $pr): array
    {
        $activeCats = array_fill_keys(self::expandCategories($pr), true);
        if (!empty($pr['denylist'])) {
            $activeCats['CUSTOM_DENYLIST'] = true;
        }
        $allowSet = array_fill_keys($pr['allowlist'] ?? [], true);
        $codeDiffImmunity = !empty($pr['codeDiffImmunity']);

        $immune = [];
        if ($codeDiffImmunity) {
            $immunePatterns = [
                '~(?<![A-Za-z0-9_])[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[1-8][0-9A-Fa-f]{3}-[89ABab][0-9A-Fa-f]{3}-[0-9A-Fa-f]{12}(?![A-Za-z0-9_])~',
                '~(?<![A-Za-z0-9_=-])(?:[0-9a-f]{64}|[0-9a-f]{40})(?![A-Za-z0-9_])~',
                '~(?<![A-Za-z0-9_])(?:commit [0-9A-Fa-f]{40}|index [0-9A-Fa-f]{7,64}\.\.[0-9A-Fa-f]{7,64})(?![A-Za-z0-9_])~i',
                '~(?<![.0-9])(?:v|\^|\~|@)?[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(?:-[A-Za-z0-9.-]{1,32})?(?![.0-9])~',
                '~(?<![.0-9A-Za-z])(?:127\.' . self::IPV4_OCTET . '\.' . self::IPV4_OCTET . '\.' . self::IPV4_OCTET
                    . '|0\.0\.0\.0|192\.0\.2\.' . self::IPV4_OCTET
                    . '|198\.51\.100\.' . self::IPV4_OCTET
                    . '|203\.0\.113\.' . self::IPV4_OCTET . ')(?![.0-9A-Za-z])~',
            ];
            foreach ($immunePatterns as $re) {
                if (preg_match_all($re, $text, $im, PREG_OFFSET_CAPTURE) > 0) {
                    foreach ($im[0] as $hit) {
                        $immune[] = [$hit[1], $hit[1] + strlen($hit[0])];
                    }
                }
            }
        }

        $candidates = [];

        if (isset($activeCats['PEM_PRIVATE_KEY'])) {
            $pos = 0;
            while (preg_match(self::PEM_BEGIN_RE, $text, $bm, PREG_OFFSET_CAPTURE, $pos) === 1) {
                $bStart = $bm[0][1];
                $bEnd = $bStart + strlen($bm[0][0]);
                $matchEnd = null;
                if (preg_match(self::PEM_END_RE, $text, $em, PREG_OFFSET_CAPTURE, $bEnd) === 1) {
                    $eStart = $em[0][1];
                    if ($eStart - $bEnd >= 1 && $eStart - $bEnd <= 16384) {
                        $matchEnd = $eStart + strlen($em[0][0]);
                    }
                } elseif (strlen($text) - $bEnd <= 16384) {
                    $matchEnd = strlen($text);
                }
                if ($matchEnd !== null) {
                    $val = substr($text, $bStart, $matchEnd - $bStart);
                    if (!isset($allowSet[$val])) {
                        $candidates[] = [
                            'category' => 'PEM_PRIVATE_KEY',
                            'secret' => true,
                            'start' => $bStart,
                            'end' => $matchEnd,
                        ];
                    }
                    $pos = $matchEnd > $pos ? $matchEnd : $bEnd;
                } else {
                    $pos = $bEnd;
                }
            }
        }

        $docAws = 'AKIA' . 'IOSFODNN7EXAMPLE';
        $docStripe = implode('_', ['sk', 'test', '4eC39HqLyjWDarjtT1zdp7dc']);

        $rules = [
            [
                'category' => 'ANTHROPIC_KEY',
                'secret' => true,
                'post' => false,
                're' => '~(?<![A-Za-z0-9_])(sk-ant-(?:api[0-9]{2}|admin[0-9]{2}|oat[0-9]{2}|sid[0-9]{2})-[A-Za-z0-9_-]{16,160})(?![A-Za-z0-9_])~',
                'group' => 1,
                'check' => null,
            ],
            [
                'category' => 'OPENAI_KEY',
                'secret' => true,
                'post' => false,
                're' => '~(?<![A-Za-z0-9_])(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,200}|sk-[A-Za-z0-9]{20,64})(?![A-Za-z0-9_])~',
                'group' => 1,
                'check' => static fn(string $val): bool => strcasecmp($val, 'sk-test-example-0000') !== 0,
            ],
            [
                'category' => 'GITHUB_PAT',
                'secret' => true,
                'post' => false,
                're' => '~(?<![A-Za-z0-9_])(gh[pousr]_[A-Za-z0-9]{24,80}|github_pat_[A-Za-z0-9_]{24,120})(?![A-Za-z0-9_])~',
                'group' => 1,
                'check' => null,
            ],
            [
                'category' => 'AWS_KEY',
                'secret' => true,
                'post' => false,
                're' => '~(?<![A-Za-z0-9_])((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})(?![A-Za-z0-9_])~',
                'group' => 1,
                'check' => static fn(string $val): bool => $val !== $docAws,
            ],
            [
                'category' => 'SLACK_TOKEN',
                'secret' => true,
                'post' => false,
                're' => '~(?<![A-Za-z0-9_])(xox[baprs]-[0-9A-Za-z-]{16,120}|https://hooks\.slack\.com/services/T[A-Z0-9]{8,12}/B[A-Z0-9]{8,12}/[A-Za-z0-9]{20,40})(?![A-Za-z0-9_])~',
                'group' => 1,
                'check' => null,
            ],
            [
                'category' => 'STRIPE_KEY',
                'secret' => true,
                'post' => false,
                're' => '~(?<![A-Za-z0-9_])((?:sk_live|rk_live|sk_test|rk_test|whsec)_[A-Za-z0-9]{16,120})(?![A-Za-z0-9_])~',
                'group' => 1,
                'check' => static fn(string $val): bool => $val !== $docStripe,
            ],
            [
                'category' => 'DATABASE_URI',
                'secret' => true,
                'post' => false,
                're' => '~(?<![A-Za-z0-9_])((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?)://[^: \t\r\n\'"/@]{1,64}:[^ \t\r\n\'"/@]{6,128}@[^ \t\r\n\'"`<>]{3,160})~i',
                'group' => 1,
                'check' => null,
            ],
            [
                'category' => 'PASSWORD',
                'secret' => true,
                'post' => false,
                're' => '~(?<![A-Za-z0-9_?&-])["\']?([A-Za-z0-9_.-]{0,32}(?:password|passwd|passphrase|pwd))["\']?[ \t]{0,16}(?::=|=|:)[ \t]{0,16}"([^"\r\n]{6,256})"~i',
                'group' => 2,
                'check' => 'pwd_kv',
            ],
            [
                'category' => 'PASSWORD',
                'secret' => true,
                'post' => false,
                're' => '~(?<![A-Za-z0-9_?&-])["\']?([A-Za-z0-9_.-]{0,32}(?:password|passwd|passphrase|pwd))["\']?[ \t]{0,16}(?::=|=|:)[ \t]{0,16}\'([^\'\r\n]{6,256})\'~i',
                'group' => 2,
                'check' => 'pwd_kv',
            ],
            [
                'category' => 'PASSWORD',
                'secret' => true,
                'post' => false,
                're' => '~(?<![A-Za-z0-9_?&-])["\']?([A-Za-z0-9_.-]{0,32}(?:password|passwd|passphrase|pwd))["\']?[ \t]{0,16}(?::=|=|:)[ \t]{0,16}([^ \t\r\n\'"`,;]{6,256})~i',
                'group' => 2,
                'check' => 'pwd_kv',
            ],
            [
                'category' => 'PASSWORD',
                'secret' => true,
                'post' => false,
                're' => '~(?:^|(?<=[ \t\r\n\'"(]))(--(?:password|passwd|passphrase|pwd))(?:=|[ \t]{1,8})(?:"([^"\r\n]{6,256})"|\'([^\'\r\n]{6,256})\'|([^ \t\r\n\'"`;|&<>]{6,256}))~i',
                'group' => -1,
                'check' => 'pwd_val',
            ],
            [
                'category' => 'PASSWORD',
                'secret' => true,
                'post' => false,
                're' => '~[?&](?:password|passwd|passphrase|pwd)=([^&# \t\r\n\'"`<>]{6,256})~i',
                'group' => 1,
                'check' => 'pwd_val',
            ],
            [
                'category' => 'CREDIT_CARD',
                'secret' => false,
                'post' => true,
                're' => '~(?<![A-Za-z0-9_.-])((?:[0-9][ -]?){13,18}[0-9])(?![A-Za-z0-9_.-])~',
                'group' => 1,
                'check' => 'luhn',
            ],
            [
                'category' => 'SSN',
                'secret' => false,
                'post' => true,
                're' => '~(?<![A-Za-z0-9-])([0-9]{3}-[0-9]{2}-[0-9]{4})(?![A-Za-z0-9-])~',
                'group' => 1,
                'check' => 'ssn',
            ],
            [
                'category' => 'EMAIL',
                'secret' => false,
                'post' => true,
                're' => '~(?<![A-Za-z0-9_])([A-Za-z0-9_][A-Za-z0-9._%+-]{0,63}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,6}\.[A-Za-z]{2,16})(?![A-Za-z0-9_])~',
                'group' => 1,
                'check' => 'email',
            ],
            [
                'category' => 'IP_ADDRESS',
                'secret' => false,
                'post' => true,
                're' => '~(?<![.0-9A-Za-z])(' . self::IPV4_OCTET . '(?:\.' . self::IPV4_OCTET . '){3})(?![.0-9A-Za-z])~',
                'group' => 1,
                'check' => null,
            ],
        ];

        $textLen = strlen($text);
        foreach ($rules as $rule) {
            $cat = $rule['category'];
            if (!isset($activeCats[$cat]) && !($cat === 'PASSWORD' && isset($activeCats['ENV_SECRET_ASSIGNMENT']))) {
                continue;
            }
            $pos = 0;
            while ($pos < $textLen && preg_match($rule['re'], $text, $m, PREG_OFFSET_CAPTURE, $pos) === 1) {
                $m0Start = $m[0][1];
                $grp = $rule['group'];
                if ($grp === -1) {
                    $grp = 0;
                    foreach ([2, 3, 4] as $g) {
                        if (isset($m[$g]) && $m[$g][1] >= 0) {
                            $grp = $g;
                            break;
                        }
                    }
                }
                if ($grp <= 0 || !isset($m[$grp]) || $m[$grp][1] < 0) {
                    $pos = $m0Start + 1;
                    continue;
                }
                $val = $m[$grp][0];
                $vStart = $m[$grp][1];
                $vEnd = $vStart + strlen($val);

                if (isset($allowSet[$val]) || isset($allowSet[$m[0][0]])) {
                    $pos = $m0Start + 1;
                    continue;
                }
                if ($rule['post'] && $codeDiffImmunity && self::overlapsImmune($vStart, $vEnd, $immune)) {
                    $pos = $m0Start + 1;
                    continue;
                }

                $valid = true;
                $check = $rule['check'];
                if ($check instanceof \Closure) {
                    $valid = $check($val);
                } elseif ($check === 'pwd_kv') {
                    $valid = self::isValidPasswordKv($m[1][0], $val, $text, $m[1][1] + strlen($m[1][0]), $vStart);
                } elseif ($check === 'pwd_val') {
                    $valid = self::isValidPasswordValue($val);
                } elseif ($check === 'ssn') {
                    $valid = self::isValidSsn($val);
                } elseif ($check === 'luhn') {
                    $valid = self::isValidLuhn($val);
                } elseif ($check === 'email') {
                    $valid = self::isValidEmail($val, $text, $vEnd);
                }

                if (!$valid) {
                    $pos = $m0Start + 1;
                    continue;
                }

                $candidates[] = [
                    'category' => $cat,
                    'secret' => $rule['secret'],
                    'start' => $vStart,
                    'end' => $vEnd,
                ];
                $pos = $vEnd > $m0Start ? $vEnd : $m0Start + 1;
            }
        }

        if (isset($activeCats['CUSTOM_DENYLIST']) && !empty($pr['denylist'])) {
            foreach ($pr['denylist'] as $term) {
                if (!is_string($term) || $term === '') {
                    continue;
                }
                $isPrefix = str_ends_with($term, '-') || str_ends_with($term, '_');
                $pos = 0;
                while (($idx = stripos($text, $term, $pos)) !== false) {
                    $end = $idx + strlen($term);
                    if ($isPrefix) {
                        while ($end < $textLen && (ctype_alnum($text[$end]) || $text[$end] === '_' || $text[$end] === '-')) {
                            $end++;
                        }
                    }
                    $matchedVal = substr($text, $idx, $end - $idx);
                    if (!isset($allowSet[$matchedVal]) && !isset($allowSet[$term])) {
                        $candidates[] = [
                            'category' => 'CUSTOM_DENYLIST',
                            'secret' => true,
                            'start' => $idx,
                            'end' => $end,
                        ];
                    }
                    $pos = $end > $idx ? $end : $idx + 1;
                }
            }
        }

        if ($candidates === []) {
            return [[], $immune];
        }

        usort($candidates, static function (array $a, array $b): int {
            if ($a['secret'] !== $b['secret']) {
                return $a['secret'] ? -1 : 1;
            }
            $lenCmp = ($b['end'] - $b['start']) <=> ($a['end'] - $a['start']);
            return $lenCmp !== 0 ? $lenCmp : ($a['start'] <=> $b['start']);
        });

        $kept = [];
        foreach ($candidates as $cand) {
            $overlaps = false;
            foreach ($kept as $k) {
                if ($cand['start'] < $k['end'] && $cand['end'] > $k['start']) {
                    $overlaps = true;
                    break;
                }
            }
            if (!$overlaps) {
                $kept[] = $cand;
            }
        }

        usort($kept, static fn(array $a, array $b): int => $a['start'] <=> $b['start']);
        return [$kept, $immune];
    }

    /**
     * @param array<int, array{0: int, 1: int}> $immune
     */
    private static function overlapsImmune(int $start, int $end, array $immune): bool
    {
        foreach ($immune as $sp) {
            if ($start < $sp[1] && $end > $sp[0]) {
                return true;
            }
        }
        return false;
    }

    /**
     * @param array{category: string, secret: bool, start: int, end: int} $match
     * @param array<string, int> $counts
     */
    private static function formatTag(array $match, string $rawVal, string $style, array &$counts): string
    {
        $cat = $match['category'];
        return match ($style) {
            'category-tag' => "[{$cat}]",
            'indexed-placeholder' => (static function () use ($cat, &$counts): string {
                $counts[$cat] = ($counts[$cat] ?? 0) + 1;
                return "[{$cat}_{$counts[$cat]}]";
            })(),
            'mask' => $match['secret'] ? "[{$cat}_REDACTED]" : (substr($rawVal, 0, 3) . '***'),
            'hash' => "[{$cat}_" . self::fnv1aHex($rawVal) . ']',
            default => $match['secret'] ? "[{$cat}_REDACTED]" : "[{$cat}]",
        };
    }

    private static function fnv1aHex(string $value): string
    {
        $h = 0x811c9dc5;
        $len = strlen($value);
        for ($i = 0; $i < $len; $i++) {
            $h ^= ord($value[$i]);
            $h = ($h * 0x01000193) & 0xffffffff;
        }
        return sprintf('%08x', $h);
    }

    /**
     * @param array<string, mixed> $pr
     * @return array<int, string>
     */
    private static function expandCategories(array $pr): array
    {
        $list = [];
        if (isset($pr['categories']) && is_array($pr['categories'])) {
            foreach ($pr['categories'] as $c) {
                if (!in_array($c, $list, true)) {
                    $list[] = $c;
                }
            }
        } else {
            foreach (($pr['presets'] ?? []) as $preset) {
                $group = match ($preset) {
                    'secrets' => self::SECRET_CATEGORIES,
                    'financial' => self::FINANCIAL_CATEGORIES,
                    'clinical' => self::CLINICAL_CATEGORIES,
                    'pii' => self::PERSONAL_CATEGORIES,
                    default => [],
                };
                foreach ($group as $c) {
                    if (!in_array($c, $list, true)) {
                        $list[] = $c;
                    }
                }
            }
        }
        if (!empty($pr['denylist']) && !in_array('CUSTOM_DENYLIST', $list, true)) {
            $list[] = 'CUSTOM_DENYLIST';
        }
        return $list;
    }

    private static function isValidPasswordKv(string $key, string $val, string $fullText, int $keyEnd, int $valStart): bool
    {
        if ($key === '' || $key === 'PWD' || $key === 'OLDPWD') {
            return false;
        }
        $lower = strtolower($key);
        foreach (['_hash', '_file', '_path', '_env', '_field'] as $suffix) {
            if (str_ends_with($lower, $suffix)) {
                return false;
            }
        }
        $between = substr($fullText, $keyEnd, max(0, $valStart - $keyEnd));
        foreach (['==', '!=', '<=', '>=', '=>'] as $op) {
            if (str_contains($between, $op)) {
                return false;
            }
        }
        return self::isValidPasswordValue($val);
    }

    private static function isValidPasswordValue(string $val): bool
    {
        if (strlen(trim($val)) < 6) {
            return false;
        }
        if (isset(self::PASSWORD_REJECT_LOWER[strtolower($val)])) {
            return false;
        }
        if (str_starts_with($val, '${') || str_starts_with($val, '$') || str_starts_with($val, '/')) {
            return false;
        }
        if (str_starts_with($val, '<') && str_ends_with($val, '>')) {
            return false;
        }
        if (preg_match('~\A(?:os\.getenv|os\.environ|process\.env|system\.getenv|getenv\(|https?://)~i', $val) === 1) {
            return false;
        }
        return true;
    }

    private static function isValidSsn(string $val): bool
    {
        $parts = explode('-', $val);
        if (count($parts) !== 3) {
            return false;
        }
        $area = (int) $parts[0];
        $group = (int) $parts[1];
        $serial = (int) $parts[2];
        return $area !== 0 && $area !== 666 && $area < 900 && $group !== 0 && $serial !== 0;
    }

    private static function isValidLuhn(string $raw): bool
    {
        $digits = [];
        $len = strlen($raw);
        for ($i = 0; $i < $len; $i++) {
            $ch = $raw[$i];
            if ($ch >= '0' && $ch <= '9') {
                $digits[] = ord($ch) - 48;
            } elseif ($ch !== ' ' && $ch !== '-') {
                return false;
            }
        }
        $count = count($digits);
        if ($count < 13 || $count > 19 || count(array_unique($digits)) === 1) {
            return false;
        }
        $sum = 0;
        $alt = false;
        for ($i = $count - 1; $i >= 0; $i--) {
            $d = $digits[$i];
            if ($alt) {
                $d *= 2;
                if ($d > 9) {
                    $d -= 9;
                }
            }
            $sum += $d;
            $alt = !$alt;
        }
        return ($sum % 10) === 0;
    }

    private static function isValidEmail(string $val, string $fullText, int $endPos): bool
    {
        $atIdx = strrpos($val, '@');
        if ($atIdx === false || $atIdx <= 0) {
            return false;
        }
        $domain = strtolower(substr($val, $atIdx + 1));
        if (in_array($domain, ['example.com', 'example.org', 'example.net', 'localhost', 'test.local'], true)) {
            return false;
        }
        if (strncasecmp($val, 'git@', 4) === 0 && $endPos < strlen($fullText) && $fullText[$endPos] === ':') {
            return false;
        }
        if (preg_match('~\A[1-4]x\.(?:png|jpg|jpeg|svg|webp|gif)\z~', $domain) === 1) {
            return false;
        }
        return true;
    }

    private static function isStreamSpace(string $ch): bool
    {
        return $ch === ' ' || $ch === "\t" || $ch === "\r" || $ch === "\n" || $ch === "\v" || $ch === "\f";
    }

    private static function normalizePosixPath(string $filePath): string
    {
        $raw = str_replace('\\', '/', $filePath);
        $isAbs = str_starts_with($raw, '/');
        $stack = [];
        foreach (explode('/', $raw) as $seg) {
            if ($seg === '' || $seg === '.') {
                continue;
            }
            if ($seg === '..') {
                if ($stack !== [] && $stack[count($stack) - 1] !== '..') {
                    array_pop($stack);
                } elseif (!$isAbs) {
                    $stack[] = '..';
                }
            } else {
                $stack[] = $seg;
            }
        }
        return implode('/', $stack);
    }

    private static function globToRegex(string $pattern): string
    {
        $norm = str_replace('\\', '/', trim($pattern));
        while (str_starts_with($norm, './')) {
            $norm = substr($norm, 2);
        }
        $norm = ltrim($norm, '/');

        $buf = '~^';
        $i = 0;
        $n = strlen($norm);
        while ($i < $n) {
            if ($i + 3 <= $n && substr($norm, $i, 3) === '**/') {
                $buf .= '(?:.*/)?';
                $i += 3;
            } elseif ($i + 2 <= $n && substr($norm, $i, 2) === '**') {
                $buf .= '.*';
                $i += 2;
            } elseif ($norm[$i] === '*') {
                $buf .= '[^/]*';
                $i++;
            } elseif ($norm[$i] === '?') {
                $buf .= '[^/]';
                $i++;
            } else {
                $buf .= preg_quote($norm[$i], '~');
                $i++;
            }
        }
        $buf .= '$~is';
        return $buf;
    }

    /**
     * @param array<int, string> $a
     * @param array<int, string> $b
     * @return array<int, string>
     */
    private static function unionPreserve(array $a, array $b): array
    {
        $out = [];
        foreach (array_merge($a, $b) as $item) {
            if (!in_array($item, $out, true)) {
                $out[] = $item;
            }
        }
        return $out;
    }

    /**
     * @param array<string, int> $rank
     */
    private static function stricterAction(string $a, string $b, array $rank): string
    {
        return ($rank[$a] ?? 0) >= ($rank[$b] ?? 0) ? $a : $b;
    }

    private static function stricterToolCall(string $a, string $b): string
    {
        if (($a === 'block_secrets' && $b === 'redact') || ($a === 'redact' && $b === 'block_secrets')) {
            return 'block';
        }
        return self::stricterAction($a, $b, self::TOOL_CALL_RANK);
    }

    /**
     * @param array<string, string> $boundaries
     */
    private static function applyBoundaryAction(array &$boundaries, string $key, string $action, int $lineNo): void
    {
        switch ($key) {
            case 'input':
                if (!isset(self::TEXT_RANK[$action])) {
                    throw new GuardsPolicyParseException("Invalid boundaries.input action '{$action}'", $lineNo);
                }
                $boundaries['input'] = $action;
                break;
            case 'tool_call':
                if (!isset(self::TOOL_CALL_RANK[$action])) {
                    throw new GuardsPolicyParseException("Invalid boundaries.tool_call action '{$action}'", $lineNo);
                }
                $boundaries['toolCall'] = $action;
                break;
            case 'tool_output':
                if (!isset(self::TEXT_RANK[$action])) {
                    throw new GuardsPolicyParseException("Invalid boundaries.tool_output action '{$action}'", $lineNo);
                }
                $boundaries['toolOutput'] = $action;
                break;
            case 'stream_output':
                if (!isset(self::TEXT_RANK[$action])) {
                    throw new GuardsPolicyParseException("Invalid boundaries.stream_output action '{$action}'", $lineNo);
                }
                $boundaries['streamOutput'] = $action;
                break;
            case 'memory_write':
                if (!isset(self::MEMORY_WRITE_RANK[$action])) {
                    throw new GuardsPolicyParseException("Invalid boundaries.memory_write action '{$action}'", $lineNo);
                }
                $boundaries['memoryWrite'] = $action;
                break;
        }
    }

    /**
     * @return array<int, string>
     */
    private static function allCategories(): array
    {
        return array_merge(
            self::SECRET_CATEGORIES,
            self::FINANCIAL_CATEGORIES,
            self::CLINICAL_CATEGORIES,
            self::PERSONAL_CATEGORIES,
            ['CUSTOM_DENYLIST']
        );
    }

    private static function validateListElement(string $key, string $value, int $lineNo): void
    {
        if ($key === 'presets' && !in_array($value, self::VALID_PRESETS, true)) {
            throw new GuardsPolicyParseException("Unknown pii_redaction preset '{$value}'", $lineNo);
        }
        if ($key === 'categories' && !in_array($value, self::allCategories(), true)) {
            throw new GuardsPolicyParseException("Unknown pii_redaction category '{$value}'", $lineNo);
        }
        if ($key === 'deny_paths' && trim($value) === '') {
            throw new GuardsPolicyParseException('deny_paths entries must not be empty', $lineNo);
        }
    }

    private static function countLeadingSpaces(string $line, int $lineNo): int
    {
        $count = 0;
        $len = strlen($line);
        for ($i = 0; $i < $len; $i++) {
            $ch = $line[$i];
            if ($ch === ' ') {
                $count++;
            } elseif ($ch === "\t") {
                throw new GuardsPolicyParseException('Tabs are not permitted in YAML frontmatter indentation', $lineNo);
            } else {
                break;
            }
        }
        return $count;
    }

    private static function stripInlineComment(string $raw): string
    {
        $inSingle = false;
        $inDouble = false;
        $len = strlen($raw);
        for ($i = 0; $i < $len; $i++) {
            $c = $raw[$i];
            if ($inSingle) {
                if ($c === "'") {
                    if ($i + 1 < $len && $raw[$i + 1] === "'") {
                        $i++;
                    } else {
                        $inSingle = false;
                    }
                }
            } elseif ($inDouble) {
                if ($c === '\\') {
                    $i++;
                } elseif ($c === '"') {
                    $inDouble = false;
                }
            } else {
                if ($c === "'") {
                    $inSingle = true;
                } elseif ($c === '"') {
                    $inDouble = true;
                } elseif ($c === '#' && ($i === 0 || $raw[$i - 1] === ' ' || $raw[$i - 1] === "\t")) {
                    return rtrim(substr($raw, 0, $i));
                }
            }
        }
        return rtrim($raw);
    }

    private static function findKeyColon(string $line): int
    {
        $inSingle = false;
        $inDouble = false;
        $len = strlen($line);
        for ($i = 0; $i < $len; $i++) {
            $c = $line[$i];
            if ($inSingle) {
                if ($c === "'") {
                    if ($i + 1 < $len && $line[$i + 1] === "'") {
                        $i++;
                    } else {
                        $inSingle = false;
                    }
                }
            } elseif ($inDouble) {
                if ($c === '\\') {
                    $i++;
                } elseif ($c === '"') {
                    $inDouble = false;
                }
            } else {
                if ($c === "'") {
                    $inSingle = true;
                } elseif ($c === '"') {
                    $inDouble = true;
                } elseif ($c === ':' && ($i + 1 === $len || $line[$i + 1] === ' ' || $line[$i + 1] === "\t")) {
                    return $i;
                }
            }
        }
        return -1;
    }

    private static function unquoteKeyIfNeeded(string $rawKey, int $lineNo): string
    {
        if (
            strlen($rawKey) >= 2
            && ((str_starts_with($rawKey, '"') && str_ends_with($rawKey, '"'))
                || (str_starts_with($rawKey, "'") && str_ends_with($rawKey, "'")))
        ) {
            return self::parseYamlString($rawKey, $lineNo);
        }
        return $rawKey;
    }

    private static function parseYamlBool(string $raw, string $key, int $lineNo): bool
    {
        if ($raw === 'true') {
            return true;
        }
        if ($raw === 'false') {
            return false;
        }
        throw new GuardsPolicyParseException("Expected boolean for '{$key}', got '{$raw}'", $lineNo);
    }

    private static function parseYamlInt(string $raw, string $key, int $lineNo): int
    {
        if (preg_match('~\A[0-9]+\z~', $raw) !== 1) {
            throw new GuardsPolicyParseException("Expected positive integer for '{$key}', got '{$raw}'", $lineNo);
        }
        return (int) $raw;
    }

    private static function parseYamlString(string $raw, int $lineNo): string
    {
        if ($raw === '') {
            throw new GuardsPolicyParseException('Expected string value, got empty', $lineNo);
        }
        if (str_starts_with($raw, '[')) {
            throw new GuardsPolicyParseException('Expected scalar string, got list', $lineNo);
        }
        if (str_starts_with($raw, '"')) {
            if (strlen($raw) < 2 || !str_ends_with($raw, '"')) {
                throw new GuardsPolicyParseException('Unterminated double-quoted string', $lineNo);
            }
            $out = '';
            $limit = strlen($raw) - 1;
            for ($i = 1; $i < $limit; $i++) {
                $c = $raw[$i];
                if ($c === '\\') {
                    if ($i + 1 >= $limit) {
                        throw new GuardsPolicyParseException('Invalid trailing backslash', $lineNo);
                    }
                    $i++;
                    $out .= match ($raw[$i]) {
                        '"' => '"',
                        '\\' => '\\',
                        'n' => "\n",
                        'r' => "\r",
                        't' => "\t",
                        '/' => '/',
                        default => $raw[$i],
                    };
                } else {
                    $out .= $c;
                }
            }
            return $out;
        }
        if (str_starts_with($raw, "'")) {
            if (strlen($raw) < 2 || !str_ends_with($raw, "'")) {
                throw new GuardsPolicyParseException('Unterminated single-quoted string', $lineNo);
            }
            return str_replace("''", "'", substr($raw, 1, -1));
        }
        return $raw;
    }

    /**
     * @return array<int, string>
     */
    private static function parseInlineList(string $raw, int $lineNo): array
    {
        if (strlen($raw) < 2 || !str_starts_with($raw, '[') || !str_ends_with($raw, ']')) {
            throw new GuardsPolicyParseException("Expected YAML inline list '[...]', got '{$raw}'", $lineNo);
        }
        $inner = trim(substr($raw, 1, -1));
        if ($inner === '') {
            return [];
        }

        $result = [];
        $tokenStart = 0;
        $inSingle = false;
        $inDouble = false;
        $len = strlen($inner);
        for ($i = 0; $i <= $len; $i++) {
            if ($i === $len) {
                if ($inSingle || $inDouble) {
                    throw new GuardsPolicyParseException('Unterminated quote inside inline list', $lineNo);
                }
                $part = trim(substr($inner, $tokenStart, $i - $tokenStart));
                if ($part !== '') {
                    $result[] = self::parseYamlString($part, $lineNo);
                }
                break;
            }
            $c = $inner[$i];
            if ($inSingle) {
                if ($c === "'") {
                    if ($i + 1 < $len && $inner[$i + 1] === "'") {
                        $i++;
                    } else {
                        $inSingle = false;
                    }
                }
            } elseif ($inDouble) {
                if ($c === '\\') {
                    $i++;
                } elseif ($c === '"') {
                    $inDouble = false;
                }
            } else {
                if ($c === "'") {
                    $inSingle = true;
                } elseif ($c === '"') {
                    $inDouble = true;
                } elseif ($c === ',') {
                    $part = trim(substr($inner, $tokenStart, $i - $tokenStart));
                    if ($part === '') {
                        throw new GuardsPolicyParseException('Empty element in inline list', $lineNo);
                    }
                    $result[] = self::parseYamlString($part, $lineNo);
                    $tokenStart = $i + 1;
                }
            }
        }
        return $result;
    }
}
