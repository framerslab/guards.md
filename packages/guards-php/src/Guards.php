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
    public const VERSION = '1.3.7';

    public const BUILTIN_ACTION_NAMES = [
        'send_email',
        'send_message',
        'post_public',
        'deploy',
        'publish_package',
        'spend_money',
        'delete_data',
    ];

    private const VALID_ACTION_DECISIONS = ['ask', 'deny'];
    private const VALID_ACTION_RULE_KEYS = ['decision', 'tools', 'commands', 'review'];
    private const ACTION_DECISION_RANK = ['ask' => 1, 'deny' => 2];

    private const VALID_TOP_KEYS = [
        '$schema', 'guards_spec', 'issuer', 'standard', 'license', 'mode', 'preset',
        'allow_subdir_relax', 'boundaries', 'pii_redaction', 'premise_guard', 'actions',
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
    private const PENDING_JWT_RE = '~(?:^|[ \t\r\n\'"(=,:])(eyJ[A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]*){0,2})\z~';
    private const ROUTING_CUE_RE = '~(?:routing|aba|rtn|ach|wire|bank)~i';

    private const ENV_SECRET_REJECT_LOWER = [
        'your_api_key' => true, 'your-api-key' => true, 'your_secret_key' => true,
        'your-secret-key' => true, 'your_token' => true, 'your-token' => true,
        'redacted' => true, 'replace_me' => true, 'replace-me' => true,
        'changeme' => true, 'change_me' => true, 'example' => true,
        'dummy' => true, 'none' => true, 'null' => true, 'undefined' => true,
        'sk-test-example-0000' => true,
    ];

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
            'actions' => [],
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
        $currentActionName = null;
        $currentActionSeenProps = [];
        $currentActionListField = null;
        $rawActionObjects = [];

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
                if (($indent === 4 || $indent === 6) && $currentSection === 'actions' && $currentActionName !== null && $currentActionListField !== null) {
                    $val = self::parseYamlString($itemRaw, $lineNo);
                    if (trim($val) === '') {
                        throw new GuardsPolicyParseException('Action pattern list entries must be non-empty strings', $lineNo);
                    }
                    $rawActionObjects[$currentActionName][$currentActionListField][] = $val;
                    continue;
                }
                if ($indent >= 6 && $inVaultAllowTools && $currentVaultTool !== null) {
                    $val = self::parseYamlString($itemRaw, $lineNo);
                    $policy['piiRedaction']['vaultAllowTools'][$currentVaultTool][] = $val;
                    continue;
                }
                if ($indent >= 4 && $activeListOwner !== null && $activeListField !== null) {
                    $val = self::parseListString($itemRaw, $lineNo, $activeListOwner);
                    self::validateListElement($activeListOwner, $val, $lineNo);
                    $policy['piiRedaction'][$activeListField][] = $val;
                    continue;
                }
                throw new GuardsPolicyParseException("Unexpected YAML list item '{$trimmed}'", $lineNo);
            }

            $currentActionListField = null;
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
                $currentActionName = null;
                $currentActionSeenProps = [];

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
                    case 'actions':
                        if ($rawVal !== '' && $rawVal !== '{}') {
                            throw new GuardsPolicyParseException("Section '{$key}' must be a mapping", $lineNo);
                        }
                        if ($rawVal === '') {
                            $currentSection = $key;
                            $seenNested[$key] = [];
                        }
                        break;
                }
                continue;
            }

            if ($currentSection === null) {
                throw new GuardsPolicyParseException("Unexpected indented key '{$key}' outside section", $lineNo);
            }

            if ($indent >= 4 && $currentSection === 'actions' && $currentActionName !== null) {
                if ($indent !== 4) {
                    throw new GuardsPolicyParseException("Unexpected indentation ({$indent} spaces) for '{$key}'", $lineNo);
                }
                if (!in_array($key, self::VALID_ACTION_RULE_KEYS, true)) {
                    throw new GuardsPolicyParseException("Unknown key '{$key}' in actions.{$currentActionName}", $lineNo);
                }
                if (isset($currentActionSeenProps[$key])) {
                    throw new GuardsPolicyParseException("Duplicate key '{$key}' in actions.{$currentActionName}", $lineNo);
                }
                $currentActionSeenProps[$key] = true;
                if ($key === 'decision') {
                    $dec = self::parseYamlString($rawVal, $lineNo);
                    if (!in_array($dec, self::VALID_ACTION_DECISIONS, true)) {
                        throw new GuardsPolicyParseException("Invalid decision '{$dec}' in actions.{$currentActionName} (expected 'ask' or 'deny')", $lineNo);
                    }
                    $rawActionObjects[$currentActionName]['decision'] = $dec;
                } else {
                    if ($rawVal === '') {
                        $rawActionObjects[$currentActionName][$key] = [];
                        $currentActionListField = $key;
                    } else {
                        $parsedList = self::parseInlineList($rawVal, $lineNo);
                        foreach ($parsedList as $entry) {
                            if (trim($entry) === '') {
                                throw new GuardsPolicyParseException("actions.{$currentActionName}.{$key} entries must be non-empty strings", $lineNo);
                            }
                        }
                        $rawActionObjects[$currentActionName][$key] = $parsedList;
                    }
                }
                continue;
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
            $currentActionName = null;
            $currentActionSeenProps = [];

            if (isset($seenNested[$currentSection][$key])) {
                throw new GuardsPolicyParseException("Duplicate key '{$key}' in '{$currentSection}'", $lineNo);
            }
            $seenNested[$currentSection][$key] = true;

            if ($currentSection === 'actions') {
                if ($key === '') {
                    throw new GuardsPolicyParseException('Action key must not be empty', $lineNo);
                }
                if (in_array($key, self::FORBIDDEN_KEYS, true)) {
                    throw new GuardsPolicyParseException("Forbidden prototype-pollution key '{$key}' in actions", $lineNo);
                }
                if ($rawVal === '') {
                    $currentActionName = $key;
                    $rawActionObjects[$key] = [
                        'decision' => null,
                        'tools' => [],
                        'commands' => [],
                        'review' => [],
                    ];
                    $policy['actions'][$key] = null;
                } elseif ($rawVal === '{}') {
                    throw new GuardsPolicyParseException("Invalid empty rule for actions.{$key} (missing required decision)", $lineNo);
                } else {
                    $dec = self::parseYamlString($rawVal, $lineNo);
                    if (!in_array($dec, self::VALID_ACTION_DECISIONS, true)) {
                        throw new GuardsPolicyParseException("Invalid action decision '{$dec}' for actions.{$key} (expected 'ask' or 'deny')", $lineNo);
                    }
                    if (!in_array($key, self::BUILTIN_ACTION_NAMES, true)) {
                        throw new GuardsPolicyParseException("Unknown built-in action '{$key}'; custom actions must specify tools or commands", $lineNo);
                    }
                    $policy['actions'][$key] = $dec;
                }
            } elseif ($currentSection === 'boundaries') {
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
                            $parsedList = self::parseInlineList($rawVal, $lineNo, $key);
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

        foreach ($rawActionObjects as $actName => $obj) {
            $dec = $obj['decision'];
            if (!is_string($dec) || !in_array($dec, self::VALID_ACTION_DECISIONS, true)) {
                throw new GuardsPolicyParseException("Invalid or missing decision in actions.{$actName} (expected 'ask' or 'deny')");
            }
            $tools = $obj['tools'];
            $cmds = $obj['commands'];
            $rev = $obj['review'];
            if (!in_array($actName, self::BUILTIN_ACTION_NAMES, true) && $tools === [] && $cmds === []) {
                throw new GuardsPolicyParseException("Custom action '{$actName}' must specify at least one pattern in tools or commands");
            }
            if (in_array($actName, self::BUILTIN_ACTION_NAMES, true) && $tools === [] && $cmds === [] && $rev === []) {
                $policy['actions'][$actName] = $dec;
            } else {
                $policy['actions'][$actName] = [
                    'decision' => $dec,
                    'tools' => $tools,
                    'commands' => $cmds,
                    'review' => $rev,
                ];
            }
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
        $p['actions'] = is_array($parent['actions'] ?? null) ? $parent['actions'] : [];
        $c['actions'] = is_array($child['actions'] ?? null) ? $child['actions'] : [];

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
            'actions' => self::mergeActionMaps($p['actions'], $c['actions']),
        ];
    }

    /**
     * @param array<string, mixed> $parentActions
     * @param array<string, mixed> $childActions
     * @return array<string, mixed>
     */
    private static function mergeActionMaps(array $parentActions, array $childActions): array
    {
        $keys = self::unionPreserve(
            array_map('strval', array_keys($parentActions)),
            array_map('strval', array_keys($childActions))
        );
        $out = [];
        foreach ($keys as $k) {
            if (in_array($k, self::FORBIDDEN_KEYS, true)) {
                continue;
            }
            $hasP = array_key_exists($k, $parentActions);
            $hasC = array_key_exists($k, $childActions);
            if ($hasP && !$hasC) {
                $out[$k] = $parentActions[$k];
                continue;
            }
            if (!$hasP && $hasC) {
                $out[$k] = $childActions[$k];
                continue;
            }
            $pRaw = $parentActions[$k];
            $cRaw = $childActions[$k];
            $pObj = is_string($pRaw) ? ['decision' => $pRaw, 'tools' => [], 'commands' => [], 'review' => []] : (array) $pRaw;
            $cObj = is_string($cRaw) ? ['decision' => $cRaw, 'tools' => [], 'commands' => [], 'review' => []] : (array) $cRaw;
            $pDec = (string) ($pObj['decision'] ?? 'ask');
            $cDec = (string) ($cObj['decision'] ?? 'ask');
            $dec = (self::ACTION_DECISION_RANK[$pDec] ?? 0) >= (self::ACTION_DECISION_RANK[$cDec] ?? 0) ? $pDec : $cDec;
            $tools = self::unionPreserve($pObj['tools'] ?? [], $cObj['tools'] ?? []);
            $cmds = self::unionPreserve($pObj['commands'] ?? [], $cObj['commands'] ?? []);
            $rev = self::unionPreserve($pObj['review'] ?? [], $cObj['review'] ?? []);
            if (in_array($k, self::BUILTIN_ACTION_NAMES, true) && $tools === [] && $cmds === [] && $rev === []) {
                $out[$k] = $dec;
            } else {
                $out[$k] = [
                    'decision' => $dec,
                    'tools' => $tools,
                    'commands' => $cmds,
                    'review' => $rev,
                ];
            }
        }
        return $out;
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

        $maxTokRaw = (int) ($pr['maxTokenChars'] ?? 2048);
        $configuredMaxTok = max(64, min(65536, $maxTokRaw > 0 ? $maxTokRaw : 2048));
        $hb = (int) ($pr['holdbackChars'] ?? 256);
        if ($hb <= 0) {
            $hb = 256;
        }
        foreach (($pr['denylist'] ?? []) as $term) {
            if (!is_string($term)) {
                continue;
            }
            $tLen = strlen($term);
            $ceiling = min(65536, max($configuredMaxTok, $tLen));
            if ($tLen > $hb && $tLen <= $ceiling) {
                $hb = $tLen;
            }
        }
        // An allowed value can still grow into a denied identifier.
        foreach (($pr['allowlist'] ?? []) as $term) {
            $hb = max($hb, min($configuredMaxTok, strlen($term)));
        }
        $holdback = max(64, $hb);
        $maxToken = max($holdback, $configuredMaxTok);
        $maxBlockRaw = (int) ($pr['maxBlockChars'] ?? 4096);
        $maxBlock = max($maxToken, $maxBlockRaw > 0 ? $maxBlockRaw : 4096);
        $leftLimit = 96;
        $style = (string) ($pr['style'] ?? 'placeholder');
        $counts = [];
        $pemActive = in_array('PEM_PRIVATE_KEY', self::expandCategories($pr), true);

        $leftContext = '';
        $buf = '';
        $utf8Carry = '';
        $drainingPem = false;
        $pemDrainTail = '';
        $drainingPrefixToken = false;

        foreach ($chunks as $rawChunk) {
            $rawStr = (string) $rawChunk;
            if ($rawStr === '') {
                continue;
            }
            [$chunk, $utf8Carry] = self::splitCompleteUtf8($utf8Carry . $rawStr);
            if ($chunk === '') {
                continue;
            }

            if ($drainingPrefixToken) {
                $idx = 0;
                $cLen = strlen($chunk);
                while ($idx < $cLen && (ctype_alnum($chunk[$idx]) || $chunk[$idx] === '_' || $chunk[$idx] === '-')) {
                    $idx++;
                }
                if ($idx === $cLen) {
                    continue;
                }
                $drainingPrefixToken = false;
                $chunk = substr($chunk, $idx);
            }

            if ($drainingPem) {
                $combined = $pemDrainTail . $chunk;
                if (preg_match(self::PEM_END_RE, $combined, $em, PREG_OFFSET_CAPTURE) !== 1) {
                    $pemDrainTail = self::trimLeftContextUtf8($combined, 48);
                    continue;
                }
                $drainingPem = false;
                $pemDrainTail = '';
                $endAfterFooter = $em[0][1] + strlen($em[0][0]);
                $leftContext = self::trimLeftContextUtf8($leftContext . $em[0][0], $leftLimit);
                $chunk = substr($combined, $endAfterFooter);
                if ($chunk === '') {
                    continue;
                }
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
            while ($safeCut > 0 && $safeCut < strlen($buf) && (ord($buf[$safeCut]) & 0xC0) === 0x80) {
                $safeCut--;
            }

            if ($pemActive) {
                $oversizedEmitted = false;
                $pemPos = 0;
                while (preg_match(self::PEM_BEGIN_RE, $window, $pm, PREG_OFFSET_CAPTURE, $pemPos) === 1) {
                    $bStart = $pm[0][1];
                    $bEnd = $bStart + strlen($pm[0][0]);
                    if ($bStart >= $base && preg_match(self::PEM_END_RE, $window, $unused, 0, $bEnd) !== 1) {
                        if (strlen($window) - $bStart > $maxBlock) {
                            $prefixLen = $bStart - $base;
                            $emitted = '';
                            if ($prefixLen > 0) {
                                $emitted .= self::renderStreamPrefix($buf, $prefixLen, $bufMatches, $base, $style, $counts);
                                $leftContext = self::trimLeftContextUtf8($leftContext . substr($buf, 0, $prefixLen), $leftLimit);
                            }
                            $pemMatch = ['category' => 'PEM_PRIVATE_KEY', 'secret' => true, 'start' => $bStart, 'end' => strlen($window)];
                            $emitted .= self::formatTag($pemMatch, 'PEM_PRIVATE_KEY', $style, $counts);
                            $afterBegin = substr($window, $bEnd);
                            $pemDrainTail = self::trimLeftContextUtf8($afterBegin, 48);
                            $drainingPem = true;
                            $buf = '';
                            if ($emitted !== '') {
                                yield $emitted;
                            }
                            $oversizedEmitted = true;
                            break;
                        }
                        $safeCut = min($safeCut, $bStart - $base);
                    }
                    $pemPos = $bEnd;
                }
                if ($oversizedEmitted) {
                    continue;
                }
            }

            $oversizedPrefixEmitted = false;
            foreach ($bufMatches as $m) {
                if ($m['end'] === strlen($window)) {
                    if ($m['category'] === 'CUSTOM_DENYLIST' && !empty($m['prefix']) && ($m['end'] - $m['start']) >= $maxToken) {
                        $prefixLen = $m['start'] - $base;
                        $emitted = '';
                        if ($prefixLen > 0) {
                            $emitted .= self::renderStreamPrefix($buf, $prefixLen, $bufMatches, $base, $style, $counts);
                            $leftContext = self::trimLeftContextUtf8($leftContext . substr($buf, 0, $prefixLen), $leftLimit);
                        }
                        $sampleMatched = substr($buf, $prefixLen, min(32, strlen($buf) - $prefixLen));
                        $leftContext = self::trimLeftContextUtf8($leftContext . $sampleMatched, $leftLimit);
                        $emitted .= self::formatTag($m, substr($window, $m['start'], $m['end'] - $m['start']), $style, $counts);
                        $drainingPrefixToken = true;
                        $buf = '';
                        if ($emitted !== '') {
                            yield $emitted;
                        }
                        $oversizedPrefixEmitted = true;
                        break;
                    }
                    $safeCut = min($safeCut, $m['start'] - $base);
                }
            }
            if ($oversizedPrefixEmitted) {
                continue;
            }

            foreach ([self::PENDING_QUOTED_PWD_RE, self::PENDING_CLI_PWD_RE, self::PENDING_URI_RE] as $pendingRe) {
                if (preg_match($pendingRe, $window, $pm, PREG_OFFSET_CAPTURE) === 1) {
                    $pIdx = $pm[0][1];
                    if ($pIdx >= $base) {
                        $safeCut = min($safeCut, $pIdx - $base);
                    }
                }
            }
            if (preg_match(self::PENDING_JWT_RE, $window, $pJwt, PREG_OFFSET_CAPTURE) === 1) {
                $jIdx = $pJwt[1][1];
                if ($jIdx >= $base && strlen($pJwt[1][0]) <= $maxToken) {
                    $safeCut = min($safeCut, $jIdx - $base);
                }
            }

            if ($safeCut > 0 && $safeCut < strlen($buf) && !self::isStreamSpace($buf[$safeCut - 1]) && !self::isStreamSpace($buf[$safeCut])) {
                $tokStart = $safeCut;
                while ($tokStart > 0 && !self::isStreamSpace($buf[$tokStart - 1]) && ($safeCut - $tokStart < $maxToken)) {
                    $tokStart--;
                }
                if (($safeCut - $tokStart <= 64) && ($tokStart === 0 || self::isStreamSpace($buf[$tokStart - 1]))) {
                    $safeCut = $tokStart;
                } else {
                    $tokEnd = $safeCut;
                    $bufLen = strlen($buf);
                    while ($tokEnd < $bufLen && !self::isStreamSpace($buf[$tokEnd]) && ($tokEnd - $tokStart < $maxToken)) {
                        $tokEnd++;
                    }
                    if ($tokEnd === $bufLen && ($tokEnd - $tokStart < $maxToken) && ($tokStart === 0 || self::isStreamSpace($buf[$tokStart - 1]))) {
                        $tokenSlice = substr($buf, $tokStart, $tokEnd - $tokStart);
                        if (str_contains($tokenSlice, '@') || str_contains($tokenSlice, '://')) {
                            $safeCut = $tokStart;
                        }
                    }
                }
            }

            if ($safeCut > 0) {
                $cutW = $base + $safeCut;
                foreach ($immuneSpans as $sp) {
                    if ($sp[0] < $cutW && $cutW < $sp[1] && $sp[0] >= $base && ($sp[1] - $sp[0] <= 128)) {
                        $safeCut = $sp[0] - $base;
                        break;
                    }
                }
                // Moving back to an immune span can put the cut inside a secret.
                $cutW = $base + $safeCut;
                foreach ($bufMatches as $m) {
                    if ($m['start'] < $cutW && $cutW < $m['end']) {
                        $safeCut = $m['start'] - $base;
                        break;
                    }
                }
                while ($safeCut > 0 && $safeCut < strlen($buf) && (ord($buf[$safeCut]) & 0xC0) === 0x80) {
                    $safeCut--;
                }
            }

            if ($safeCut <= 0) {
                continue;
            }

            $piece = self::renderStreamPrefix($buf, $safeCut, $bufMatches, $base, $style, $counts);
            $leftContext = self::trimLeftContextUtf8($leftContext . substr($buf, 0, $safeCut), $leftLimit);
            $buf = substr($buf, $safeCut);
            if ($piece !== '') {
                yield $piece;
            }
        }

        if ($utf8Carry !== '') {
            $buf .= $utf8Carry;
            $utf8Carry = '';
        }

        if (!$drainingPem && !$drainingPrefixToken && $buf !== '') {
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
                '~(?<![A-Za-z0-9_-])(?:[0-9a-f]{64}|[0-9a-f]{40})(?![A-Za-z0-9_])~',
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
                'category' => 'GCP_API_KEY',
                'secret' => true,
                'post' => false,
                're' => '~(?<![A-Za-z0-9_])(AIza[0-9A-Za-z_-]{35})(?![A-Za-z0-9_])~',
                'group' => 1,
                'check' => null,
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
                'category' => 'JWT_BEARER',
                'secret' => true,
                'post' => false,
                're' => '~(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{10,512}\.eyJ[A-Za-z0-9_-]{10,1024}\.[A-Za-z0-9_-]{10,512})(?![A-Za-z0-9_-])~',
                'group' => 1,
                'check' => null,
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
                'category' => 'NPM_TOKEN',
                'secret' => true,
                'post' => false,
                're' => '~(?<![A-Za-z0-9_])(npm_[A-Za-z0-9]{30,60})(?![A-Za-z0-9_])~',
                'group' => 1,
                'check' => null,
            ],
            [
                'category' => 'SENDGRID_KEY',
                'secret' => true,
                'post' => false,
                're' => '~(?<![A-Za-z0-9_])(SG\.[A-Za-z0-9_-]{16,64}\.[A-Za-z0-9_-]{16,64})(?![A-Za-z0-9_])~',
                'group' => 1,
                'check' => null,
            ],
            [
                'category' => 'HUGGINGFACE_TOKEN',
                'secret' => true,
                'post' => false,
                're' => '~(?<![A-Za-z0-9_])(hf_[A-Za-z0-9]{24,64})(?![A-Za-z0-9_])~',
                'group' => 1,
                'check' => null,
            ],
            [
                'category' => 'DOCKER_PAT',
                'secret' => true,
                'post' => false,
                're' => '~(?<![A-Za-z0-9_])(dckr_pat_[A-Za-z0-9_-]{24,64})(?![A-Za-z0-9_])~',
                'group' => 1,
                'check' => null,
            ],
            [
                'category' => 'DIGITALOCEAN_TOKEN',
                'secret' => true,
                'post' => false,
                're' => '~(?<![A-Za-z0-9_])(dop_v1_[a-f0-9]{64})(?![A-Za-z0-9_])~',
                'group' => 1,
                'check' => null,
            ],
            [
                'category' => 'TWILIO_KEY',
                'secret' => true,
                'post' => false,
                're' => '~(?<![A-Za-z0-9_])(SK[0-9a-f]{32})(?![A-Za-z0-9_])~',
                'group' => 1,
                'check' => null,
            ],
            [
                'category' => 'API_KEY',
                'secret' => true,
                'post' => false,
                're' => '~(?<![A-Za-z0-9_])((?:glpat-[A-Za-z0-9_-]{20,80}|GOCSPX-[A-Za-z0-9_-]{20,80}|xai-[A-Za-z0-9_-]{32,160}|gsk_[A-Za-z0-9]{32,120}))(?![A-Za-z0-9_])~',
                'group' => 1,
                'check' => null,
            ],
            [
                'category' => 'ENV_SECRET_ASSIGNMENT',
                'secret' => true,
                'post' => false,
                're' => '~(?<![A-Za-z0-9_])(?:[A-Z0-9_]{1,40}_)?(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_KEY|CLIENT_SECRET)[ \t]{0,8}=[ \t]{0,8}["\']?([A-Za-z0-9_./+=-]{12,256})["\']?~',
                'group' => 1,
                'check' => 'env_secret',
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
                'category' => 'IBAN',
                'secret' => false,
                'post' => true,
                're' => '~(?<![A-Za-z0-9_])([A-Z]{2}[0-9]{2}[A-Z0-9]{11,30})(?![A-Za-z0-9_])~',
                'group' => 1,
                'check' => 'iban',
            ],
            [
                'category' => 'ROUTING_NUMBER',
                'secret' => false,
                'post' => true,
                're' => '~(?<![A-Za-z0-9_])([0-9]{9})(?![A-Za-z0-9_])~',
                'group' => 1,
                'check' => 'routing',
            ],
            [
                'category' => 'TIN_EIN',
                'secret' => false,
                'post' => true,
                're' => '~(?<![A-Za-z0-9_])(?:EIN|TIN)[ \t:=#-]{1,6}([0-9]{2}-[0-9]{7})(?![A-Za-z0-9_])~i',
                'group' => 1,
                'check' => null,
            ],
            [
                'category' => 'NPI',
                'secret' => false,
                'post' => true,
                're' => '~(?<![A-Za-z0-9_])NPI[ \t:=#-]{1,6}([0-9]{10})(?![A-Za-z0-9_])~i',
                'group' => 1,
                'check' => null,
            ],
            [
                'category' => 'MRN',
                'secret' => false,
                'post' => true,
                're' => '~(?<![A-Za-z0-9_])MRN[ \t:=#-]{1,6}([A-Z0-9-]{6,16})(?![A-Za-z0-9_])~i',
                'group' => 1,
                'check' => null,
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
                'category' => 'PHONE',
                'secret' => false,
                'post' => true,
                're' => '~(?<![0-9])((?:\+1[ -]?)?\([2-9][0-9]{2}\)[ -]?[2-9][0-9]{2}-[0-9]{4}|\+[1-9][0-9]{7,14})(?![0-9])~',
                'group' => 1,
                'check' => null,
            ],
            [
                'category' => 'IP_ADDRESS',
                'secret' => false,
                'post' => true,
                're' => '~(?<![.0-9A-Za-z])(' . self::IPV4_OCTET . '(?:\.' . self::IPV4_OCTET . '){3})(?![.0-9A-Za-z])~',
                'group' => 1,
                'check' => null,
            ],
            [
                'category' => 'MAC_ADDRESS',
                'secret' => false,
                'post' => true,
                're' => '~(?<![A-Za-z0-9_])((?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})(?![A-Za-z0-9_])~',
                'group' => 1,
                'check' => null,
            ],
            [
                'category' => 'DATE_OF_BIRTH',
                'secret' => false,
                'post' => true,
                're' => '~(?<![A-Za-z0-9_])(?:DOB|date[ _-]of[ _-]birth)[ \t:=]{1,6}([0-9]{4}-[0-9]{2}-[0-9]{2}|[0-9]{2}/[0-9]{2}/[0-9]{4})(?![A-Za-z0-9_])~i',
                'group' => 1,
                'check' => null,
            ],
            [
                'category' => 'PASSPORT',
                'secret' => false,
                'post' => true,
                're' => '~(?<![A-Za-z0-9_])passport[ \t:=#-]{1,8}([A-Z0-9]{6,9})(?![A-Za-z0-9_])~i',
                'group' => 1,
                'check' => null,
            ],
            [
                'category' => 'DRIVERS_LICENSE',
                'secret' => false,
                'post' => true,
                're' => '~(?<![A-Za-z0-9_])(?:DL|driver\'?s?[ _-]license)[ \t:=#-]{1,8}([A-Z0-9-]{6,16})(?![A-Za-z0-9_])~i',
                'group' => 1,
                'check' => null,
            ],
            [
                'category' => 'STREET_ADDRESS',
                'secret' => false,
                'post' => true,
                're' => '~(?<![A-Za-z0-9_])([0-9]{1,5} [A-Z][A-Za-z0-9 .\'-]{2,40} (?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr))(?![A-Za-z0-9_])~',
                'group' => 1,
                'check' => null,
            ],
            [
                'category' => 'SOCIAL_HANDLE',
                'secret' => false,
                'post' => true,
                're' => '~(?<![A-Za-z0-9_])(?:handle|twitter|x|github)[ \t:=]{1,6}(@[A-Za-z0-9_]{2,30})(?![A-Za-z0-9_])~i',
                'group' => 1,
                'check' => null,
            ],
            [
                'category' => 'CRYPTO_ADDRESS',
                'secret' => false,
                'post' => true,
                're' => '~(?<![A-Za-z0-9_])(0x[a-fA-F0-9]{40})(?![A-Za-z0-9_])~',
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
                    $pos = $m0Start + strlen($m[0][0]);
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
                } elseif ($check === 'env_secret') {
                    $valid = self::isValidEnvSecretValue($val);
                } elseif ($check === 'pwd_kv') {
                    $valid = self::isValidPasswordKv($m[1][0], $val, $text, $m[1][1] + strlen($m[1][0]), $vStart);
                } elseif ($check === 'pwd_val') {
                    $valid = self::isValidPasswordValue($val);
                } elseif ($check === 'iban') {
                    $valid = self::isValidIbanMod97($val);
                } elseif ($check === 'routing') {
                    $valid = self::isValidRoutingNumber($val, $text, $vStart);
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
                // stripos folds ASCII only. Keep byte offsets even when case changes byte length.
                $pattern = preg_match('/[^\x00-\x7f]/', $term) ? '~' . preg_quote($term, '~') . '~iu' : null;
                $pos = 0;
                while ($pos < $textLen) {
                    if ($pattern !== null && preg_match($pattern, $text, $hit, PREG_OFFSET_CAPTURE, $pos) === 1) {
                        [$literal, $idx] = $hit[0];
                    } else {
                        $idx = stripos($text, $term, $pos);
                        if ($idx === false) {
                            break;
                        }
                        $literal = $term;
                    }
                    $end = $idx + strlen($literal);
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
                            'prefix' => $isPrefix,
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
            // A short hash of a password can be guessed back.
            'hash' => $match['secret'] && $cat !== 'CUSTOM_DENYLIST' ? "[{$cat}_REDACTED]" : "[{$cat}_" . self::fnv1aHex($rawVal) . ']',
            default => $match['secret'] ? "[{$cat}_REDACTED]" : "[{$cat}]",
        };
    }

    private static function fnv1aHex(string $value): string
    {
        $h = 0x811c9dc5;
        $len = strlen($value);
        // JavaScript hashes UTF-16 units. Keep the byte fallback for malformed input.
        $utf8 = preg_match('//u', $value) === 1;
        for ($i = 0; $i < $len; $i++) {
            $unit = ord($value[$i]);
            if ($utf8 && $unit >= 0xc0) {
                $extra = $unit < 0xe0 ? 1 : ($unit < 0xf0 ? 2 : 3);
                $unit &= 0x3f >> $extra;
                for ($j = 0; $j < $extra; $j++) {
                    $unit = ($unit << 6) | (ord($value[++$i]) & 0x3f);
                }
                if ($unit > 0xffff) {
                    $unit -= 0x10000;
                    $high = 0xd800 + ($unit >> 10);
                    $h = (($h ^ $high) * 0x01000193) & 0xffffffff;
                    $unit = 0xdc00 + ($unit & 0x3ff);
                }
            }
            $h ^= $unit;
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

    private static function isValidEnvSecretValue(string $val): bool
    {
        $len = strlen($val);
        if ($len < 12 || $len > 256) {
            return false;
        }
        if (str_starts_with($val, '$') || isset(self::ENV_SECRET_REJECT_LOWER[strtolower($val)])) {
            return false;
        }
        return true;
    }

    private static function isValidIbanMod97(string $val): bool
    {
        $len = strlen($val);
        if ($len < 15 || $len > 34) {
            return false;
        }
        $rearranged = substr($val, 4) . substr($val, 0, 4);
        $rem = 0;
        $rLen = strlen($rearranged);
        for ($i = 0; $i < $rLen; $i++) {
            $ch = $rearranged[$i];
            if ($ch >= '0' && $ch <= '9') {
                $rem = ($rem * 10 + (ord($ch) - 48)) % 97;
            } elseif ($ch >= 'A' && $ch <= 'Z') {
                $num = ord($ch) - 65 + 10;
                $rem = ($rem * 100 + $num) % 97;
            } else {
                return false;
            }
        }
        return $rem === 1;
    }

    private static function isValidRoutingNumber(string $val, string $fullText, int $startIdx): bool
    {
        if (strlen($val) !== 9 || $val === '000000000' || !ctype_digit($val)) {
            return false;
        }
        $d = [];
        for ($i = 0; $i < 9; $i++) {
            $d[] = ord($val[$i]) - 48;
        }
        $checksum = 3 * ($d[0] + $d[3] + $d[6]) + 7 * ($d[1] + $d[4] + $d[7]) + ($d[2] + $d[5] + $d[8]);
        if (($checksum % 10) !== 0) {
            return false;
        }
        $prefix = $d[0] * 10 + $d[1];
        $validFed = ($prefix >= 1 && $prefix <= 12)
            || ($prefix >= 21 && $prefix <= 32)
            || ($prefix >= 61 && $prefix <= 72)
            || $prefix === 80;
        if ($validFed) {
            return true;
        }
        $cueStart = max(0, $startIdx - 40);
        return preg_match(self::ROUTING_CUE_RE, substr($fullText, $cueStart, $startIdx - $cueStart)) === 1;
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

    /**
     * @return array{0: string, 1: string}
     */
    private static function splitCompleteUtf8(string $bytes): array
    {
        $len = strlen($bytes);
        if ($len === 0) {
            return ['', ''];
        }
        $cont = 0;
        while ($cont < 3 && ($len - 1 - $cont) >= 0 && (ord($bytes[$len - 1 - $cont]) & 0xC0) === 0x80) {
            $cont++;
        }
        $leadPos = $len - 1 - $cont;
        if ($leadPos < 0) {
            return [$bytes, ''];
        }
        $lead = ord($bytes[$leadPos]);
        $expected = 1;
        if ($lead >= 0xC2 && $lead <= 0xDF) {
            $expected = 2;
        } elseif ($lead >= 0xE0 && $lead <= 0xEF) {
            $expected = 3;
        } elseif ($lead >= 0xF0 && $lead <= 0xF4) {
            $expected = 4;
        }
        if ($expected > 1 && ($cont + 1) < $expected) {
            return [substr($bytes, 0, $leadPos), substr($bytes, $leadPos)];
        }
        return [$bytes, ''];
    }

    private static function trimLeftContextUtf8(string $combinedLeft, int $maxBytes): string
    {
        $len = strlen($combinedLeft);
        if ($len <= $maxBytes) {
            return $combinedLeft;
        }
        $start = $len - $maxBytes;
        while ($start < $len && (ord($combinedLeft[$start]) & 0xC0) === 0x80) {
            $start++;
        }
        return substr($combinedLeft, $start);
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

    // A pattern reads as in .gitignore: a name alone counts in every folder, a slash in front or inside ties it to the top, and one at
    // the end means the folder with everything in it. A single name at the top keeps its slash in front, so that reading the result
    // again changes nothing.
    private static function normalizeDenyPattern(string $pattern): string
    {
        $norm = str_replace('\\', '/', $pattern);
        if (str_starts_with($norm, './')) {
            while (str_starts_with($norm, './')) {
                $norm = substr($norm, 2);
            }
            $norm = '/' . $norm;
        }
        $folder = strlen($norm) > 1 && str_ends_with($norm, '/');
        if ($norm !== '' && !str_contains($folder ? substr($norm, 0, -1) : $norm, '/')) {
            $norm = '**/' . $norm;
        }
        if ($folder) {
            $norm .= '**';
        }
        $norm = ltrim($norm, '/');
        return str_contains($norm, '/') ? $norm : '/' . $norm;
    }

    private static function globToRegex(string $pattern): string
    {
        $norm = ltrim(self::normalizeDenyPattern(trim($pattern)), '/');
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

    private static function parseListString(string $raw, int $lineNo, string $key): string
    {
        if ($key !== 'deny_paths') {
            return self::parseYamlString($raw, $lineNo);
        }
        if (preg_match('/^(?:true|false|null|~|[-+]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?|0x[0-9a-f]+|0o[0-7]+|[-+]?\.inf|\.nan)$|^[\[{]|^[^"\'].*:(?:[ \t]|$)/iD', $raw)) {
            throw new GuardsPolicyParseException('Each deny_paths entry must be a string', $lineNo);
        }
        return self::normalizeDenyPattern(self::parseYamlString($raw, $lineNo));
    }

    /**
     * @return array<int, string>
     */
    private static function parseInlineList(string $raw, int $lineNo, string $key = ''): array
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
                    $result[] = self::parseListString($part, $lineNo, $key);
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
                    $result[] = self::parseListString($part, $lineNo, $key);
                    $tokenStart = $i + 1;
                }
            }
        }
        return $result;
    }
}
