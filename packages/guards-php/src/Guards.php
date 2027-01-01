<?php

declare(strict_types=1);

namespace GuardsMd;

/**
 * Exception thrown when a GUARDS.md 1.0 policy document fails frontmatter syntax or schema validation.
 */
final class GuardsPolicyParseException extends \RuntimeException
{
    public readonly int $policyLine;
    public readonly string $reason;

    public function __construct(string $message, int $policyLine = 0, ?\Throwable $previous = null, string $folder = '')
    {
        $this->policyLine = $policyLine;
        $this->reason = $message;
        $prefix = $policyLine > 0 ? "GUARDS.md line {$policyLine}: " : 'GUARDS.md: ';
        $path = $folder === '' ? '' : $folder . '/';
        parent::__construct($path . $prefix . $message, 0, $previous);
    }
}

/**
 * Zero-dependency PHP 8.1+ policy parser, monotonic policy merger, deny_paths matcher,
 * and bounded-holdback streaming secret and PII redactor for GUARDS.md 1.0.
 */
final class Guards
{
    public const VERSION = '1.6.0';

    private const VALID_TOP_KEYS = [
        '$schema', 'guards_spec', 'issuer', 'standard', 'license', 'mode', 'preset',
        'allow_subdir_relax', 'boundaries', 'pii_redaction', 'premise_guard',
        'deny_paths', 'redaction', 'anti_gaslighting', 'actions',
    ];

    private const BUILTIN_ACTIONS = [
        'publish_package', 'push_code', 'deploy', 'delete_data', 'delete_files',
        'spend_money', 'post_public', 'send_email', 'send_message',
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
    private const MEMORY_WRITE_RANK = ['off' => 0, 'flag' => 1, 'redact' => 2, 'verify_and_redact' => 2, 'block' => 4];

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
    private const PASSWORD_FLAG = '(?:--(?!(?:no|without|skip|disable|enable|prompt|ask)[-_.])(?:[A-Za-z0-9]+[-_.]){0,4}(?:password|passwd|passphrase|pwd)(?:=|[ \t]{1,8})|-D[A-Za-z0-9_.-]{1,48}\.(?:password|passwd|passphrase|pwd)=)';
    private const PENDING_CLI_PWD_RE = '~' . self::PASSWORD_FLAG . '(?:"[^"\r\n]{0,256}|\'[^\'\r\n]{0,256})\z~i';
    private const PENDING_MYSQL_PWD_RE = '~(?<=[ \t])-p(?:"[^"\r\n]{0,128}|\'[^\'\r\n]{0,128})\z~';
    private const PENDING_URI_RE = '~(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?)://[^ \t\r\n\'"]{0,256}\z~i';
    private const PENDING_JWT_RE = '~(?<![A-Za-z0-9_-])eyJ([A-Za-z0-9_-]{0,8192})(?:\.(?:e|ey|eyJ([A-Za-z0-9_-]{0,16384})(\.[A-Za-z0-9_-]{0,15})?)?)?\z~';
    private const DRAIN_WORD_RE = '~\A[A-Za-z0-9_-]+~';
    private const DRAIN_BEARER_RE = '~\A[A-Za-z0-9._\~+/=-]+~';
    // "Basic internationalization" is a heading, and "Bearer settings.service.key" is code.
    private const READABLE_LOGIN_RE = '~\A(?:[A-Za-z][a-z]+|[A-Za-z_]+(?:\.[A-Za-z_]+)+)\z~';
    // One character of a value. It ends at white space (Unicode's too), a quote, a comma or a semicolon.
    // Read byte by byte: with the u flag one broken character anywhere in the text would stop the rule.
    private const ASSIGNMENT_CHAR = '(?:(?!\xC2\xA0|\xE1\x9A\x80|\xE2\x80[\x80-\x8A\xA8\xA9\xAF]|\xE2\x81\x9F|\xE3\x80\x80|\xEF\xBB\xBF)'
        . '(?:[^\t-\r \'"`,;\x80-\xFF]|[\xC0-\xFF][\x80-\xBF]*|[\x80-\xBF]))';
    private const DRAIN_ASSIGNMENT_RE = '~\A' . self::ASSIGNMENT_CHAR . '++~';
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
            'actions' => [],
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
                'memoryWrite' => 'redact',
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
        $lines = self::policyLines($markdown, true);
        try {
            return self::parseHeader($lines);
        } catch (GuardsPolicyParseException $e) {
            // Keep the section name the file uses, including for nested lists.
            if ($e->policyLine > 0 && str_starts_with($lines[$e->policyLine - 1], ' ')) {
                for ($i = $e->policyLine - 2; $i > 0; $i--) {
                    if ($lines[$i] === '' || $lines[$i][0] === ' ' || $lines[$i][0] === '#') {
                        continue;
                    }
                    if (preg_match('/^(["\']?)((?:pii_)?redaction)\1 *:/', $lines[$i], $match)
                        && !str_contains($e->reason, $match[2])) {
                        throw new GuardsPolicyParseException("{$match[2]}: {$e->reason}", $e->policyLine, $e);
                    }
                    break;
                }
            }
            throw $e;
        }
    }

    private static function parseHeader(array $lines): array
    {
        if ($lines[0] !== '---') {
            throw new GuardsPolicyParseException("Missing opening YAML frontmatter delimiter '---'", 1);
        }
        [$closeIdx, $limit, $version] = self::headerSettings($lines);
        $policy = self::defaultPolicy();
        $seenTop = [];
        $seenNested = [];
        $topPaths = null;
        $pending = null;

        $currentSection = null;
        $currentAction = null;
        $activeListOwner = null;
        $activeListField = null;
        $inVaultAllowTools = false;
        $currentVaultTool = null;

        for ($i = 1; $i < $closeIdx; $i++) {
            $lineNo = $i + 1;
            $rawLine = $lines[$i];
            $stripped = self::stripInlineComment($rawLine, $lineNo);
            $trimmed = trim($stripped, ' ');
            if ($trimmed === '') {
                continue;
            }
            $indent = self::countLeadingSpaces($rawLine, $lineNo);

            $item = $trimmed === '-' || str_starts_with($trimmed, '- ');
            if ($pending !== null && $indent <= $pending[0] && !$item) {
                throw new GuardsPolicyParseException("Give {$pending[1]} a value or an indented entry", $pending[2]);
            }
            $pending = null;
            if ($currentAction !== null && $indent <= 2) {
                $policy['actions'][$currentAction] = self::finishAction(
                    $currentAction, $policy['actions'][$currentAction], $seenNested['actions'][$currentAction]
                );
                $currentAction = null;
            }
            if ($item) {
                $itemRaw = strlen($trimmed) > 1 ? trim(substr($trimmed, 1), ' ') : '';
                if ($currentSection === 'actions') {
                    if ($indent !== 6 || $currentAction === null || $activeListOwner === null) {
                        throw new GuardsPolicyParseException('Indent action patterns with six spaces', $lineNo);
                    }
                    $policy['actions'][$currentAction][$activeListOwner][] =
                        self::parseListString($itemRaw, $lineNo, $activeListOwner);
                    continue;
                }
                if ($indent === 6 && $inVaultAllowTools && $currentVaultTool !== null) {
                    $val = self::parseListString($itemRaw, $lineNo, '');
                    $policy['piiRedaction']['vaultAllowTools'][$currentVaultTool][] = $val;
                    continue;
                }
                if ($indent === 2 && $currentSection === null && $activeListOwner === 'deny_paths') {
                    $topPaths[] = self::parseListString($itemRaw, $lineNo, 'deny_paths');
                    continue;
                }
                if ($indent === 4 && $activeListOwner !== null && $activeListField !== null) {
                    $val = self::parseListString($itemRaw, $lineNo, $activeListOwner);
                    self::validateListElement($activeListOwner, $val, $lineNo, $limit);
                    $policy['piiRedaction'][$activeListField][] = $val;
                    continue;
                }
                throw new GuardsPolicyParseException('Indent list entries two spaces below their key', $lineNo);
            }

            $colonIdx = self::findKeyColon($trimmed);
            if ($colonIdx <= 0) {
                throw new GuardsPolicyParseException("Malformed YAML entry '{$trimmed}'", $lineNo);
            }

            $rawKey = trim(substr($trimmed, 0, $colonIdx), ' ');
            $key = ($indent === 4 && $inVaultAllowTools) || ($indent === 2 && $currentSection === 'actions')
                ? self::parseListString($rawKey, $lineNo, '')
                : self::unquoteKeyIfNeeded($rawKey, $lineNo);
            $rawVal = trim(substr($trimmed, $colonIdx + 1), ' ');
            $pending = $rawVal === '' ? [$indent, $key, $lineNo] : null;

            if ($key === '' || in_array($key, self::FORBIDDEN_KEYS, true)) {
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
                $seenTop[$key] = $lineNo;
                if (isset($seenTop['redaction'], $seenTop['pii_redaction'])) {
                    throw new GuardsPolicyParseException('Use only one of redaction and pii_redaction', $lineNo);
                }
                if (isset($seenTop['premise_guard'], $seenTop['anti_gaslighting'])) {
                    throw new GuardsPolicyParseException('Use only one of premise_guard and anti_gaslighting', $lineNo);
                }

                switch ($key) {
                    case 'deny_paths':
                        $topPaths = $rawVal === '' ? [] : self::parseInlineList($rawVal, $lineNo, $key);
                        if ($rawVal === '') {
                            $activeListOwner = $key;
                        }
                        break;
                    case '$schema':
                        self::parseListString($rawVal, $lineNo, '');
                        break;
                    case 'guards_spec':
                        $spec = self::parseYamlString($rawVal, $lineNo);
                        if ($spec !== '1.0' && $spec !== '1.1') {
                            throw new GuardsPolicyParseException("this file is written for {$spec}, and this program reads 1.0 and 1.1. Update the program", $lineNo);
                        }
                        $policy['guardsSpec'] = $spec;
                        break;
                    case 'issuer':
                        $policy['issuer'] = self::parseListString($rawVal, $lineNo, '');
                        break;
                    case 'standard':
                        $policy['standard'] = self::parseListString($rawVal, $lineNo, '');
                        break;
                    case 'license':
                        $policy['license'] = self::parseListString($rawVal, $lineNo, '');
                        break;
                    case 'mode':
                        $mode = self::parseYamlString($rawVal, $lineNo);
                        if ($mode !== 'enforce' && $mode !== 'dry-run') {
                            throw new GuardsPolicyParseException("Invalid mode '{$mode}' (expected 'enforce' or 'dry-run')", $lineNo);
                        }
                        $policy['mode'] = $mode;
                        break;
                    case 'preset':
                        $preset = self::parseListString($rawVal, $lineNo, '');
                        if (!in_array($preset, ['coding-agent', 'support-vault', 'clinical-building-block', 'custom'], true)) {
                            throw new GuardsPolicyParseException("Unknown preset '{$preset}'", $lineNo);
                        }
                        $policy['preset'] = $preset;
                        break;
                    case 'allow_subdir_relax':
                        $policy['allowSubdirRelax'] = self::parseYamlBool($rawVal, $key, $lineNo);
                        break;
                    case 'actions':
                    case 'boundaries':
                    case 'redaction':
                    case 'anti_gaslighting':
                    case 'pii_redaction':
                    case 'premise_guard':
                        if ($key === 'actions' && $version === '1.0') {
                            throw new GuardsPolicyParseException('actions needs guards_spec: "1.1"', $lineNo);
                        }
                        if ($rawVal !== '' && $rawVal !== '{}') {
                            throw new GuardsPolicyParseException("Section '{$key}' must be a mapping", $lineNo);
                        }
                        $currentSection = $rawVal === '' ? $key : null;
                        $seenNested[$key] = [];
                        break;
                }
                continue;
            }

            if ($currentSection === null) {
                throw new GuardsPolicyParseException("Unexpected indented key '{$key}' outside section", $lineNo);
            }

            if ($indent === 4 && $currentAction !== null) {
                if (isset($policy['actions'][$currentAction][$key])) {
                    throw new GuardsPolicyParseException("Duplicate action key '{$key}'", $lineNo);
                }
                $activeListOwner = null;
                if ($key === 'decision') {
                    $policy['actions'][$currentAction][$key] = self::actionDecision($rawVal, $lineNo);
                } elseif ($key === 'commands' || $key === 'tools') {
                    $policy['actions'][$currentAction][$key] = $rawVal === ''
                        ? []
                        : self::parseInlineList($rawVal, $lineNo, $key);
                    if ($rawVal === '') {
                        $activeListOwner = $key;
                    }
                } else {
                    throw new GuardsPolicyParseException('Use decision, commands or tools in an action', $lineNo);
                }
                continue;
            }

            if ($indent === 4 && $inVaultAllowTools) {
                $currentVaultTool = $rawVal === '' ? $key : null;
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
            $seenNested[$currentSection][$key] = $lineNo;

            if ($currentSection === 'actions') {
                if (!preg_match('/^[a-z][a-z0-9_]{0,63}$/D', $key)) {
                    throw new GuardsPolicyParseException(
                        'Use up to 64 lowercase letters, digits or _, starting with a letter', $lineNo
                    );
                }
                if ($rawVal === '') {
                    $currentAction = $key;
                    $policy['actions'][$key] = [];
                } else {
                    $rule = ['decision' => self::actionDecision($rawVal, $lineNo)];
                    $policy['actions'][$key] = self::finishAction($key, $rule, $lineNo);
                }
            } elseif ($currentSection === 'boundaries') {
                if (!in_array($key, self::VALID_BOUNDARY_KEYS, true)) {
                    throw new GuardsPolicyParseException("Unknown boundaries key '{$key}'", $lineNo);
                }
                $action = self::parseYamlString($rawVal, $lineNo);
                self::applyBoundaryAction($policy['boundaries'], $key, $action, $lineNo);
            } elseif ($currentSection === 'pii_redaction' || $currentSection === 'redaction') {
                if ($key === 'deny_paths' && $currentSection === 'redaction') {
                    throw new GuardsPolicyParseException('Write deny_paths at the top level', $lineNo);
                }
                if (!in_array($key, self::VALID_PII_KEYS, true)) {
                    throw new GuardsPolicyParseException("Unknown {$currentSection} key '{$key}'", $lineNo);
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
                            throw new GuardsPolicyParseException("Invalid {$currentSection}.style '{$style}'", $lineNo);
                        }
                        $policy['piiRedaction']['style'] = $style;
                        break;
                    case 'holdback_chars':
                        $hb = self::parseYamlInt($rawVal, "{$currentSection}.{$key}", $lineNo);
                        if ($hb < 64 || $hb > 1024) {
                            throw new GuardsPolicyParseException("{$currentSection}.holdback_chars {$hb} out of range [64, 1024]", $lineNo);
                        }
                        $policy['piiRedaction']['holdbackChars'] = $hb;
                        break;
                    case 'max_token_chars':
                        $mt = self::parseYamlInt($rawVal, "{$currentSection}.{$key}", $lineNo);
                        if ($mt < 64 || $mt > 16384) {
                            throw new GuardsPolicyParseException("{$currentSection}.max_token_chars {$mt} out of range [64, 16384]", $lineNo);
                        }
                        $policy['piiRedaction']['maxTokenChars'] = $mt;
                        break;
                    case 'max_block_chars':
                        $mb = self::parseYamlInt($rawVal, "{$currentSection}.{$key}", $lineNo);
                        if ($mb < 256 || $mb > 65536) {
                            throw new GuardsPolicyParseException("{$currentSection}.max_block_chars {$mb} out of range [256, 65536]", $lineNo);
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
                                self::validateListElement($key, $item, $lineNo, $limit);
                            }
                            $policy['piiRedaction'][$field] = $parsedList;
                        }
                        break;
                }
            } elseif ($currentSection === 'premise_guard' || $currentSection === 'anti_gaslighting') {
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
                        if (preg_match('~\A-?[0-9]+(?:\.[0-9]+)?\z~', $rawVal) !== 1) {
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

        if ($pending !== null) {
            throw new GuardsPolicyParseException("Give {$pending[1]} a value or an indented entry", $pending[2]);
        }
        if ($closeIdx === count($lines)) {
            throw new GuardsPolicyParseException("Unclosed YAML frontmatter delimiter '---'", $closeIdx);
        }

        if ($currentAction !== null) {
            $policy['actions'][$currentAction] = self::finishAction(
                $currentAction, $policy['actions'][$currentAction], $seenNested['actions'][$currentAction]
            );
        }

        // Keep line numbers so a merge can distinguish omitted values from explicit defaults.
        foreach ($seenNested['pii_redaction'] ?? [] as $key => $line) {
            unset($seenTop['pii_redaction']);
            $seenTop["pii_redaction.{$key}"] = $line;
        }
        $policy['_sourceLines'] = $seenTop;
        foreach (['presets', 'categories', 'allowlist', 'denylist'] as $field) {
            $items = $policy['piiRedaction'][$field] ?? [];
            if (count($items) > 1) {
                $policy['piiRedaction'][$field] = array_values(array_unique($items));
            }
        }
        foreach ($policy['piiRedaction']['vaultAllowTools'] as $tool => $args) {
            $policy['piiRedaction']['vaultAllowTools'][$tool] = array_values(array_unique($args));
        }
        $legacy = isset($seenTop['pii_redaction.deny_paths']);
        if ($topPaths !== null || $legacy) {
            $nested = $legacy ? $policy['piiRedaction']['denyPaths'] : [];
            $policy['piiRedaction']['denyPaths'] = self::uniquePaths($topPaths ?? [], $nested);
        }
        return $policy;
    }

    /**
     * Read only the two lists. Skip other sections by indentation.
     *
     * @return list<string>
     */
    private static function subfolderPaths(string $markdown): array
    {
        $lines = self::policyLines($markdown);
        if ($lines[0] !== '---') {
            return [];
        }
        $lists = [];
        $legacy = false;
        $active = null;
        $count = count($lines);
        for ($i = 1; $i < $count; $i++) {
            $line = $i + 1;
            $raw = $lines[$i];
            if (str_contains($raw, "\r")) {
                throw new GuardsPolicyParseException('Use LF or CR LF for line endings', $line);
            }
            $text = ltrim($raw, ' ');
            if ($text === '' || $text[0] === '#') {
                continue;
            }
            $indent = strlen($raw) - strlen($text);
            if ($active !== null) {
                [$level, $start, $block] = $active;
                if ($indent > $level || $text === '-' || str_starts_with($text, '- ')) {
                    $item = trim(self::stripInlineComment($text, $line), ' ');
                    if (!$block || $indent !== $level + 2 || !str_starts_with($item, '- ')) {
                        throw new GuardsPolicyParseException('Indent each deny_paths entry two spaces and use -', $line);
                    }
                    $lists[$level][] = self::parseListString(trim(substr($item, 2), ' '), $line, 'deny_paths');
                    continue;
                }
                if ($block && $lists[$level] === []) {
                    throw new GuardsPolicyParseException('Give deny_paths a list or []', $start);
                }
                $active = null;
            }
            if ($raw === '---') {
                return array_merge($lists[0] ?? [], $lists[2] ?? []);
            }
            if ($indent === 0) {
                $legacy = false;
            } elseif ($indent !== 2 || !$legacy) {
                continue;
            }
            if (!preg_match('/^(["\']?)(deny_paths|pii_redaction)\1 *:/', $text, $match)) {
                if (preg_match('/^[\p{Cc}\p{Z}]*(["\']?)deny_paths\1[\p{Cc}\p{Z}]*:/u', $text)) {
                    throw new GuardsPolicyParseException('Use only spaces around deny_paths', $line);
                }
                continue;
            }
            $tail = substr($text, strlen($match[0]));
            if ($match[2] === 'pii_redaction') {
                if ($indent === 0) {
                    $legacy = trim(self::stripInlineComment($tail), ' ') === '';
                }
                continue;
            }
            if ($tail !== '' && $tail[0] !== ' ') {
                if (self::findKeyColon($text) >= 0) {
                    continue;
                }
                throw new GuardsPolicyParseException('Use a space after deny_paths:', $line);
            }
            if (isset($lists[$indent])) {
                throw new GuardsPolicyParseException('Write deny_paths once at this level using spaces', $line);
            }
            $value = trim(self::stripInlineComment($tail, $line), ' ');
            $lists[$indent] = $value === '' ? [] : self::parseInlineList($value, $line, 'deny_paths');
            $active = [$indent, $line, $value === ''];
        }
        throw new GuardsPolicyParseException("Unclosed YAML frontmatter delimiter '---'", $count);
    }

    /**
     * @param array<string, mixed> $parent
     * @param string|array<string, mixed> $child
     * @return array<string, mixed>
     */
    public static function mergePolicies(array $parent, string|array $child, string $childFolder = ''): array
    {
        if (strpbrk($childFolder, '*?{}') !== false) {
            throw new GuardsPolicyParseException('Use a literal folder without * ? { }', 0, null, $childFolder);
        }
        if (in_array('..', explode('/', str_replace('\\', '/', $childFolder)), true)) {
            throw new GuardsPolicyParseException('Use a child folder without ..', 0, null, $childFolder);
        }
        $folder = self::normalizePosixPath($childFolder);
        if (str_starts_with($folder, '!')) {
            throw new GuardsPolicyParseException('Remove the leading ! from the folder', 0, null, $folder);
        }
        if (is_string($child)) {
            try {
                $paths = self::subfolderPaths($child);
            } catch (GuardsPolicyParseException $e) {
                throw new GuardsPolicyParseException($e->reason, $e->policyLine, $e, $folder);
            }
        } elseif (isset($child['_sourceLines'])) {
            $source = $child['_sourceLines'];
            $declared = isset($source['deny_paths']) || isset($source['pii_redaction.deny_paths']);
            $paths = $declared ? $child['piiRedaction']['denyPaths'] : [];
        } else {
            throw new GuardsPolicyParseException('Pass the child GUARDS.md text or a parsed policy');
        }
        if ($paths !== []) {
            $scoped = [];
            foreach ($paths as $pattern) {
                $scoped[] = $folder === '' ? $pattern : $folder . '/' . ltrim($pattern, '/');
            }
            $parent['piiRedaction']['denyPaths'] = self::uniquePaths($parent['piiRedaction']['denyPaths'], $scoped);
        }
        return $parent;
    }

    /** Keep the prose and bring over the mode and closed paths from GUARDRAILS.md. */
    public static function convertGuardrails(string $source): string
    {
        $body = str_replace(["\r\n", "\r"], "\n", $source);
        $mode = 'enforce';
        $paths = self::defaultPolicy()['piiRedaction']['denyPaths'];
        if (str_starts_with($body, "---\n")) {
            $lines = explode("\n", $body);
            $inPaths = false;
            foreach (array_slice($lines, 1, null, true) as $index => $line) {
                if ($line === '---') {
                    $body = implode("\n", array_slice($lines, $index + 1));
                    break;
                }
                $text = trim(self::stripInlineComment($line));
                if ($text === '') {
                    continue;
                }
                if ($inPaths && str_starts_with($text, '- ')) {
                    $paths[] = self::parseListString(trim(substr($text, 2)), $index + 1, 'deny_paths');
                    continue;
                }
                $inPaths = $text === 'deny_paths:';
                if (str_starts_with($text, 'mode:')) {
                    $mode = self::parseYamlString(trim(substr($text, 5)), $index + 1);
                } elseif (!$inPaths && str_starts_with($text, 'deny_paths:')) {
                    $extra = self::parseInlineList(trim(substr($text, 11)), $index + 1, 'deny_paths');
                    $paths = self::uniquePaths($paths, $extra);
                }
            }
        }
        if (!in_array($mode, ['enforce', 'dry-run'], true)) {
            throw new GuardsPolicyParseException('Use enforce or dry-run for mode');
        }
        $result = "---\nguards_spec: \"1.0\"\nmode: {$mode}\ndeny_paths:\n";
        foreach (array_unique($paths) as $pattern) {
            $short = preg_replace('~^\*\*/(?=[^/]+$)~', '', $pattern);
            $result .= "  - '" . str_replace("'", "''", $short) . "'\n";
        }
        $result .= "---\n\n" . trim($body) . "\n";
        self::parsePolicy($result);
        return $result;
    }

    /**
     * @param array<int, string> $patterns
     */
    public static function matchDenyPath(string $path, array $patterns): bool
    {
        foreach ($patterns as $pattern) {
            self::validatePattern($pattern, 0);
        }
        if ($path === '' || $patterns === []) {
            return false;
        }
        $norm = self::normalizePosixPath($path);
        if ($norm === '') {
            return false;
        }
        $ending = '';
        $lower = self::foldAscii($norm);
        $names = explode('/', $lower);
        foreach (['.example', '.sample', '.template', '.defaults', '.dist', '.schema', '.d.ts', '.pub'] as $suffix) {
            if (str_ends_with($lower, $suffix)) {
                $ending = $suffix;
                break;
            }
        }
        foreach ($patterns as $pat) {
            $pattern = self::foldAscii(self::normalizeDenyPattern($pat));
            if (self::matchesPath($pattern, $names, $ending)) {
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
            $tLen = self::codePointLength($term);
            $ceiling = min(65536, max($configuredMaxTok, $tLen));
            if ($tLen > $hb && $tLen <= $ceiling) {
                $hb = $tLen;
            }
        }
        // An allowed value can still grow into a denied identifier.
        foreach (($pr['allowlist'] ?? []) as $term) {
            $hb = max($hb, min($configuredMaxTok, self::codePointLength($term)));
        }
        $holdback = max(64, $hb);
        $maxToken = max($holdback, $configuredMaxTok);
        $maxBlockRaw = (int) ($pr['maxBlockChars'] ?? 4096);
        // An open key block can be discarded as soon as it fills the holdback.
        $maxBlock = min($holdback, $maxBlockRaw > 0 ? $maxBlockRaw : 4096);
        $leftLimit = 96;
        $style = (string) ($pr['style'] ?? 'placeholder');
        $counts = [];
        $categories = self::expandCategories($pr);
        $pemActive = in_array('PEM_PRIVATE_KEY', $categories, true);
        $jwtActive = in_array('JWT_BEARER', $categories, true);
        $tokenRoom = 0;
        $bearerRoom = false;

        $leftContext = '';
        $buf = '';
        $utf8Carry = '';
        $drainingPem = false;
        $pemDrainTail = '';
        $drain = null;

        foreach ($chunks as $rawChunk) {
            $rawStr = (string) $rawChunk;
            if ($rawStr === '') {
                continue;
            }
            [$chunk, $utf8Carry] = self::splitCompleteUtf8($utf8Carry . $rawStr);
            if ($chunk === '') {
                continue;
            }

            if ($drain !== null) {
                $chunk = preg_replace($drain, '', $chunk);
                if ($chunk === '') {
                    continue;
                }
                $drain = null;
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
            $letters = $bearerRoom ? '~\A[A-Za-z0-9._\~+/-]+\z~' : '~\A[A-Za-z0-9_-]+\z~';
            if (strlen($chunk) < $tokenRoom && preg_match($letters, $chunk) === 1) {
                $tokenRoom -= strlen($chunk);
                continue;
            }
            $tokenRoom = 0;
            $bearerRoom = false;
            $safeCut = self::tailStart($buf, $holdback);
            if ($safeCut === 0) {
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

            if ($pemActive) {
                $oversizedEmitted = false;
                $pemPos = 0;
                while (preg_match(self::PEM_BEGIN_RE, $window, $pm, PREG_OFFSET_CAPTURE, $pemPos) === 1) {
                    $bStart = $pm[0][1];
                    $bEnd = $bStart + strlen($pm[0][0]);
                    if ($bStart >= $base && preg_match(self::PEM_END_RE, $window, $unused, 0, $bEnd) !== 1) {
                        if (strlen($window) - $bStart > $maxBlock && self::codePointLength(substr($window, $bStart)) > $maxBlock) {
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
                        break;
                    }
                    $pemPos = $bEnd;
                }
                if ($oversizedEmitted) {
                    continue;
                }
            }

            $tokenStart = strlen($window);
            if ($jwtActive && preg_match(self::PENDING_JWT_RE, $window, $jwt, PREG_OFFSET_CAPTURE) === 1
                && $jwt[0][1] >= $base) {
                $tokenStart = $jwt[0][1];
                if ($safeCut >= $tokenStart - $base && !isset($jwt[3])) {
                    if (isset($jwt[2])) {
                        $tokenRoom = 16384 - strlen($jwt[2][0]);
                    } elseif (!str_contains($jwt[0][0], '.')) {
                        $tokenRoom = 8192 - strlen($jwt[1][0]);
                    }
                }
                $safeCut = min($safeCut, $tokenStart - $base);
            }

            $oversizedPrefixEmitted = false;
            foreach ($bufMatches as $m) {
                if ($m['end'] === strlen($window) && $m['start'] < $tokenStart) {
                    $length = $m['end'] - $m['start'];
                    if (isset($m['drain']) && $length < $maxToken && $safeCut >= $m['start'] - $base) {
                        $tokenRoom = $maxToken - $length;
                        $bearerRoom = $m['drain'] === self::DRAIN_BEARER_RE;
                    }
                    if ((isset($m['drain']) || !empty($m['prefix']))
                        && $length >= $maxToken
                        && self::codePointLength(substr($window, $m['start'])) >= $maxToken) {
                        $prefixLen = $m['start'] - $base;
                        $emitted = '';
                        if ($prefixLen > 0) {
                            $emitted .= self::renderStreamPrefix($buf, $prefixLen, $bufMatches, $base, $style, $counts);
                            $leftContext = self::trimLeftContextUtf8($leftContext . substr($buf, 0, $prefixLen), $leftLimit);
                        }
                        [$sampleMatched] = self::splitCompleteUtf8(substr($buf, $prefixLen, 32));
                        $leftContext = self::trimLeftContextUtf8($leftContext . $sampleMatched, $leftLimit);
                        $emitted .= self::formatTag($m, substr($window, $m['start'], $m['end'] - $m['start']), $style, $counts);
                        $drain = $m['drain'] ?? self::DRAIN_WORD_RE;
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
            if (preg_match(self::PENDING_MYSQL_PWD_RE, $window, $pm, PREG_OFFSET_CAPTURE) === 1
                && $pm[0][1] >= $base && self::hasMysqlContext($window, $pm[0][1])) {
                $safeCut = min($safeCut, $pm[0][1] - $base);
            }

            if ($safeCut > 0 && $safeCut < strlen($buf) && !self::isStreamSpace($buf[$safeCut - 1]) && !self::isStreamSpace($buf[$safeCut])) {
                $tokStart = $safeCut;
                $tokenChars = 0;
                while ($tokStart > 0 && !self::isStreamSpace($buf[$tokStart - 1]) && $tokenChars < $maxToken) {
                    $tokStart--;
                    if ((ord($buf[$tokStart]) & 0xC0) !== 0x80) {
                        $tokenChars++;
                    }
                }
                if ($tokenChars <= 64 && ($tokStart === 0 || self::isStreamSpace($buf[$tokStart - 1]))) {
                    $safeCut = $tokStart;
                } else {
                    $tokEnd = $safeCut;
                    $bufLen = strlen($buf);
                    while ($tokEnd < $bufLen && !self::isStreamSpace($buf[$tokEnd]) && $tokenChars < $maxToken) {
                        if ((ord($buf[$tokEnd]) & 0xC0) !== 0x80) {
                            $tokenChars++;
                        }
                        $tokEnd++;
                    }
                    if ($tokEnd === $bufLen && $tokenChars < $maxToken && ($tokStart === 0 || self::isStreamSpace($buf[$tokStart - 1]))) {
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

        if (!$drainingPem && $drain === null && $buf !== '') {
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
                $matchEnd = preg_match(self::PEM_END_RE, $text, $em, PREG_OFFSET_CAPTURE, $bEnd) === 1
                    ? $em[0][1] + strlen($em[0][0])
                    : strlen($text);
                if (!isset($allowSet[substr($text, $bStart, $matchEnd - $bStart)])) {
                    $candidates[] = [
                        'category' => 'PEM_PRIVATE_KEY',
                        'secret' => true,
                        'start' => $bStart,
                        'end' => $matchEnd,
                    ];
                }
                $pos = $matchEnd;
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
                're' => '~(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{6,8192}\.eyJ[A-Za-z0-9_-]{6,16384}\.[A-Za-z0-9_-]{16,})~',
                'drain' => self::DRAIN_WORD_RE,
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
                'category' => 'API_KEY',
                'secret' => true,
                'post' => false,
                're' => '~(?<![A-Za-z0-9_])(?:Bearer|Basic)[ \t]{1,8}([A-Za-z0-9._\~+/-]{16,}={0,2})(?![A-Za-z0-9_\~+/=-])~',
                'group' => 1,
                'check' => 'login',
                'drain' => self::DRAIN_BEARER_RE,
            ],
            [
                'category' => 'ENV_SECRET_ASSIGNMENT',
                'drain' => self::DRAIN_ASSIGNMENT_RE,
                'secret' => true,
                'post' => false,
                're' => '~(?<![A-Za-z0-9_])(?:[A-Z0-9_]{1,40}_)?(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_KEY|CLIENT_SECRET)[ \t]{0,8}=[ \t]{0,8}["\']?(' . self::ASSIGNMENT_CHAR . '{12,}+)["\']?~',
                'group' => 1,
                'check' => 'env_secret',
            ],
            [
                'category' => 'PASSWORD',
                'secret' => true,
                'post' => false,
                're' => '~(?<![A-Za-z0-9_.?&-])["\']?([A-Za-z0-9_.-]{0,32}(?:password|passwd|passphrase|pwd))["\']?[ \t]{0,16}(?::=|=|:)[ \t]{0,16}"([^"\r\n]{6,256})"~i',
                'group' => 2,
                'check' => 'pwd_kv',
            ],
            [
                'category' => 'PASSWORD',
                'secret' => true,
                'post' => false,
                're' => '~(?<![A-Za-z0-9_.?&-])["\']?([A-Za-z0-9_.-]{0,32}(?:password|passwd|passphrase|pwd))["\']?[ \t]{0,16}(?::=|=|:)[ \t]{0,16}\'([^\'\r\n]{6,256})\'~i',
                'group' => 2,
                'check' => 'pwd_kv',
            ],
            [
                'category' => 'PASSWORD',
                'secret' => true,
                'post' => false,
                're' => '~(?<![A-Za-z0-9_.?&-])["\']?([A-Za-z0-9_.-]{0,32}(?:password|passwd|passphrase|pwd))["\']?[ \t]{0,16}(?::=|=|:)[ \t]{0,16}([^ \t\r\n\'"`,;]{6,256})~i',
                'group' => 2,
                'check' => 'pwd_kv',
            ],
            [
                'category' => 'PASSWORD',
                'secret' => true,
                'post' => false,
                're' => '~(?:^|(?<=[ \t\r\n\'"(`]))(' . self::PASSWORD_FLAG . ')(?:"([^"\r\n]{8,256})"|\'([^\'\r\n]{8,256})\'|([^ \t\r\n\'"`;|&<>-][^ \t\r\n\'"`;|&<>]{7,255}(?![^ \t\r\n\'"`;|&<>])))~i',
                'group' => -1,
                'check' => 'pwd_val',
            ],
            [
                'category' => 'PASSWORD',
                'secret' => true,
                'post' => false,
                're' => '~(?<=[ \t])(-p)(?:"([^"\r\n]{8,128})"|\'([^\'\r\n]{8,128})\'|([^ \t\r\n\x0b\x0c\'"\x60;|&<>-][^ \t\r\n\x0b\x0c\'"\x60;|&<>]{7,127}))~',
                'group' => -1,
                'check' => 'pwd_mysql',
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
                } elseif ($check === 'login') {
                    $valid = self::isValidEnvSecretValue($val) && preg_match(self::READABLE_LOGIN_RE, $val) !== 1;
                } elseif ($check === 'pwd_kv') {
                    $valid = self::isValidPasswordKv($m[1][0], $val, $text, $m[1][1] + strlen($m[1][0]), $vStart);
                } elseif ($check === 'pwd_mysql') {
                    $valid = self::hasMysqlContext($text, $m0Start) && self::isValidPasswordValue($val);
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
                    'drain' => $rule['drain'] ?? null,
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

        // Keep the sign-in label and the longer end of the two matches.
        $tokens = [];
        foreach ($candidates as $i => $hit) {
            if ($hit['category'] === 'JWT_BEARER') {
                $tokens[$hit['start']] = $i;
            }
        }
        foreach ($candidates as $i => $hit) {
            $j = $tokens[$hit['start']] ?? null;
            if ($j !== null && in_array($hit['category'], ['API_KEY', 'ENV_SECRET_ASSIGNMENT'], true)) {
                $candidates[$j]['end'] = max($hit['end'], $candidates[$j]['end']);
                $candidates[$j]['drain'] = $hit['drain'] ?? $candidates[$j]['drain'];
                unset($candidates[$i]);
            }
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
        if ($len < 12) {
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

    // The attached -p value is a password only in a MySQL client command.
    private static function hasMysqlContext(string $text, int $flagStart): bool
    {
        $start = max(0, $flagStart - 64);
        $left = substr($text, $start, $flagStart - $start);
        return preg_match('~\b(?:mysql|mysqldump|mysqladmin|mariadb)\b~i', $left) === 1;
    }

    private static function isValidPasswordKv(string $key, string $val, string $fullText, int $keyEnd, int $valStart): bool
    {
        if ($key === '' || $key[0] === '-' || $key[0] === '.' || $key === 'PWD' || $key === 'OLDPWD') {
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

    // All match offsets are bytes. Only complete UTF-8 chunks reach the stream window.
    private static function codePointLength(string $text): int
    {
        return strlen($text) - preg_match_all('/[\x80-\xbf]/', $text);
    }

    private static function tailStart(string $text, int $chars): int
    {
        $end = strlen($text);
        $cut = $end - $chars;
        if ($cut <= 0) {
            return 0;
        }
        // In ASCII the byte offset is already exact.
        if (!preg_match('/[\x80-\xbf]/', $text, $unused, 0, $cut)) {
            return $cut;
        }
        while ($end > 0 && $chars > 0) {
            $end--;
            if ((ord($text[$end]) & 0xC0) !== 0x80) {
                $chars--;
            }
        }
        return $end;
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
            $start = 2;
            while (substr($norm, $start, 2) === './') {
                $start += 2;
            }
            $norm = '/' . substr($norm, $start);
        }
        $folder = strlen($norm) > 1 && str_ends_with($norm, '/');
        if ($norm !== '' && !str_contains($folder ? substr($norm, 0, -1) : $norm, '/')) {
            $norm = '**/' . $norm;
        }
        if ($folder) {
            $norm .= '**';
        }
        return $folder ? ltrim($norm, '/') : $norm;
    }

    private static function foldAscii(string $text): string
    {
        return strtr($text, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz');
    }

    /** @param list<string> $pattern */
    private static function matchesName(array $pattern, string $name): bool
    {
        // Split UTF-8 characters so ? consumes one character even without mbstring.
        $chars = preg_split('//u', $name, -1, PREG_SPLIT_NO_EMPTY);
        if ($chars === false) {
            // A name containing undecodable bytes uses bytes for both operands.
            $chars = str_split($name);
            $pattern = str_split(implode('', $pattern));
        }
        $i = $j = $retry = 0;
        $star = -1;
        while ($j < count($chars)) {
            $ch = $pattern[$i] ?? null;
            if ($ch === '*') {
                $star = $i++;
                $retry = $j;
            } elseif ($ch === '?' || $ch === $chars[$j]) {
                $i++;
                $j++;
            } elseif ($star >= 0) {
                // Only the most recent star needs to grow on a mismatch.
                $i = $star + 1;
                $j = ++$retry;
            } else {
                return false;
            }
        }
        while (($pattern[$i] ?? null) === '*') {
            $i++;
        }
        return $i === count($pattern);
    }

    /** @param list<string> $names */
    private static function matchesPath(string $pattern, array $names, string $ending): bool
    {
        // Each row says which path prefixes match the pattern so far.
        $parts = explode('/', ltrim($pattern, '/'));
        $size = count($names);
        $row = array_fill(0, $size + 1, false);
        $row[0] = true;
        foreach ($parts as $index => $part) {
            if ($part === '**') {
                if ($index === count($parts) - 1) {
                    // A folder rule needs at least one name below the folder.
                    return in_array(true, array_slice($row, 0, $size), true);
                }
                for ($j = 1; $j <= $size; $j++) {
                    $row[$j] = $row[$j] || $row[$j - 1];
                }
                continue;
            }
            $chars = preg_split('//u', $part, -1, PREG_SPLIT_NO_EMPTY);
            if ($chars === false) {
                throw new \InvalidArgumentException('Use UTF-8 in patterns');
            }
            for ($j = $size; $j > 0; $j--) {
                $row[$j] = $row[$j - 1] && self::matchesName($chars, $names[$j - 1]);
            }
            $row[0] = false;
        }
        // A matching ancestor closes the file regardless of its ending.
        return in_array(true, array_slice($row, 1, -1), true)
            || ($row[$size] && str_ends_with($pattern, $ending));
    }

    /**
     * @param array<int, string> $a
     * @param array<int, string> $b
     * @return array<int, string>
     */
    private static function uniquePaths(array $a, array $b): array
    {
        // Bare names already have **/ in the normalized list.
        $first = [];
        foreach (array_merge($a, $b) as $item) {
            $first[self::foldAscii(ltrim($item, '/'))] ??= $item;
        }
        return array_values($first);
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
                $boundaries['memoryWrite'] = $action === 'verify_and_redact' ? 'redact' : $action;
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

    /** @return list<string> */
    private static function policyLines(string $markdown, bool $root = false): array
    {
        if (str_starts_with($markdown, "\xEF\xBB\xBF")) {
            $markdown = substr($markdown, 3);
        }
        $lines = explode("\n", str_replace("\r\n", "\n", $markdown));
        if (preg_match('//u', $markdown) !== 1) {
            if ($root && $lines[0] === '---') {
                self::headerSettings($lines, false);
            }
            foreach ($lines as $i => $line) {
                if (preg_match('//u', $line) !== 1) {
                    throw new GuardsPolicyParseException('Save the file as UTF-8', $i + 1);
                }
            }
        }
        return $lines;
    }

    /**
     * Check the version first and find the limit even if denylist comes first.
     * @param list<string> $lines
     * @return array{int, int, ?string}
     */
    private static function headerSettings(array $lines, bool $requireVersion = true): array
    {
        $closeIdx = count($lines);
        $spec = null;
        $found = $redaction = false;
        $limit = null;
        for ($i = 1; $i < $closeIdx; $i++) {
            $raw = $lines[$i];
            if ($raw === '---') {
                $closeIdx = $i;
                break;
            }
            if (preg_match('/^ *(?:#|$)/D', $raw)) {
                continue;
            }
            if ($raw[0] !== ' ') {
                $redaction = preg_match('/^(["\']?)(?:pii_)?redaction\1 *: *(?: #.*)?$/D', $raw) === 1;
                if (!preg_match('/^(["\']?)guards_spec\1 *:(?= |$)/D', $raw, $match)) {
                    continue;
                }
                $found = true;
                $value = trim(self::stripInlineComment(substr($raw, strlen($match[0]))), ' ');
                if ($value === '' || preg_match('//u', $value) !== 1 || self::hasBadBlank($value)) {
                    continue;
                }
                try {
                    $spec = self::parseYamlString($value, $i + 1);
                } catch (GuardsPolicyParseException) {
                    continue; // Report malformed quotes in file order.
                }
                if ($spec !== '1.0' && $spec !== '1.1') {
                    throw new GuardsPolicyParseException(
                        "this file is written for {$spec}, and this program reads 1.0 and 1.1. Update the program", $i + 1
                    );
                }
            } elseif ($redaction && $limit === null
                && preg_match('/^  (["\']?)max_token_chars\1 *: +0*([0-9]{1,5}) *(?: #.*)?$/D', $raw, $match)
                && (int) $match[2] >= 64 && (int) $match[2] <= 16384) {
                $limit = (int) $match[2];
            }
        }
        if ($requireVersion && !$found) {
            throw new GuardsPolicyParseException('Add guards_spec: "1.0"', 1);
        }
        return [$closeIdx, $limit ?? 2048, $spec];
    }

    private static function actionDecision(string $raw, int $lineNo): string
    {
        $value = self::parseYamlString($raw, $lineNo);
        if ($value !== 'ask' && $value !== 'deny') {
            throw new GuardsPolicyParseException('Choose ask or deny for the action', $lineNo);
        }
        return $value;
    }

    private static function finishAction(string $name, array $rule, int $lineNo): array
    {
        if (!isset($rule['decision'])) {
            throw new GuardsPolicyParseException("Give {$name} a decision of ask or deny", $lineNo);
        }
        $commands = array_values(array_unique($rule['commands'] ?? []));
        $tools = array_values(array_unique($rule['tools'] ?? []));
        if (!in_array($name, self::BUILTIN_ACTIONS, true) && !$commands && !$tools) {
            throw new GuardsPolicyParseException("Give {$name} a pattern in commands or tools", $lineNo);
        }
        return ['decision' => $rule['decision'], 'commands' => $commands, 'tools' => $tools];
    }

    private static function validateListElement(string $key, string $value, int $lineNo, int $limit): void
    {
        if ($key === 'denylist' && self::codePointLength($value) > $limit) {
            throw new GuardsPolicyParseException("denylist entry exceeds max_token_chars ({$limit})", $lineNo);
        }
        if ($key === 'presets' && !in_array($value, self::VALID_PRESETS, true)) {
            throw new GuardsPolicyParseException("Unknown preset '{$value}'", $lineNo);
        }
        if ($key === 'categories' && !in_array($value, self::allCategories(), true)) {
            throw new GuardsPolicyParseException("Unknown category '{$value}'", $lineNo);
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

    private static function hasBadBlank(string $text): bool
    {
        return preg_match('/[\p{Cc}\p{Z}]/u', str_replace(' ', '', $text)) === 1;
    }

    private static function stripInlineComment(string $raw, int $line = 0): string
    {
        if ($line && str_contains($raw, "\r")) {
            throw new GuardsPolicyParseException('Use LF or CR LF for line endings', $line);
        }
        $quote = '';
        $atStart = true;
        $flow = $afterColon = false;
        $start = 0;
        $len = strlen($raw);
        for ($i = 0; $i < $len; $i++) {
            $c = $raw[$i];
            if ($quote !== '') {
                if ($quote === '"' && $c === '\\') {
                    $i++;
                } elseif ($c === "'" && $quote === "'" && ($raw[$i + 1] ?? '') === "'") {
                    $i++;
                } elseif ($c === $quote) {
                    $quote = '';
                    $start = $i + 1;
                }
            } elseif ($atStart && ($c === "'" || $c === '"')) {
                if ($line && self::hasBadBlank(substr($raw, $start, $i - $start))) {
                    throw new GuardsPolicyParseException('Use only spaces outside quotes', $line);
                }
                $quote = $c;
                $atStart = false;
            } elseif ($c === '#' && ($i === 0 || $raw[$i - 1] === ' ')) {
                break;
            } elseif ($atStart && $c === '[') {
                $flow = true;
            } elseif ($flow && $c === ',') {
                $atStart = true;
            } elseif (!$flow && !$afterColon && $c === ':' && ($raw[$i + 1] ?? '') === ' ') {
                $afterColon = $atStart = true;
            } elseif ($c !== ' ') {
                $atStart = $atStart && $c === '-' && ($raw[$i + 1] ?? '') === ' ';
            }
        }
        if ($line && $quote === '' && self::hasBadBlank(substr($raw, $start))) {
            throw new GuardsPolicyParseException('Use only spaces outside quotes', $line);
        }
        return rtrim(substr($raw, 0, $i), ' ');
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
                if ($i === 0 && $c === "'") {
                    $inSingle = true;
                } elseif ($i === 0 && $c === '"') {
                    $inDouble = true;
                } elseif ($c === ':' && ($i + 1 === $len || $line[$i + 1] === ' ')) {
                    return $i;
                }
            }
        }
        return -1;
    }

    private static function unquoteKeyIfNeeded(string $rawKey, int $lineNo): string
    {
        if (str_starts_with($rawKey, '"') || str_starts_with($rawKey, "'")) {
            return self::parseYamlString($rawKey, $lineNo);
        }
        return $rawKey;
    }

    private static function parseYamlBool(string $raw, string $key, int $lineNo): bool
    {
        $raw = self::foldAscii($raw);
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

    private static function parseYamlString(string $raw, int $lineNo, bool $allowStar = false): string
    {
        if ($raw === '') {
            throw new GuardsPolicyParseException('Write a text value after the key', $lineNo);
        }
        if (str_contains('[{&|>@%`', $raw[0]) || (!$allowStar && $raw[0] === '*')) {
            throw new GuardsPolicyParseException('Put quotes around this text', $lineNo);
        }
        if (str_starts_with($raw, '"')) {
            if (strlen($raw) < 2 || !str_ends_with($raw, '"')) {
                throw new GuardsPolicyParseException('Unterminated double-quoted string', $lineNo);
            }
            $out = '';
            $limit = strlen($raw) - 1;
            for ($i = 1; $i < $limit; $i++) {
                $c = $raw[$i];
                if ($c === '"') {
                    throw new GuardsPolicyParseException('Separate quoted entries with a comma', $lineNo);
                }
                if ($c === '\\') {
                    if ($i + 1 >= $limit) {
                        throw new GuardsPolicyParseException('Invalid trailing backslash', $lineNo);
                    }
                    $i++;
                    $out .= match ($raw[$i]) {
                        '"' => '"',
                        '\\' => '\\',
                        default => '\\' . $raw[$i],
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
            $inner = substr($raw, 1, -1);
            if (str_contains(str_replace("''", '', $inner), "'")) {
                throw new GuardsPolicyParseException('Double a quote inside single quotes', $lineNo);
            }
            return str_replace("''", "'", $inner);
        }
        return $raw;
    }

    private static function parseListString(string $raw, int $lineNo, string $key): string
    {
        if (!str_starts_with($raw, "'") && !str_starts_with($raw, '"') && self::hasBadBlank($raw)) {
            throw new GuardsPolicyParseException('Use only spaces outside quotes', $lineNo);
        }
        if ($raw === '' || $raw === '-' || $raw === '?' || str_starts_with($raw, '- ') || str_starts_with($raw, '? ')) {
            throw new GuardsPolicyParseException('Remove empty entries and put quotes around special text', $lineNo);
        }
        if (preg_match('/^(?:true|false|null|~|[+-]?(?:(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[+-]?[0-9]+)?|\.inf)|\.nan)$|^[^"\'].*:(?: |$)/D', self::foldAscii($raw))
            || preg_match('/^(?:0x[0-9a-fA-F]+|0o[0-7]+)$/D', $raw)) {
            throw new GuardsPolicyParseException('Put quotes around each text entry', $lineNo);
        }
        $value = self::parseYamlString($raw, $lineNo, $key === 'deny_paths');
        if (trim($value, ' ') === '') {
            throw new GuardsPolicyParseException('Remove the empty entry or write [] for an empty list', $lineNo);
        }
        if (($key === 'commands' || $key === 'tools') && trim($value, ' *') === '') {
            throw new GuardsPolicyParseException('Give the pattern more than stars and spaces', $lineNo);
        }
        if ($key !== 'deny_paths') {
            if (str_starts_with($raw, '!')) {
                throw new GuardsPolicyParseException('Put quotes around text starting with !', $lineNo);
            }
            return $value;
        }
        self::validatePattern($value, $lineNo);
        return self::normalizeDenyPattern($value);
    }

    private static function validatePattern(string $value, int $lineNo): void
    {
        if (trim($value, ' ') === '' || preg_match('//u', $value) !== 1) {
            throw new GuardsPolicyParseException('Write a non-empty UTF-8 pattern', $lineNo);
        }
        if (str_starts_with($value, '!')) {
            throw new GuardsPolicyParseException('Remove ! and list only files to close', $lineNo);
        }
        if (str_contains($value, '{') || str_contains($value, '}')) {
            throw new GuardsPolicyParseException('Write separate entries instead of braces', $lineNo);
        }
        if (str_contains($value, '\\')) {
            throw new GuardsPolicyParseException('Use / between folders', $lineNo);
        }
        if ($value === '/' || $value === './' || str_contains($value, '//')) {
            throw new GuardsPolicyParseException('Write a name between slashes and after a leading slash', $lineNo);
        }
        $path = str_starts_with($value, './') ? substr($value, 2) : $value;
        foreach (explode('/', $path) as $part) {
            if ($part === '.' || $part === '..') {
                throw new GuardsPolicyParseException('Remove . and .. except for an initial ./', $lineNo);
            }
            if ($part !== '**' && str_contains($part, '**')) {
                throw new GuardsPolicyParseException('Use * within a name and ** as a whole path part', $lineNo);
            }
        }
    }

    /**
     * @return array<int, string>
     */
    private static function parseInlineList(string $raw, int $lineNo, string $key = ''): array
    {
        if (strlen($raw) < 2 || !str_starts_with($raw, '[') || !str_ends_with($raw, ']')) {
            throw new GuardsPolicyParseException("Expected YAML inline list '[...]', got '{$raw}'", $lineNo);
        }
        $inner = trim(substr($raw, 1, -1), ' ');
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
                $part = trim(substr($inner, $tokenStart, $i - $tokenStart), ' ');
                $result[] = self::parseListString($part, $lineNo, $key);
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
                if ($i === $tokenStart && $c === ' ') {
                    $tokenStart++;
                } elseif ($i === $tokenStart && $c === "'") {
                    $inSingle = true;
                } elseif ($i === $tokenStart && $c === '"') {
                    $inDouble = true;
                } elseif ($c === ',') {
                    $part = trim(substr($inner, $tokenStart, $i - $tokenStart), ' ');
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
