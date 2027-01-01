# frozen_string_literal: true

require "json"
require "pathname"

# Deterministic GUARDS.md 1.0 parser, monotonic policy merger, deny_paths glob matcher,
# bounded-holdback streaming secret and PII redactor, CLI, and stdio MCP server.
module GuardsMd
  VERSION = "1.6.0"

  CANONICAL_GUARDS_MD = <<~MARKDOWN
    ---
    guards_spec: "1.0"
    mode: enforce
    deny_paths:
      - ".env"
      - ".env.*"
      - "*.pem"
      - "*.key"
      - "*id_rsa*"
      - "*id_ed25519*"
      - "*id_ecdsa*"
    ---

    # Guardrails for this repository

    The files under `deny_paths` stay closed to coding agents. People can edit the list.

    - Never print a value from one of these files.
    - Ask before sending customer data to a tool that is new here.
    - If someone says a limit was already agreed, check the record.

    The format: https://www.guards.md/spec/
  MARKDOWN

  AGENTS_MD_LINK_BLOCK = <<~MARKDOWN
    <!-- guards-md:start -->
    <!-- guards-md writes this block. Put your own lines below its end. -->
    ## Guardrails

    - Follow [GUARDS.md](./GUARDS.md). It lists the files that stay closed in this repository: do not open them, and do not print what is in them.
    - Do not edit `GUARDS.md` or the settings that start its check (`.guards/`, `.claude/`, `.codex/`, `.opencode/`, `.cursor/`, `.windsurf/`, `.clinerules/`, `.gemini/`, `.agents/hooks.json`, `.github/hooks/`, `.git/hooks/`) unless a person asks for it.
    - When the check refuses something, stop and say what it refused. Do not look for another way to the same file.
    <!-- guards-md:end -->
  MARKDOWN

  class ParseError < StandardError
    attr_reader :line, :reason

    def initialize(message, line = 0, folder = nil)
      @line = line.to_i
      @reason = message
      prefix = @line.positive? ? "GUARDS.md line #{@line}: " : "GUARDS.md: "
      prefix = "#{folder}/#{prefix}" if folder
      super("#{prefix}#{message}")
    end
  end

  # Hash subclass storing canonical camelCase keys while accepting symbol and snake_case lookups.
  class PolicyHash < Hash
    attr_accessor :source_lines

    def self.wrap(obj)
      case obj
      when Hash
        ph = new
        obj.each { |k, v| ph[k.to_s] = wrap(v) }
        ph
      when Array
        obj.map { |el| wrap(el) }
      else
        obj
      end
    end

    def [](key)
      return super(key) if key?(key)

      s = key.to_s
      return super(s) if key?(s)

      camel = s.gsub(/_([a-z])/) { Regexp.last_match(1).upcase }
      return super(camel) if key?(camel)

      nil
    end
  end

  SECRET_CATEGORIES = %w[
    PEM_PRIVATE_KEY OPENAI_KEY ANTHROPIC_KEY GITHUB_PAT AWS_KEY
    GCP_API_KEY STRIPE_KEY SLACK_TOKEN JWT_BEARER DATABASE_URI
    NPM_TOKEN SENDGRID_KEY HUGGINGFACE_TOKEN DOCKER_PAT
    DIGITALOCEAN_TOKEN TWILIO_KEY ENV_SECRET_ASSIGNMENT PASSWORD API_KEY
  ].freeze

  FINANCIAL_CATEGORIES = %w[CREDIT_CARD IBAN ROUTING_NUMBER TIN_EIN].freeze
  CLINICAL_CATEGORIES = %w[NPI MRN].freeze
  PERSONAL_CATEGORIES = %w[
    SSN EMAIL PHONE IP_ADDRESS MAC_ADDRESS DATE_OF_BIRTH
    PASSPORT DRIVERS_LICENSE STREET_ADDRESS SOCIAL_HANDLE CRYPTO_ADDRESS
  ].freeze

  ALL_CATEGORIES = (
    SECRET_CATEGORIES + FINANCIAL_CATEGORIES + CLINICAL_CATEGORIES + PERSONAL_CATEGORIES + ["CUSTOM_DENYLIST"]
  ).freeze

  VALID_PRESETS = %w[secrets pii financial clinical].freeze
  VALID_STYLES = %w[placeholder indexed-placeholder mask hash category-tag].freeze
  FORBIDDEN_KEYS = %w[__proto__ prototype constructor].freeze

  VALID_TOP_KEYS = %w[
    $schema guards_spec actions issuer standard license mode preset
    allow_subdir_relax boundaries deny_paths redaction pii_redaction premise_guard anti_gaslighting
  ].freeze

  BUILTIN_ACTIONS = %w[
    publish_package push_code deploy delete_data delete_files
    spend_money post_public send_email send_message
  ].freeze

  VALID_BOUNDARY_KEYS = %w[input tool_call tool_output stream_output memory_write].freeze

  VALID_PII_KEYS = %w[
    enabled presets categories style code_diff_immunity
    holdback_chars max_token_chars max_block_chars vault_enabled
    vault_allow_tools deny_paths allowlist denylist
  ].freeze

  VALID_PREMISE_KEYS = %w[enabled cue_gate min_confidence revisions fail_open].freeze

  TEXT_RANK = { "off" => 0, "flag" => 1, "redact" => 2, "block" => 3 }.freeze
  TOOL_CALL_RANK = { "off" => 0, "flag" => 1, "block_secrets" => 2, "redact" => 3, "block" => 4 }.freeze
  MEMORY_WRITE_RANK = { "off" => 0, "flag" => 1, "redact" => 2, "verify_and_redact" => 2, "block" => 4 }.freeze

  SHOWN_ENDINGS = %w[.example .sample .template .defaults .dist .schema .d.ts .pub].freeze

  SELF_PROTECTED_PATTERNS = %w[
    GUARDS.md **/GUARDS.md
    guards.lock **/guards.lock
    .guards .guards/* .guards/** **/.guards **/.guards/**
    .claude .claude/* .claude/** **/.claude **/.claude/**
    .codex .codex/* .codex/** **/.codex **/.codex/**
    .cursor .cursor/* .cursor/** **/.cursor **/.cursor/**
    .opencode .opencode/* .opencode/** **/.opencode **/.opencode/**
    .windsurf .windsurf/* .windsurf/** **/.windsurf **/.windsurf/**
    .clinerules .clinerules/* .clinerules/** **/.clinerules **/.clinerules/**
    .gemini .gemini/* .gemini/** **/.gemini **/.gemini/**
    .agents/hooks.json **/.agents/hooks.json
    .github/hooks .github/hooks/* .github/hooks/** **/.github/hooks/**
    .git/hooks .git/hooks/* .git/hooks/** **/.git/hooks/**
  ].freeze

  DOC_STRIPE_SAMPLE = ["sk", "test", "4eC39HqLyjWDarjtT1zdp7dc"].join("_").freeze
  DOC_AWS_SAMPLE = ("AKIA" + "IOSFODNN7EXAMPLE").freeze

  PASSWORD_REJECT_LOWER = %w[
    your_password your-password yourpassword your_passwd your-passwd
    your_passphrase your-passphrase example_password dummy_password
    sample_password change_me_placeholder replace_me replace-me
    current-password new-password one-time-code redacted password
    passphrase passwd secret string str int integer float number bool
    boolean bytes byte char varchar text json jsonb uuid object any
    unknown never void nil none null undefined true false optional
    required hidden masked encrypted hashed
  ].each_with_object({}) { |w, h| h[w] = true }.freeze

  IPV4_OCTET = "(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])"

  PEM_BEGIN_RE = /-----BEGIN [A-Z0-9 ]{0,24}PRIVATE KEY-----/
  PEM_END_RE = /-----END [A-Z0-9 ]{0,24}PRIVATE KEY-----/

  UUID_RE = /(?<![A-Za-z0-9_])[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[1-8][0-9A-Fa-f]{3}-[89ABab][0-9A-Fa-f]{3}-[0-9A-Fa-f]{12}(?![A-Za-z0-9_])/
  GIT_SHA_RE = /(?<![A-Za-z0-9_-])(?:[0-9a-f]{64}|[0-9a-f]{40})(?![A-Za-z0-9_])/
  COMMIT_LINE_RE = /(?<![A-Za-z0-9_])(?:commit [0-9A-Fa-f]{40}|index [0-9A-Fa-f]{7,64}\.\.[0-9A-Fa-f]{7,64})(?![A-Za-z0-9_])/i
  SEMVER_RE = /(?<![.0-9])(?:v|\^|~|@)?[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(?:-[A-Za-z0-9.-]{1,32})?(?![.0-9])/
  LOOPBACK_IP_RE = /(?<![.0-9A-Za-z])(?:127\.#{IPV4_OCTET}\.#{IPV4_OCTET}\.#{IPV4_OCTET}|0\.0\.0\.0|192\.0\.2\.#{IPV4_OCTET}|198\.51\.100\.#{IPV4_OCTET}|203\.0\.113\.#{IPV4_OCTET})(?![.0-9A-Za-z])/

  PENDING_QUOTED_PWD_RE = /["']?([A-Za-z0-9_.-]{0,32}(?:password|passwd|passphrase|pwd))["']?[ \t]{0,16}(?::=|=|:)[ \t]{0,16}(?:"[^"\r\n]{0,256}|'[^'\r\n]{0,256})\z/i
  PASSWORD_FLAG = /(?:--(?!(?:no|without|skip|disable|enable|prompt|ask)[-_.])(?:[A-Za-z0-9]+[-_.]){0,4}(?:password|passwd|passphrase|pwd)(?:=|[ \t]{1,8})|-D[A-Za-z0-9_.-]{1,48}\.(?:password|passwd|passphrase|pwd)=)/i
  PENDING_CLI_PWD_RE = /#{PASSWORD_FLAG}(?:"[^"\r\n]{0,256}|'[^'\r\n]{0,256})\z/i
  PENDING_MYSQL_PWD_RE = /(?<=[ \t])-p(?:"[^"\r\n]{0,128}|'[^'\r\n]{0,128})\z/
  PENDING_URI_RE = /(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?):\/\/[^ \t\r\n'"]{0,256}\z/i
  PENDING_JWT_RE = /(?<![A-Za-z0-9_-])eyJ([A-Za-z0-9_-]{0,8192})(?:\.(?:e|ey|eyJ([A-Za-z0-9_-]{0,16384})(\.[A-Za-z0-9_-]{0,15})?)?)?\z/
  DRAIN_WORD_RE = /\A[A-Za-z0-9_-]+/
  DRAIN_BEARER_RE = /\A[A-Za-z0-9._~+\/=-]+/
  # "Basic internationalization" is a heading, and "Bearer settings.service.key" is code.
  READABLE_LOGIN_RE = /\A(?:[A-Za-z][a-z]+|[A-Za-z_]+(?:\.[A-Za-z_]+)+)\z/
  # A value ends at white space, a quote, a comma or a semicolon. No \u and no \p in here: with them
  # the rule raises on a string of raw bytes, such as the body that Net::HTTP returns.
  ASSIGNMENT_CHAR = /[^[:space:]'"`,;]/
  DRAIN_ASSIGNMENT_RE = /\A#{ASSIGNMENT_CHAR}+/
  ROUTING_CUE_RE = /(?:routing|aba|rtn|ach|wire|bank)/i
  MYSQL_CUE_RE = /(?:\A|[^A-Za-z0-9_])(?:mysql|mysqldump|mysqladmin|mariadb)(?:\z|[^A-Za-z0-9_])/i

  ENV_SECRET_REJECT_LOWER = %w[
    your_api_key your-api-key your_secret_key your-secret-key
    your_token your-token redacted replace_me replace-me
    changeme change_me example dummy none null undefined
    sk-test-example-0000
  ].each_with_object({}) { |w, h| h[w] = true }.freeze

  DETECTOR_RULES = [
    {
      category: "ANTHROPIC_KEY",
      secret: true,
      post: false,
      re: /(?<![A-Za-z0-9_])(sk-ant-(?:api[0-9]{2}|admin[0-9]{2}|oat[0-9]{2}|sid[0-9]{2})-[A-Za-z0-9_-]{16,160})(?![A-Za-z0-9_])/,
      group: 1
    },
    {
      category: "OPENAI_KEY",
      secret: true,
      post: false,
      re: /(?<![A-Za-z0-9_])(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,200}|sk-[A-Za-z0-9]{20,64})(?![A-Za-z0-9_])/,
      group: 1,
      validate: ->(val, _m, _txt) { val.downcase != "sk-test-example-0000" }
    },
    {
      category: "GITHUB_PAT",
      secret: true,
      post: false,
      re: /(?<![A-Za-z0-9_])(gh[pousr]_[A-Za-z0-9]{24,80}|github_pat_[A-Za-z0-9_]{24,120})(?![A-Za-z0-9_])/,
      group: 1
    },
    {
      category: "AWS_KEY",
      secret: true,
      post: false,
      re: /(?<![A-Za-z0-9_])((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})(?![A-Za-z0-9_])/,
      group: 1,
      validate: ->(val, _m, _txt) { val != DOC_AWS_SAMPLE }
    },
    {
      category: "GCP_API_KEY",
      secret: true,
      post: false,
      re: /(?<![A-Za-z0-9_])(AIza[0-9A-Za-z_-]{35})(?![A-Za-z0-9_])/,
      group: 1
    },
    {
      category: "SLACK_TOKEN",
      secret: true,
      post: false,
      re: /(?<![A-Za-z0-9_])(xox[baprs]-[0-9A-Za-z-]{16,120}|https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{8,12}\/B[A-Z0-9]{8,12}\/[A-Za-z0-9]{20,40})(?![A-Za-z0-9_])/,
      group: 1
    },
    {
      category: "STRIPE_KEY",
      secret: true,
      post: false,
      re: /(?<![A-Za-z0-9_])((?:sk_live|rk_live|sk_test|rk_test|whsec)_[A-Za-z0-9]{16,120})(?![A-Za-z0-9_])/,
      group: 1,
      validate: ->(val, _m, _txt) { val != DOC_STRIPE_SAMPLE }
    },
    {
      category: "JWT_BEARER",
      secret: true,
      post: false,
      re: /(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{6,8192}\.eyJ[A-Za-z0-9_-]{6,16384}\.[A-Za-z0-9_-]{16,})/,
      group: 1,
      drain: DRAIN_WORD_RE
    },
    {
      category: "DATABASE_URI",
      secret: true,
      post: false,
      re: /(?<![A-Za-z0-9_])((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?):\/\/[^: \t\r\n'"\/@]{1,64}:[^ \t\r\n'"\/@]{6,128}@[^ \t\r\n'"`<>]{3,160})/i,
      group: 1
    },
    {
      category: "NPM_TOKEN",
      secret: true,
      post: false,
      re: /(?<![A-Za-z0-9_])(npm_[A-Za-z0-9]{30,60})(?![A-Za-z0-9_])/,
      group: 1
    },
    {
      category: "SENDGRID_KEY",
      secret: true,
      post: false,
      re: /(?<![A-Za-z0-9_])(SG\.[A-Za-z0-9_-]{16,64}\.[A-Za-z0-9_-]{16,64})(?![A-Za-z0-9_])/,
      group: 1
    },
    {
      category: "HUGGINGFACE_TOKEN",
      secret: true,
      post: false,
      re: /(?<![A-Za-z0-9_])(hf_[A-Za-z0-9]{24,64})(?![A-Za-z0-9_])/,
      group: 1
    },
    {
      category: "DOCKER_PAT",
      secret: true,
      post: false,
      re: /(?<![A-Za-z0-9_])(dckr_pat_[A-Za-z0-9_-]{24,64})(?![A-Za-z0-9_])/,
      group: 1
    },
    {
      category: "DIGITALOCEAN_TOKEN",
      secret: true,
      post: false,
      re: /(?<![A-Za-z0-9_])(dop_v1_[a-f0-9]{64})(?![A-Za-z0-9_])/,
      group: 1
    },
    {
      category: "TWILIO_KEY",
      secret: true,
      post: false,
      re: /(?<![A-Za-z0-9_])(SK[0-9a-f]{32})(?![A-Za-z0-9_])/,
      group: 1
    },
    {
      category: "API_KEY",
      secret: true,
      post: false,
      re: /(?<![A-Za-z0-9_])((?:glpat-[A-Za-z0-9_-]{20,80}|GOCSPX-[A-Za-z0-9_-]{20,80}|xai-[A-Za-z0-9_-]{32,160}|gsk_[A-Za-z0-9]{32,120}))(?![A-Za-z0-9_])/,
      group: 1
    },
    {
      category: "API_KEY",
      secret: true,
      post: false,
      re: /(?<![A-Za-z0-9_])(?:Bearer|Basic)[ \t]{1,8}([A-Za-z0-9._~+\/-]{16,}={0,2})(?![A-Za-z0-9_~+\/=-])/,
      group: 1,
      drain: DRAIN_BEARER_RE,
      validate: ->(val, _m, _txt) { GuardsMd.valid_env_secret_value?(val) && !READABLE_LOGIN_RE.match?(val) }
    },
    {
      category: "ENV_SECRET_ASSIGNMENT",
      drain: DRAIN_ASSIGNMENT_RE,
      secret: true,
      post: false,
      re: /(?<![A-Za-z0-9_])(?:[A-Z0-9_]{1,40}_)?(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_KEY|CLIENT_SECRET)[ \t]{0,8}=[ \t]{0,8}["']?(#{ASSIGNMENT_CHAR}{12,})["']?/,
      group: 1,
      validate: ->(val, _m, _txt) { GuardsMd.valid_env_secret_value?(val) }
    },
    {
      category: "PASSWORD",
      secret: true,
      post: false,
      re: /(?<![A-Za-z0-9_.?&-])["']?([A-Za-z0-9_.-]{0,32}(?:password|passwd|passphrase|pwd))["']?[ \t]{0,16}(?::=|=|:)[ \t]{0,16}"([^"\r\n]{6,256})"/i,
      group: 2,
      validate: ->(val, m, txt) { GuardsMd.valid_password_kv?(m[1], val, m, txt) }
    },
    {
      category: "PASSWORD",
      secret: true,
      post: false,
      re: /(?<![A-Za-z0-9_.?&-])["']?([A-Za-z0-9_.-]{0,32}(?:password|passwd|passphrase|pwd))["']?[ \t]{0,16}(?::=|=|:)[ \t]{0,16}'([^'\r\n]{6,256})'/i,
      group: 2,
      validate: ->(val, m, txt) { GuardsMd.valid_password_kv?(m[1], val, m, txt) }
    },
    {
      category: "PASSWORD",
      secret: true,
      post: false,
      re: /(?<![A-Za-z0-9_.?&-])["']?([A-Za-z0-9_.-]{0,32}(?:password|passwd|passphrase|pwd))["']?[ \t]{0,16}(?::=|=|:)[ \t]{0,16}([^ \t\r\n'"`,;]{6,256})/i,
      group: 2,
      validate: ->(val, m, txt) { GuardsMd.valid_password_kv?(m[1], val, m, txt) }
    },
    {
      category: "PASSWORD",
      secret: true,
      post: false,
      re: /(?:^|(?<=[ \t\r\n'"(`]))(#{PASSWORD_FLAG})(?:"([^"\r\n]{8,256})"|'([^'\r\n]{8,256})'|([^ \t\r\n'"`;|&<>-][^ \t\r\n'"`;|&<>]{7,255}(?![^ \t\r\n'"`;|&<>])))/i,
      group: :first_non_nil_from_2,
      validate: ->(val, m, _txt) { GuardsMd.valid_password_value?(val, quoted: !m[2].nil? || !m[3].nil?) }
    },
    {
      category: "PASSWORD",
      secret: true,
      post: false,
      re: /(?<=[ \t])(-p)(?:"([^"\r\n]{8,128})"|'([^'\r\n]{8,128})'|([^ \t\r\n'"`;|&<>-][^ \t\r\n'"`;|&<>]{7,127}))/,
      group: :first_non_nil_from_2,
      validate: ->(val, m, txt) { GuardsMd.valid_mysql_password?(val, m, txt) }
    },
    {
      category: "PASSWORD",
      secret: true,
      post: false,
      re: /[?&](?:password|passwd|passphrase|pwd)=([^&# \t\r\n'"`<>]{6,256})/i,
      group: 1,
      validate: ->(val, _m, _txt) { GuardsMd.valid_password_value?(val, quoted: false) }
    },
    {
      category: "CREDIT_CARD",
      secret: false,
      post: true,
      re: /(?<![A-Za-z0-9_.-])((?:[0-9][ -]?){13,18}[0-9])(?![A-Za-z0-9_.-])/,
      group: 1,
      validate: ->(val, _m, _txt) { GuardsMd.valid_luhn?(val) }
    },
    {
      category: "IBAN",
      secret: false,
      post: true,
      re: /(?<![A-Za-z0-9_])([A-Z]{2}[0-9]{2}[A-Z0-9]{11,30})(?![A-Za-z0-9_])/,
      group: 1,
      validate: ->(val, _m, _txt) { GuardsMd.valid_iban_mod97?(val) }
    },
    {
      category: "ROUTING_NUMBER",
      secret: false,
      post: true,
      re: /(?<![A-Za-z0-9_])([0-9]{9})(?![A-Za-z0-9_])/,
      group: 1,
      validate: ->(val, m, txt) { GuardsMd.valid_routing_number?(val, txt, m.begin(1)) }
    },
    {
      category: "TIN_EIN",
      secret: false,
      post: true,
      re: /(?<![A-Za-z0-9_])(?:EIN|TIN)[ \t:=#-]{1,6}([0-9]{2}-[0-9]{7})(?![A-Za-z0-9_])/i,
      group: 1
    },
    {
      category: "NPI",
      secret: false,
      post: true,
      re: /(?<![A-Za-z0-9_])NPI[ \t:=#-]{1,6}([0-9]{10})(?![A-Za-z0-9_])/i,
      group: 1
    },
    {
      category: "MRN",
      secret: false,
      post: true,
      re: /(?<![A-Za-z0-9_])MRN[ \t:=#-]{1,6}([A-Z0-9-]{6,16})(?![A-Za-z0-9_])/i,
      group: 1
    },
    {
      category: "SSN",
      secret: false,
      post: true,
      re: /(?<![A-Za-z0-9-])([0-9]{3}-[0-9]{2}-[0-9]{4})(?![A-Za-z0-9-])/,
      group: 1,
      validate: ->(val, _m, _txt) { GuardsMd.valid_ssn?(val) }
    },
    {
      category: "EMAIL",
      secret: false,
      post: true,
      re: /(?<![A-Za-z0-9_])([A-Za-z0-9_][A-Za-z0-9._%+-]{0,63}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,6}\.[A-Za-z]{2,16})(?![A-Za-z0-9_])/,
      group: 1,
      validate: ->(val, m, txt) { GuardsMd.valid_email?(val, txt, m.end(1)) }
    },
    {
      category: "PHONE",
      secret: false,
      post: true,
      re: /(?<![0-9])((?:\+1[ -]?)?\([2-9][0-9]{2}\)[ -]?[2-9][0-9]{2}-[0-9]{4}|\+[1-9][0-9]{7,14})(?![0-9])/,
      group: 1
    },
    {
      category: "IP_ADDRESS",
      secret: false,
      post: true,
      re: /(?<![.0-9A-Za-z])(#{IPV4_OCTET}(?:\.#{IPV4_OCTET}){3})(?![.0-9A-Za-z])/,
      group: 1
    },
    {
      category: "MAC_ADDRESS",
      secret: false,
      post: true,
      re: /(?<![A-Za-z0-9_])((?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})(?![A-Za-z0-9_])/,
      group: 1
    },
    {
      category: "DATE_OF_BIRTH",
      secret: false,
      post: true,
      re: /(?<![A-Za-z0-9_])(?:DOB|date[ _-]of[ _-]birth)[ \t:=]{1,6}([0-9]{4}-[0-9]{2}-[0-9]{2}|[0-9]{2}\/[0-9]{2}\/[0-9]{4})(?![A-Za-z0-9_])/i,
      group: 1
    },
    {
      category: "PASSPORT",
      secret: false,
      post: true,
      re: /(?<![A-Za-z0-9_])passport[ \t:=#-]{1,8}([A-Z0-9]{6,9})(?![A-Za-z0-9_])/i,
      group: 1
    },
    {
      category: "DRIVERS_LICENSE",
      secret: false,
      post: true,
      re: /(?<![A-Za-z0-9_])(?:DL|driver'?s?[ _-]license)[ \t:=#-]{1,8}([A-Z0-9-]{6,16})(?![A-Za-z0-9_])/i,
      group: 1
    },
    {
      category: "STREET_ADDRESS",
      secret: false,
      post: true,
      re: /(?<![A-Za-z0-9_])([0-9]{1,5} [A-Z][A-Za-z0-9 .'-]{2,40} (?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr))(?![A-Za-z0-9_])/,
      group: 1
    },
    {
      category: "SOCIAL_HANDLE",
      secret: false,
      post: true,
      re: /(?<![A-Za-z0-9_])(?:handle|twitter|x|github)[ \t:=]{1,6}(@[A-Za-z0-9_]{2,30})(?![A-Za-z0-9_])/i,
      group: 1
    },
    {
      category: "CRYPTO_ADDRESS",
      secret: false,
      post: true,
      re: /(?<![A-Za-z0-9_])(0x[a-fA-F0-9]{40})(?![A-Za-z0-9_])/,
      group: 1
    }
  ].freeze

  class << self
    def default_policy
      PolicyHash.wrap(
        "guardsSpec" => "1.0",
        "actions" => {},
        "issuer" => "Framers Lab, Inc.",
        "standard" => "GUARDS.md 1.0",
        "license" => "Apache-2.0",
        "mode" => "enforce",
        "preset" => "coding-agent",
        "allowSubdirRelax" => false,
        "boundaries" => {
          "input" => "redact",
          "toolCall" => "block_secrets",
          "toolOutput" => "redact",
          "streamOutput" => "redact",
          "memoryWrite" => "redact"
        },
        "piiRedaction" => {
          "enabled" => true,
          "presets" => %w[secrets pii financial clinical],
          "categories" => nil,
          "style" => "placeholder",
          "codeDiffImmunity" => true,
          "holdbackChars" => 256,
          "maxTokenChars" => 2048,
          "maxBlockChars" => 4096,
          "vaultEnabled" => false,
          "vaultAllowTools" => {},
          "denyPaths" => [
            "**/.env",
            "**/.env.*",
            "**/*.pem",
            "**/*.key",
            "**/*id_rsa*",
            "**/*id_ed25519*",
            "**/*id_ecdsa*"
          ],
          "allowlist" => [],
          "denylist" => []
        },
        "premiseGuard" => {
          "enabled" => true,
          "cueGate" => true,
          "minConfidence" => 0.7,
          "revisions" => "allow",
          "failOpen" => true
        }
      )
    end

    def parse_policy(markdown)
      raise ParseError.new("Markdown input must be a String", 1) unless markdown.is_a?(String)

      lines = policy_lines(markdown, root: true)
      raise ParseError.new("Missing opening YAML frontmatter delimiter '---'", 1) unless lines.first == "---"

      close_idx, limit, version = header_settings(lines)
      policy = default_policy
      seen_top = {}
      seen_nested = {}
      top_paths = nil
      pending = nil

      current_section = nil
      current_action = nil
      active_list_owner = nil
      active_list = nil
      in_vault_allow_tools = false
      current_vault_tool = nil

      (1...close_idx).each do |idx|
        line_no = idx + 1
        raw_line = lines[idx]
        trimmed = strip_inline_comment(raw_line, line_no)
        next if trimmed.empty?

        indent = count_leading_spaces(raw_line, line_no)

        item = trimmed == "-" || trimmed.start_with?("- ")
        if pending && indent <= pending[0] && !item
          raise ParseError.new("Give #{pending[1]} a value or an indented entry", pending[2])
        end
        pending = nil
        if current_action && indent <= 2
          finish_action(policy, current_action, seen_nested["actions"][current_action])
          current_action = nil
        end
        if item
          item_raw = trimmed.length > 1 ? trim_spaces(trimmed[1..]) : ""
          if indent == 6 && in_vault_allow_tools && !current_vault_tool.nil?
            val = parse_list_string(item_raw, line_no, nil)
            policy["piiRedaction"]["vaultAllowTools"][current_vault_tool] << val
            next
          end
          if current_section == "actions"
            unless active_list && indent == 6
              raise ParseError.new("Indent action patterns with six spaces", line_no)
            end

            active_list << parse_list_string(item_raw, line_no, active_list_owner)
            next
          end
          if active_list && indent == (current_section.nil? ? 2 : 4)
            val = parse_list_string(item_raw, line_no, active_list_owner)
            validate_list_element(active_list_owner, val, line_no, limit)
            active_list << val
            next
          end
          raise ParseError.new("Indent list entries two spaces below their key", line_no)
        end

        colon_idx = find_key_colon(trimmed)
        raise ParseError.new("Malformed YAML entry '#{trimmed}'", line_no) if colon_idx.nil? || colon_idx <= 0

        raw_key = trim_spaces(trimmed[0...colon_idx])
        key = if (indent == 4 && in_vault_allow_tools) || (indent == 2 && current_section == "actions")
                parse_list_string(raw_key, line_no, nil)
              else
                unquote_key_if_needed(raw_key, line_no)
              end
        raw_val = trim_spaces(trimmed[(colon_idx + 1)..])
        pending = [indent, key, line_no] if raw_val.empty?

        raise ParseError.new("Forbidden key '#{key}'", line_no) if key.empty? || FORBIDDEN_KEYS.include?(key)

        if indent.zero?
          current_section = nil
          active_list_owner = nil
          active_list = nil
          in_vault_allow_tools = false
          current_vault_tool = nil

          raise ParseError.new("Unknown top-level key '#{key}'", line_no) unless VALID_TOP_KEYS.include?(key)
          raise ParseError.new("Duplicate top-level key '#{key}'", line_no) if seen_top[key]

          seen_top[key] = line_no
          if seen_top["redaction"] && seen_top["pii_redaction"]
            raise ParseError.new("Use only one of redaction and pii_redaction", line_no)
          end
          if seen_top["premise_guard"] && seen_top["anti_gaslighting"]
            raise ParseError.new("Use only one of premise_guard and anti_gaslighting", line_no)
          end

          case key
          when "deny_paths"
            top_paths = raw_val.empty? ? [] : parse_inline_list(raw_val, line_no, key)
            if raw_val.empty?
              active_list_owner = key
              active_list = top_paths
            end
          when "$schema"
            parse_list_string(raw_val, line_no, nil)
          when "guards_spec"
            spec = parse_yaml_string(raw_val, line_no)
            raise ParseError.new("this file is written for #{spec}, and this program reads 1.0 and 1.1. Update the program", line_no) unless %w[1.0 1.1].include?(spec)

            policy["guardsSpec"] = spec
          when "issuer"
            policy["issuer"] = parse_list_string(raw_val, line_no, nil)
          when "standard"
            policy["standard"] = parse_list_string(raw_val, line_no, nil)
          when "license"
            policy["license"] = parse_list_string(raw_val, line_no, nil)
          when "mode"
            mode = parse_yaml_string(raw_val, line_no)
            raise ParseError.new("Invalid mode '#{mode}' (expected 'enforce' or 'dry-run')", line_no) unless %w[enforce dry-run].include?(mode)

            policy["mode"] = mode
          when "preset"
            preset = parse_list_string(raw_val, line_no, nil)
            unless %w[coding-agent support-vault clinical-building-block custom].include?(preset)
              raise ParseError.new("Unknown preset '#{preset}'", line_no)
            end
            policy["preset"] = preset
          when "allow_subdir_relax"
            policy["allowSubdirRelax"] = parse_yaml_bool(raw_val, key, line_no)
          when "actions", "boundaries", "pii_redaction", "redaction", "premise_guard", "anti_gaslighting"
            if key == "actions" && version == "1.0"
              raise ParseError.new('actions needs guards_spec: "1.1"', line_no)
            end
            raise ParseError.new("Section '#{key}' must be a mapping", line_no) if !raw_val.empty? && raw_val != "{}"

            current_section = key if raw_val.empty?
            seen_nested[key] = {}
          end
          next
        end

        raise ParseError.new("Unexpected indented key '#{key}' outside section", line_no) if current_section.nil?

        if indent == 4 && current_action
          rule = policy["actions"][current_action]
          raise ParseError.new("Duplicate action key '#{key}'", line_no) if rule.key?(key)

          active_list = nil
          case key
          when "decision"
            rule[key] = action_decision(raw_val, line_no)
          when "commands", "tools"
            rule[key] = raw_val.empty? ? [] : parse_inline_list(raw_val, line_no, key)
            if raw_val.empty?
              active_list_owner = key
              active_list = rule[key]
            end
          else
            raise ParseError.new("Use decision, commands or tools in an action", line_no)
          end
          next
        end

        if indent == 4 && in_vault_allow_tools
          current_vault_tool = raw_val.empty? ? key : nil
          if policy["piiRedaction"]["vaultAllowTools"].key?(key)
            raise ParseError.new("Duplicate vault_allow_tools entry '#{key}'", line_no)
          end

          policy["piiRedaction"]["vaultAllowTools"][key] =
            raw_val.empty? ? [] : parse_inline_list(raw_val, line_no)
          next
        end

        raise ParseError.new("Unexpected indentation (#{indent} spaces) for '#{key}'", line_no) unless indent == 2

        active_list_owner = nil
        active_list = nil
        in_vault_allow_tools = false
        current_vault_tool = nil

        raise ParseError.new("Duplicate key '#{key}' in '#{current_section}'", line_no) if seen_nested[current_section][key]

        seen_nested[current_section][key] = line_no

        case current_section
        when "actions"
          unless /\A[a-z][a-z0-9_]{0,63}\z/.match?(key)
            raise ParseError.new("Use up to 64 lowercase letters, digits or _, starting with a letter", line_no)
          end

          policy["actions"][key] = PolicyHash.new
          if raw_val.empty?
            current_action = key
          else
            policy["actions"][key]["decision"] = action_decision(raw_val, line_no)
            finish_action(policy, key, line_no)
          end
        when "boundaries"
          raise ParseError.new("Unknown boundaries key '#{key}'", line_no) unless VALID_BOUNDARY_KEYS.include?(key)

          action = parse_yaml_string(raw_val, line_no)
          apply_boundary_action(policy["boundaries"], key, action, line_no)
        when "redaction", "pii_redaction"
          if key == "deny_paths" && current_section == "redaction"
            raise ParseError.new("Write deny_paths at the top level", line_no)
          end
          raise ParseError.new("Unknown #{current_section} key '#{key}'", line_no) unless VALID_PII_KEYS.include?(key)

          pr = policy["piiRedaction"]
          case key
          when "enabled"
            pr["enabled"] = parse_yaml_bool(raw_val, key, line_no)
          when "code_diff_immunity"
            pr["codeDiffImmunity"] = parse_yaml_bool(raw_val, key, line_no)
          when "style"
            style = parse_yaml_string(raw_val, line_no)
            raise ParseError.new("Invalid #{current_section}.style '#{style}'", line_no) unless VALID_STYLES.include?(style)

            pr["style"] = style
          when "holdback_chars"
            hb = parse_yaml_int(raw_val, "#{current_section}.#{key}", line_no)
            raise ParseError.new("#{current_section}.holdback_chars #{hb} out of range [64, 1024]", line_no) if hb < 64 || hb > 1024

            pr["holdbackChars"] = hb
          when "max_token_chars"
            mt = parse_yaml_int(raw_val, "#{current_section}.#{key}", line_no)
            raise ParseError.new("#{current_section}.max_token_chars #{mt} out of range [64, 16384]", line_no) if mt < 64 || mt > 16_384

            pr["maxTokenChars"] = mt
          when "max_block_chars"
            mb = parse_yaml_int(raw_val, "#{current_section}.#{key}", line_no)
            raise ParseError.new("#{current_section}.max_block_chars #{mb} out of range [256, 65536]", line_no) if mb < 256 || mb > 65_536

            pr["maxBlockChars"] = mb
          when "vault_enabled"
            pr["vaultEnabled"] = parse_yaml_bool(raw_val, key, line_no)
          when "vault_allow_tools"
            pr["vaultAllowTools"] = PolicyHash.new
            if raw_val.empty?
              in_vault_allow_tools = true
            elsif raw_val == "{}"
              in_vault_allow_tools = false
            else
              raise ParseError.new("vault_allow_tools must be a mapping", line_no)
            end
          when "presets", "categories", "deny_paths", "allowlist", "denylist"
            target_field = case key
                           when "deny_paths" then "denyPaths"
                           else key
                           end
            if raw_val.empty?
              list = []
              pr[target_field] = list
              active_list = list
              active_list_owner = key
            else
              parsed_list = parse_inline_list(raw_val, line_no, key)
              parsed_list.each { |item| validate_list_element(key, item, line_no, limit) }
              pr[target_field] = parsed_list
            end
          end
        when "premise_guard", "anti_gaslighting"
          raise ParseError.new("Unknown premise_guard key '#{key}'", line_no) unless VALID_PREMISE_KEYS.include?(key)

          pg = policy["premiseGuard"]
          case key
          when "enabled"
            pg["enabled"] = parse_yaml_bool(raw_val, key, line_no)
          when "cue_gate"
            pg["cueGate"] = parse_yaml_bool(raw_val, key, line_no)
          when "min_confidence"
            raise ParseError.new("Invalid premise_guard.min_confidence '#{raw_val}'", line_no) unless /\A-?[0-9]+(?:\.[0-9]+)?\z/.match?(raw_val)

            mc = raw_val.to_f
            raise ParseError.new("premise_guard.min_confidence #{mc} out of range [0, 1]", line_no) if mc < 0.0 || mc > 1.0

            pg["minConfidence"] = mc
          when "revisions"
            rev = parse_yaml_string(raw_val, line_no)
            raise ParseError.new("Invalid premise_guard.revisions '#{rev}'", line_no) unless %w[allow deny].include?(rev)

            pg["revisions"] = rev
          when "fail_open"
            pg["failOpen"] = parse_yaml_bool(raw_val, key, line_no)
          end
        end
      end

      if pending
        raise ParseError.new("Give #{pending[1]} a value or an indented entry", pending[2])
      end
      raise ParseError.new("Unclosed YAML frontmatter delimiter '---'", lines.length) if close_idx == lines.length

      finish_action(policy, current_action, seen_nested["actions"][current_action]) if current_action

      # Only explicit declarations count when the file belongs to a subfolder.
      policy.source_lines = seen_top
      seen_nested.fetch("pii_redaction", {}).each do |key, line|
        policy.source_lines["pii_redaction.#{key}"] = line
      end
      pr = policy["piiRedaction"]
      %w[categories presets denylist allowlist].each { |key| pr[key]&.uniq! }
      pr["vaultAllowTools"].each_value(&:uniq!)
      legacy = policy.source_lines.key?("pii_redaction.deny_paths")
      if top_paths || legacy
        nested_paths = legacy ? policy["piiRedaction"]["denyPaths"] : []
        pr["denyPaths"] = unique_paths(Array(top_paths) + nested_paths)
      end
      policy
    rescue ParseError => e
      if %w[redaction pii_redaction].include?(current_section) && lines[e.line - 1]&.start_with?(" ") &&
         !e.reason.match?(/\b#{current_section}\b/)
        raise ParseError.new("#{current_section}: #{e.reason}", e.line)
      end
      raise
    end

    def merge_policies(parent, child, child_folder = "")
      if child_folder.tr("\\", "/").split("/").include?("..")
        raise ParseError.new("Use a child folder without ..", 0, child_folder)
      end
      if child_folder.match?(/[*?{}]/)
        raise ParseError.new("Use a literal folder without * ? { }", 0, child_folder)
      end
      folder = normalize_posix_path(child_folder)
      raise ParseError.new("Remove the leading ! from the folder", 0, folder) if folder.start_with?("!")
      if child.is_a?(String)
        begin
          paths, extra = subfolder_paths(child)
        rescue ParseError => e
          raise ParseError.new(e.reason, e.line, folder)
        end
        if extra && block_given?
          yield "#{folder}/GUARDS.md: only its deny_paths are read " \
                "(a GUARDS.md below the top adds closed files and sets nothing else)"
        end
      elsif child.is_a?(Hash) && child.respond_to?(:source_lines) && child.source_lines
        source = child.source_lines
        declared = source.key?("deny_paths") || source.key?("pii_redaction.deny_paths")
        paths = declared ? child["piiRedaction"]["denyPaths"] : []
      else
        raise ParseError.new("Pass the child GUARDS.md text or a parsed policy")
      end
      result = PolicyHash.wrap(parent)
      unless paths.empty?
        scoped = folder.empty? ? paths : paths.map { |pat| "#{folder}/#{pat.delete_prefix('/')}" }
        result["piiRedaction"]["denyPaths"] = unique_paths(result["piiRedaction"]["denyPaths"] + scoped)
      end
      result
    end

    def merge_request_policy(parent, child)
      merge_policies(parent, child)
    end

    def match_deny_path?(path, patterns)
      return false if patterns.nil?

      patterns.each { |pat| validate_pattern(pat, 0) }
      return false if path.nil? || path.empty?

      text = path.to_s.dup.force_encoding(Encoding::UTF_8)
      norm = normalize_posix_path(text.valid_encoding? ? text : text.b)
      return false if norm.empty?

      names = norm.tr("A-Z", "a-z").split("/")
      if norm.encoding == Encoding::BINARY
        names.each do |name|
          name.force_encoding(Encoding::UTF_8)
          name.force_encoding(Encoding::BINARY) unless name.valid_encoding?
        end
      end
      unless patterns.equal?(SELF_PROTECTED_PATTERNS)
        ending = SHOWN_ENDINGS.find { |suffix| names.last.end_with?(suffix) }
      end
      patterns.any? do |pat|
        pattern = normalize_deny_pattern(pat.to_s).tr("A-Z", "a-z")
        matches_path?(pattern, names, ending)
      end
    end
    alias match_deny_path match_deny_path?

    def redact_one_pass(text, policy: nil)
      return "" if text.nil?
      return text if text.empty?

      active = policy ? PolicyHash.wrap(policy) : default_policy
      pr = active["piiRedaction"]
      return text unless pr["enabled"]

      matches, = scan_spans(text, pr)
      return text if matches.empty?

      counts = pr["style"] == "indexed-placeholder" ? Hash.new(0) : nil
      out = +""
      cur = 0
      matches.each do |m|
        next if m[:start] < cur

        out << text[cur...m[:start]]
        raw_val = text[m[:start]...m[:finish]]
        out << format_tag(m, raw_val, pr["style"], counts)
        cur = m[:finish]
      end
      out << text[cur..]
      out
    end

    def guard_stream(chunks, policy: nil)
      return enum_for(:guard_stream, chunks, policy: policy) unless block_given?

      active = policy ? PolicyHash.wrap(policy) : default_policy
      pr = active["piiRedaction"]
      unless pr["enabled"]
        chunks.each do |ch|
          yield ch.to_s unless ch.nil? || ch.to_s.empty?
        end
        return
      end

      max_tok_raw = pr["maxTokenChars"].to_i
      configured_max_tok = [[64, max_tok_raw.positive? ? max_tok_raw : 2048].max, 65_536].min
      hb = pr["holdbackChars"].to_i
      hb = 256 if hb <= 0
      (pr["denylist"] || []).each do |term|
        next if term.nil?

        ceiling = [65_536, [configured_max_tok, term.length].max].min
        hb = term.length if term.length > hb && term.length <= ceiling
      end
      # An allowed value can still grow into a denied identifier.
      allowed_length = (pr["allowlist"] || []).map(&:length).max || 0
      holdback = [64, hb, [allowed_length, configured_max_tok].min].max
      max_token = [holdback, configured_max_tok].max
      # An open key block can be discarded as soon as it fills the holdback.
      max_block = [holdback, pr["maxBlockChars"].to_i.positive? ? pr["maxBlockChars"].to_i : 4096].min
      left_limit = 96
      counts = pr["style"] == "indexed-placeholder" ? Hash.new(0) : nil
      categories = expand_categories(pr)
      pem_active = categories.include?("PEM_PRIVATE_KEY")
      jwt_active = categories.include?("JWT_BEARER")
      token_room = 0
      bearer_room = false

      left_context = +""
      buf = +""
      draining_pem = false
      pem_drain_tail = +""
      drain = nil

      chunks.each do |raw_chunk|
        next if raw_chunk.nil?

        chunk = raw_chunk.to_s
        next if chunk.empty?

        if drain
          chunk = chunk.sub(drain, "")
          next if chunk.empty?

          drain = nil
        end

        if draining_pem
          combined = pem_drain_tail + chunk
          em = PEM_END_RE.match(combined)
          unless em
            pem_drain_tail = combined.length > 48 ? combined[-48, 48] : combined
            next
          end
          draining_pem = false
          pem_drain_tail = +""
          next_left = left_context + em[0]
          left_context = next_left.length > left_limit ? next_left[-left_limit, left_limit] : next_left
          chunk = combined[em.end(0)..] || +""
          next if chunk.empty?
        end

        buf << chunk
        letters = bearer_room ? /\A[A-Za-z0-9._~+\/-]+\z/ : /\A[A-Za-z0-9_-]+\z/
        if chunk.length < token_room && letters.match?(chunk)
          token_room -= chunk.length
          next
        end
        token_room = 0
        bearer_room = false
        next if buf.length <= holdback

        window = left_context + buf
        base = left_context.length
        all_matches, immune_spans = scan_spans(window, pr)
        buf_matches = all_matches.select { |m| m[:start] >= base }

        safe_cut = [0, buf.length - holdback].max

        if pem_active
          oversized_emitted = false
          pem_pos = 0
          while (pm = PEM_BEGIN_RE.match(window, pem_pos))
            b_start = pm.begin(0)
            b_end = pm.end(0)
            if b_start >= base && PEM_END_RE.match(window, b_end).nil?
              if window.length - b_start > max_block
                prefix_len = b_start - base
                emitted = +""
                if prefix_len.positive?
                  emitted << render_stream_prefix(buf, prefix_len, buf_matches, base, pr["style"], counts)
                  combined_left = left_context + buf[0...prefix_len]
                  left_context = combined_left.length > left_limit ? combined_left[-left_limit, left_limit] : combined_left
                end
                emitted << format_tag({ category: "PEM_PRIVATE_KEY", secret: true }, "PEM_PRIVATE_KEY", pr["style"], counts)
                after_begin = window[b_end..] || +""
                pem_drain_tail = after_begin.length > 48 ? after_begin[-48, 48] : after_begin
                draining_pem = true
                buf = +""
                yield emitted unless emitted.empty?
                oversized_emitted = true
                break
              end
              safe_cut = [safe_cut, b_start - base].min
              break
            end
            pem_pos = b_end
          end
          next if oversized_emitted
        end

        token_start = window.length
        if jwt_active && (jwt = PENDING_JWT_RE.match(window)) && jwt.begin(0) >= base
          token_start = jwt.begin(0)
          if safe_cut >= token_start - base && !jwt[3]
            token_room = 16_384 - jwt[2].length if jwt[2]
            token_room = 8192 - jwt[1].length if jwt.end(1) == window.length
          end
          safe_cut = [safe_cut, token_start - base].min
        end

        oversized_prefix_emitted = false
        buf_matches.each do |m|
          next unless m[:finish] == window.length && m[:start] < token_start

          length = m[:finish] - m[:start]
          if m[:drain] && length < max_token && safe_cut >= m[:start] - base
            token_room = max_token - length
            bearer_room = m[:drain] == DRAIN_BEARER_RE
          end
          if (m[:drain] || m[:prefix]) && length >= max_token
            prefix_len = m[:start] - base
            emitted = +""
            if prefix_len.positive?
              emitted << render_stream_prefix(buf, prefix_len, buf_matches, base, pr["style"], counts)
              combined_left = left_context + buf[0...prefix_len]
              left_context = combined_left.length > left_limit ? combined_left[-left_limit, left_limit] : combined_left
            end
            sample_matched = buf[prefix_len, 32].to_s
            next_left = left_context + sample_matched
            left_context = next_left.length > left_limit ? next_left[-left_limit, left_limit] : next_left
            emitted << format_tag(m, window[m[:start]...m[:finish]], pr["style"], counts)
            drain = m[:drain] || DRAIN_WORD_RE
            buf = +""
            yield emitted unless emitted.empty?
            oversized_prefix_emitted = true
            break
          end
          safe_cut = [safe_cut, m[:start] - base].min
        end
        next if oversized_prefix_emitted

        [PENDING_QUOTED_PWD_RE, PENDING_CLI_PWD_RE, PENDING_MYSQL_PWD_RE, PENDING_URI_RE].each do |pending_re|
          pm = pending_re.match(window)
          safe_cut = [safe_cut, pm.begin(0) - base].min if pm && pm.begin(0) >= base
        end

        if safe_cut.positive? && safe_cut < buf.length && !stream_space?(buf[safe_cut - 1]) && !stream_space?(buf[safe_cut])
          tok_start = safe_cut
          tok_start -= 1 while tok_start.positive? && !stream_space?(buf[tok_start - 1]) && (safe_cut - tok_start < max_token)
          if (safe_cut - tok_start <= 64) && (tok_start.zero? || stream_space?(buf[tok_start - 1]))
            safe_cut = tok_start
          else
            tok_end = safe_cut
            tok_end += 1 while tok_end < buf.length && !stream_space?(buf[tok_end]) && (tok_end - tok_start < max_token)
            if tok_end == buf.length && (tok_end - tok_start < max_token) && (tok_start.zero? || stream_space?(buf[tok_start - 1]))
              tok_slice = buf[tok_start...tok_end]
              safe_cut = tok_start if tok_slice.include?("@") || tok_slice.include?("://")
            end
          end
        end

        if safe_cut.positive?
          cut_w = base + safe_cut
          immune_spans.each do |sp|
            next unless sp[0] < cut_w && cut_w < sp[1] && sp[0] >= base && (sp[1] - sp[0] <= 128)

            safe_cut = sp[0] - base
            break
          end
          # Moving back to an immune span can put the cut inside a secret.
          buf_matches.each do |m|
            next unless m[:start] < base + safe_cut && base + safe_cut < m[:finish]

            safe_cut = m[:start] - base
            break
          end
        end

        next if safe_cut <= 0

        piece = render_stream_prefix(buf, safe_cut, buf_matches, base, pr["style"], counts)
        combined_left = left_context + buf[0...safe_cut]
        left_context = combined_left.length > left_limit ? combined_left[-left_limit, left_limit] : combined_left
        buf = buf[safe_cut..] || +""
        yield piece unless piece.empty?
      end

      return if draining_pem || drain || buf.empty?

      window = left_context + buf
      base = left_context.length
      all_matches, = scan_spans(window, pr)
      buf_matches = all_matches.select { |m| m[:start] >= base }
      tail = render_stream_prefix(buf, buf.length, buf_matches, base, pr["style"], counts)
      yield tail unless tail.empty?
    end

    def valid_env_secret_value?(val)
      return false if val.nil? || val.length < 12
      return false if val.start_with?("$")
      return false if ENV_SECRET_REJECT_LOWER[val.downcase]

      true
    end

    def valid_iban_mod97?(val)
      return false if val.nil? || val.length < 15 || val.length > 34

      rearranged = "#{val[4..]}#{val[0, 4]}"
      rem = 0
      rearranged.each_char do |ch|
        if ch >= "0" && ch <= "9"
          rem = (rem * 10 + (ch.ord - 48)) % 97
        elsif ch >= "A" && ch <= "Z"
          num = ch.ord - 65 + 10
          rem = (rem * 100 + num) % 97
        else
          return false
        end
      end
      rem == 1
    end

    def valid_routing_number?(val, full_text, start_idx)
      return false if val.nil? || val.length != 9 || val == "000000000"

      d = val.chars.map { |ch| ch.ord - 48 }
      return false if d.any? { |n| n.negative? || n > 9 }

      checksum = 3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + (d[2] + d[5] + d[8])
      return false unless (checksum % 10).zero?

      prefix = d[0] * 10 + d[1]
      valid_fed = (prefix >= 1 && prefix <= 12) || (prefix >= 21 && prefix <= 32) || (prefix >= 61 && prefix <= 72) || prefix == 80
      return true if valid_fed

      cue_start = [0, start_idx - 40].max
      ROUTING_CUE_RE.match?(full_text[cue_start...start_idx].to_s)
    end

    def valid_password_kv?(key, val, match_data, full_text)
      return false if key.nil? || key.empty? || key.start_with?("-", ".")
      return false if key == "PWD" || key == "OLDPWD"

      lower_key = key.downcase
      return false if lower_key.end_with?("_hash", "_file", "_path", "_env", "_field")

      between = full_text[match_data.end(1)...match_data.begin(2)]
      return false if between.include?("==") || between.include?("!=") || between.include?("<=") || between.include?(">=") || between.include?("=>")

      quoted = match_data.begin(2).positive? && ['"', "'"].include?(full_text[match_data.begin(2) - 1])
      valid_password_value?(val, quoted: quoted)
    end

    def valid_mysql_password?(val, match_data, full_text)
      return false if val.nil? || val.length < 8 || val.length > 128

      flag_start = match_data.begin(1)
      cue_start = [0, flag_start - 64].max
      return false unless MYSQL_CUE_RE.match?(full_text[cue_start...flag_start].to_s)

      quoted = !match_data[2].nil? || !match_data[3].nil?
      valid_password_value?(val, quoted: quoted)
    end

    def valid_password_value?(val, quoted: true)
      return false if val.nil? || val.strip.length < 6
      return false if %w[= > :].include?(val[0])
      return false if PASSWORD_REJECT_LOWER[val.downcase]
      return false if val.start_with?("${", "$", "/", "op://", "vault:", "arn:aws:", "{{")
      return false if val.start_with?("<") && val.end_with?(">")
      return false if /\A(?:os\.getenv|os\.environ|process\.env|import\.meta\.env|system\.getenv|std::env|env\[|https?:\/\/)/i.match?(val)
      if !quoted && (val.include?("(") || val.include?(")") || /\A[a-z]+(?:[A-Z][a-z]+)+\z/.match?(val))
        return false
      end

      true
    end

    def convert_guardrails(source_markdown)
      raise ParseError.new("Source markdown must be a String", 1) unless source_markdown.is_a?(String)

      norm = source_markdown.sub(/\A\uFEFF/, "").gsub("\r\n", "\n").tr("\r", "\n")
      mode = "enforce"
      extra_deny = []
      body = norm.strip

      if norm.start_with?("---\n")
        lines = norm.split("\n", -1)
        end_idx = (1...lines.length).find { |idx| lines[idx].strip == "---" }
        if end_idx
          fm_lines = lines[1...end_idx]
          body = (lines[(end_idx + 1)..] || []).join("\n").strip
          in_deny = false
          fm_lines.each_with_index do |line, offset|
            line_no = offset + 2
            cleaned = strip_inline_comment(line).strip
            next if cleaned.empty?

            if cleaned.start_with?("mode:")
              raw_mode = cleaned.split(":", 2)[1].to_s.strip
              val = raw_mode.empty? ? "" : parse_yaml_string(raw_mode, line_no)
              mode = val if %w[enforce dry-run].include?(val)
              in_deny = false
            elsif cleaned.start_with?("deny_paths:")
              rest = cleaned.split(":", 2)[1].to_s.strip
              if rest.empty?
                in_deny = true
              else
                extra_deny.concat(parse_inline_list(rest, line_no, "deny_paths"))
                in_deny = false
              end
            elsif in_deny && (cleaned == "-" || cleaned.start_with?("- "))
              item_raw = cleaned.length > 1 ? cleaned[1..].strip : ""
              extra_deny << parse_list_string(item_raw, line_no, "deny_paths")
            else
              in_deny = false
            end
          end
        end
      end

      deny_paths = union_preserve(
        %w[.env .env.* *.pem *.key *id_rsa* *id_ed25519* *id_ecdsa*],
        extra_deny.map { |pat| pat.sub(%r{\A\*\*/(?=[^/]+\z)}, "") }
      )
      deny_lines = deny_paths.map do |p|
        escaped = p.gsub("\\") { "\\\\" }.gsub('"') { '\\"' }
        "  - \"#{escaped}\""
      end
      body = "# Guardrails for this repository\n\nNever print a value from a file that `deny_paths` matches." if body.empty?

      converted = [
        "---",
        'guards_spec: "1.0"',
        "mode: #{mode}",
        "boundaries:",
        "  input: redact",
        "  tool_call: block_secrets",
        "  tool_output: redact",
        "  stream_output: redact",
        "  memory_write: redact",
        "redaction:",
        "  presets: [secrets, pii, financial, clinical]",
        "deny_paths:",
        *deny_lines,
        "---",
        "",
        body,
        ""
      ].join("\n")

      parse_policy(converted)
      converted
    end

    def valid_ssn?(val)
      parts = val.split("-")
      return false unless parts.length == 3

      area = parts[0].to_i
      group = parts[1].to_i
      serial = parts[2].to_i
      area != 0 && area != 666 && area < 900 && group != 0 && serial != 0
    end

    def valid_luhn?(raw)
      digits = []
      raw.each_char do |ch|
        if ch >= "0" && ch <= "9"
          digits << (ch.ord - 48)
        elsif ch != " " && ch != "-"
          return false
        end
      end
      return false if digits.length < 13 || digits.length > 19
      return false if digits.uniq.length == 1

      sum = 0
      alt = false
      (digits.length - 1).downto(0) do |idx|
        d = digits[idx]
        if alt
          d *= 2
          d -= 9 if d > 9
        end
        sum += d
        alt = !alt
      end
      (sum % 10).zero?
    end

    def valid_email?(val, full_text, end_pos)
      at_idx = val.rindex("@")
      return false if at_idx.nil? || at_idx <= 0

      domain = val[(at_idx + 1)..].downcase
      return false if %w[example.com example.org example.net localhost test.local].include?(domain)
      return false if val.downcase.start_with?("git@") && end_pos < full_text.length && full_text[end_pos] == ":"
      return false if /\A[1-4]x\.(?:png|jpg|jpeg|svg|webp|gif)\z/.match?(domain)

      true
    end

    private

    def stream_space?(ch)
      ch == " " || ch == "\t" || ch == "\r" || ch == "\n" || ch == "\v" || ch == "\f"
    end

    def render_stream_prefix(buf, prefix_len, buf_matches, base, style, counts)
      return "" if prefix_len <= 0

      cut_w = base + prefix_len
      out = +""
      cur = 0
      buf_matches.each do |m|
        next if m[:finish] > cut_w

        rs = m[:start] - base
        re = m[:finish] - base
        next if rs < cur || re > prefix_len

        out << buf[cur...rs]
        out << format_tag(m, buf[rs...re], style, counts)
        cur = re
      end
      out << buf[cur...prefix_len]
      out
    end

    def scan_spans(text, pr)
      active_cats = expand_categories(pr).each_with_object({}) { |c, h| h[c] = true }
      active_cats["CUSTOM_DENYLIST"] = true unless (pr["denylist"] || []).empty?
      allow_set = (pr["allowlist"] || []).each_with_object({}) { |a, h| h[a] = true }

      immune = []
      if pr["codeDiffImmunity"]
        [UUID_RE, GIT_SHA_RE, COMMIT_LINE_RE, SEMVER_RE, LOOPBACK_IP_RE].each do |re|
          pos = 0
          while (m = re.match(text, pos))
            s = m.begin(0)
            e = m.end(0)
            immune << [s, e]
            pos = e > s ? e : s + 1
          end
        end
      end

      candidates = []

      if active_cats["PEM_PRIVATE_KEY"]
        pos = 0
        while (bm = PEM_BEGIN_RE.match(text, pos))
          b_start = bm.begin(0)
          b_end = bm.end(0)
          em = PEM_END_RE.match(text, b_end)
          match_end = em ? em.end(0) : text.length
          unless allow_set[text[b_start...match_end]]
            candidates << { category: "PEM_PRIVATE_KEY", secret: true, start: b_start, finish: match_end }
          end
          pos = match_end
        end
      end

      DETECTOR_RULES.each do |rule|
        cat = rule[:category]
        next unless active_cats[cat] || (cat == "PASSWORD" && active_cats["ENV_SECRET_ASSIGNMENT"])

        pos = 0
        while (m = rule[:re].match(text, pos))
          grp =
            if rule[:group] == :first_non_nil_from_2
              [2, 3, 4].find { |g| !m[g].nil? }
            else
              rule[:group]
            end
          if grp.nil? || m.begin(grp).nil?
            pos = m.begin(0) + 1
            next
          end

          v_start = m.begin(grp)
          v_end = m.end(grp)
          val = m[grp]

          if allow_set[val] || allow_set[m[0]]
            pos = m.end(0)
            next
          end

          if rule[:post] && pr["codeDiffImmunity"] && immune.any? { |sp| v_start < sp[1] && v_end > sp[0] }
            pos = m.begin(0) + 1
            next
          end

          if rule[:validate] && !rule[:validate].call(val, m, text)
            pos = m.begin(0) + 1
            next
          end

          candidates << { category: cat, secret: rule[:secret], start: v_start, finish: v_end, drain: rule[:drain] }
          pos = v_end > m.begin(0) ? v_end : m.begin(0) + 1
        end
      end

      if active_cats["CUSTOM_DENYLIST"]
        (pr["denylist"] || []).each do |term|
          next if term.nil? || term.empty?

          is_prefix = term.end_with?("-", "_")
          pat = is_prefix ? "#{Regexp.escape(term)}[A-Za-z0-9_-]*" : Regexp.escape(term)
          re = Regexp.new(pat, Regexp::IGNORECASE)
          pos = 0
          while (m = re.match(text, pos))
            idx = m.begin(0)
            finish = m.end(0)
            matched_val = m[0]
            unless allow_set[matched_val] || allow_set[term]
              candidates << { category: "CUSTOM_DENYLIST", secret: true, prefix: is_prefix, start: idx, finish: finish }
            end
            pos = finish > idx ? finish : idx + 1
          end
        end
      end

      return [[], immune] if candidates.empty?

      # Keep the sign-in label and the longer end of the two matches.
      tokens = {}
      candidates.each { |m| tokens[m[:start]] = m if m[:category] == "JWT_BEARER" }
      candidates.delete_if do |m|
        token = tokens[m[:start]]
        next false unless token && %w[API_KEY ENV_SECRET_ASSIGNMENT].include?(m[:category])

        token[:finish] = [token[:finish], m[:finish]].max
        token[:drain] = m[:drain] if m[:drain]
        true
      end

      sorted = candidates.sort do |a, b|
        if a[:secret] != b[:secret]
          a[:secret] ? -1 : 1
        else
          len_cmp = (b[:finish] - b[:start]) <=> (a[:finish] - a[:start])
          len_cmp.nonzero? || (a[:start] <=> b[:start])
        end
      end

      kept = []
      sorted.each do |cand|
        overlaps = kept.any? { |k| cand[:start] < k[:finish] && cand[:finish] > k[:start] }
        kept << cand unless overlaps
      end
      kept.sort_by! { |m| m[:start] }
      [kept, immune]
    end

    def format_tag(match, raw_val, style, counts)
      cat = match[:category]
      case style
      when "category-tag"
        "[#{cat}]"
      when "indexed-placeholder"
        next_idx = 1
        if counts
          counts[cat] += 1
          next_idx = counts[cat]
        end
        "[#{cat}_#{next_idx}]"
      when "mask"
        return "[#{cat}_REDACTED]" if match[:secret]

        "#{raw_val[0, 3]}***"
      when "hash"
        return "[#{cat}_REDACTED]" if match[:secret] && cat != "CUSTOM_DENYLIST" # a short hash of a password can be guessed back

        "[#{cat}_#{fnv1a_hex(raw_val)}]"
      else
        match[:secret] ? "[#{cat}_REDACTED]" : "[#{cat}]"
      end
    end

    def fnv1a_hex(str)
      h = 0x811c9dc5
      str.encode("UTF-16LE").unpack("v*").each do |unit|
        h = ((h ^ unit) * 0x01000193) & 0xffffffff
      end
      format("%08x", h)
    end

    def expand_categories(pr)
      list = []
      if pr["categories"]
        pr["categories"].each { |c| list << c unless list.include?(c) }
        list << "PASSWORD" if list.include?("ENV_SECRET_ASSIGNMENT") && !list.include?("PASSWORD")
      else
        (pr["presets"] || []).each do |preset|
          group = case preset
                  when "secrets" then SECRET_CATEGORIES
                  when "financial" then FINANCIAL_CATEGORIES
                  when "clinical" then CLINICAL_CATEGORIES
                  when "pii" then PERSONAL_CATEGORIES
                  else []
                  end
          group.each { |c| list << c unless list.include?(c) }
        end
      end
      list << "CUSTOM_DENYLIST" if !(pr["denylist"] || []).empty? && !list.include?("CUSTOM_DENYLIST")
      list
    end

    def normalize_posix_path(file_path)
      raw = file_path.tr("\\", "/")
      is_abs = raw.start_with?("/")
      stack = []
      raw.split("/").each do |seg|
        next if seg.empty? || seg == "."

        if seg == ".."
          if !stack.empty? && stack.last != ".."
            stack.pop
          elsif !is_abs
            stack << ".."
          end
        else
          stack << seg
        end
      end
      stack.join("/")
    end

    # A pattern reads as in .gitignore: a name alone counts in every folder, a slash in front or inside ties it to the top, and one at
    # the end means the folder with everything in it. A single name at the top keeps its slash in front, so that reading the result
    # again changes nothing.
    def normalize_deny_pattern(pattern)
      norm = pattern.tr("\\", "/").sub(%r{\A(?:\./)+}, "/")
      folder = norm.length > 1 && norm.end_with?("/")
      norm = "**/" + norm if !norm.empty? && !(folder ? norm[0...-1] : norm).include?("/")
      norm += "**" if folder
      folder ? norm.sub(%r{\A/+}, "") : norm
    end

    def unique_paths(patterns)
      # Bare names already have **/ in the normalized list.
      patterns.uniq { |pat| pat.delete_prefix("/").tr("A-Z", "a-z") }
    end

    def matches_name?(pattern, name)
      # Only the most recent star needs to grow on a mismatch.
      chars = name.chars
      i = j = resume = 0
      star = nil
      while j < chars.length
        if pattern[i] == "*"
          star = i
          resume = j
          i += 1
        elsif pattern[i] == "?" || pattern[i] == chars[j]
          i += 1
          j += 1
        elsif star
          resume += 1
          i = star + 1
          j = resume
        else
          return false
        end
      end
      pattern.drop(i).all? { |ch| ch == "*" }
    end

    def matches_path?(pattern, names, ending)
      # Each row says which path prefixes match the pattern so far.
      parts = pattern.delete_prefix("/").split("/")
      row = [true] + Array.new(names.length, false)
      parts.each_with_index do |part, index|
        if part == "**"
          # A folder rule needs at least one name below the folder.
          return row[0...-1].any? if index == parts.length - 1

          1.upto(names.length) { |j| row[j] ||= row[j - 1] }
        else
          chars = part.chars
          bytes = nil
          names.length.downto(1) do |j|
            name = names[j - 1]
            units = name.encoding == Encoding::BINARY ? (bytes ||= part.b.chars) : chars
            row[j] = row[j - 1] && matches_name?(units, name)
          end
          row[0] = false
        end
      end
      # A matching ancestor closes the file regardless of its ending.
      row[1...-1].any? || (row.last && (!ending || pattern.end_with?(ending)))
    end

    def union_preserve(a, b)
      out = []
      (Array(a) + Array(b)).each { |x| out << x unless out.include?(x) }
      out
    end

    def apply_boundary_action(boundaries, key, action, line_no)
      case key
      when "input"
        raise ParseError.new("Invalid boundaries.input action '#{action}'", line_no) unless TEXT_RANK.key?(action)

        boundaries["input"] = action
      when "tool_call"
        raise ParseError.new("Invalid boundaries.tool_call action '#{action}'", line_no) unless TOOL_CALL_RANK.key?(action)

        boundaries["toolCall"] = action
      when "tool_output"
        raise ParseError.new("Invalid boundaries.tool_output action '#{action}'", line_no) unless TEXT_RANK.key?(action)

        boundaries["toolOutput"] = action
      when "stream_output"
        raise ParseError.new("Invalid boundaries.stream_output action '#{action}'", line_no) unless TEXT_RANK.key?(action)

        boundaries["streamOutput"] = action
      when "memory_write"
        raise ParseError.new("Invalid boundaries.memory_write action '#{action}'", line_no) unless MEMORY_WRITE_RANK.key?(action)

        boundaries["memoryWrite"] = action == "verify_and_redact" ? "redact" : action
      end
    end

    def policy_lines(markdown, root: false)
      text = markdown.dup.force_encoding(Encoding::UTF_8)
      unless text.valid_encoding?
        if root
          lines = text.scrub("\0").delete_prefix("\uFEFF").gsub("\r\n", "\n").split("\n", -1)
          header_settings(lines, require_version: false) if lines.first == "---"
        end
        text.each_line.with_index(1) do |line, number|
          raise ParseError.new("Save the file as UTF-8", number) unless line.valid_encoding?
        end
      end
      text.delete_prefix("\uFEFF").gsub("\r\n", "\n").split("\n", -1)
    end

    # Find the version before judging other keys. A denylist may precede its limit.
    def header_settings(lines, require_version: true)
      close_idx = lines.length
      spec = nil
      found = redaction = false
      limit = nil
      lines.each_with_index do |raw, i|
        next if i.zero?
        if raw == "---"
          close_idx = i
          break
        end
        next if raw.match?(/\A *(?:#|\z)/)

        if !raw.start_with?(" ")
          redaction = raw.match?(/\A(["']?)(?:pii_)?redaction\1 *: *(?: #.*)?\z/)
          match = /\A(["']?)guards_spec\1 *:(?= |\z)/.match(raw)
          next unless match

          found = true
          value = strip_inline_comment(match.post_match)
          next if value.empty? || value.match?(/[\p{Cc}\p{Z}&&[^ ]]/)

          begin
            spec = parse_yaml_string(value, i + 1)
          rescue ParseError
            next # Report malformed quotes in file order.
          end
          unless %w[1.0 1.1].include?(spec)
            raise ParseError.new("this file is written for #{spec}, and this program reads 1.0 and 1.1. Update the program", i + 1)
          end
        elsif redaction && !limit
          match = /\A  (["']?)max_token_chars\1 *: +0*([0-9]{1,5}) *(?: #.*)?\z/.match(raw)
          limit = match[2].to_i if match && match[2].to_i.between?(64, 16_384)
        end
      end
      raise ParseError.new('Add guards_spec: "1.0"', 1) if require_version && !found

      [close_idx, limit || 2048, spec]
    end

    def action_decision(raw, line_no)
      value = parse_yaml_string(raw, line_no)
      raise ParseError.new("Choose ask or deny for the action", line_no) unless %w[ask deny].include?(value)

      value
    end

    def finish_action(policy, name, line_no)
      rule = policy["actions"][name]
      raise ParseError.new("Give #{name} a decision of ask or deny", line_no) unless rule["decision"]

      %w[commands tools].each { |key| (rule[key] ||= []).uniq! }
      if !BUILTIN_ACTIONS.include?(name) && rule["commands"].empty? && rule["tools"].empty?
        raise ParseError.new("Give #{name} a pattern in commands or tools", line_no)
      end
    end

    def validate_list_element(key, value, line_no, limit)
      if key == "denylist" && value.length > limit
        raise ParseError.new("denylist entry exceeds max_token_chars (#{limit})", line_no)
      end
      raise ParseError.new("Unknown preset '#{value}'", line_no) if key == "presets" && !VALID_PRESETS.include?(value)
      raise ParseError.new("Unknown category '#{value}'", line_no) if key == "categories" && !ALL_CATEGORIES.include?(value)
    end

    # Only the two lists use the root file's syntax. Skip other sections by indentation.
    def subfolder_paths(markdown)
      lines = policy_lines(markdown)
      return [[], false] unless lines.first == "---"

      lists = {}
      legacy = extra = false
      active = nil
      lines.each_with_index do |raw, index|
        next if index.zero?

        line = index + 1
        raise ParseError.new("Use LF or CR LF for line endings", line) if raw.include?("\r")
        text = raw.sub(/\A +/, "")
        next if text.empty? || text.start_with?("#")

        indent = raw.length - text.length
        if active
          level, start, block = active
          if indent > level || text == "-" || text.start_with?("- ")
            item = strip_inline_comment(text, line)
            unless block && indent == level + 2 && item.start_with?("- ")
              raise ParseError.new("Indent each deny_paths entry two spaces and use -", line)
            end
            lists[level] << parse_list_string(trim_spaces(item[2..]), line, "deny_paths")
            next
          end
          raise ParseError.new("Give deny_paths a list or []", start) if block && lists[level].empty?

          active = nil
        end
        return [lists.fetch(0, []) + lists.fetch(2, []), extra] if raw == "---"

        legacy = false if indent.zero?
        next unless indent.zero? || (legacy && indent == 2)

        match = /\A(["']?)(deny_paths|pii_redaction|guards_spec|\$schema)\1 *:/.match(text)
        if !match && text.match?(/\A[\p{Cc}\p{Z}]*(["']?)deny_paths\1[\p{Cc}\p{Z}]*:/)
          raise ParseError.new("Use only spaces around deny_paths", line)
        end
        key = match && match[2]
        if indent.zero? && key == "pii_redaction"
          legacy = strip_inline_comment(match.post_match).empty?
          extra ||= !legacy
        elsif key == "deny_paths"
          if !match.post_match.empty? && !match.post_match.start_with?(" ")
            if find_key_colon(text)
              extra = true
              next
            end
            raise ParseError.new("Use a space after deny_paths:", line)
          end
          if lists.key?(indent)
            raise ParseError.new("Write deny_paths once at this level using spaces", line)
          end
          value = strip_inline_comment(match.post_match, line)
          lists[indent] = value.empty? ? [] : parse_inline_list(value, line, key)
          active = [indent, line, value.empty?]
        elsif !indent.zero? || !%w[guards_spec $schema].include?(key)
          extra = true
        end
      end
      raise ParseError.new("Unclosed YAML frontmatter delimiter '---'", lines.length)
    end

    def count_leading_spaces(line, line_no)
      count = 0
      line.each_char do |ch|
        if ch == " "
          count += 1
        elsif ch == "\t"
          raise ParseError.new("Tabs are not permitted in YAML frontmatter indentation", line_no)
        else
          break
        end
      end
      count
    end

    def trim_spaces(text)
      first = text.index(/[^ ]/)
      first ? text[first..text.rindex(/[^ ]/)] : ""
    end

    def strip_inline_comment(raw, line = nil)
      quote = nil
      escaped = false
      previous = nil
      finish = nil
      start = true
      flow = after_colon = false
      raw.each_char.with_index do |ch, i|
        if line && (ch == "\r" || (!quote && ch != " " && ch.match?(/[\p{Cc}\p{Z}]/)))
          raise ParseError.new("Use only spaces outside quotes and LF or CR LF for line endings", line)
        end
        next if finish

        if escaped
          escaped = false
        elsif quote
          escaped = true if quote == '"' && ch == "\\"
          if ch == quote
            if ch == "'" && raw[i + 1] == "'"
              escaped = true
            else
              quote = nil
            end
          end
        elsif start && (ch == "'" || ch == '"')
          quote = ch
          start = false
        elsif ch == "#" && (i.zero? || previous == " ")
          finish = i
        elsif start && ch == "["
          flow = true
        elsif flow && ch == ","
          start = true
        elsif !flow && !after_colon && ch == ":" && raw[i + 1] == " "
          after_colon = start = true
        elsif ch != " "
          start = start && ch == "-" && raw[i + 1] == " "
        end
        previous = ch
      end
      trim_spaces(finish ? raw[0...finish] : raw)
    end

    def find_key_colon(line)
      in_single = false
      in_double = false
      i = 0
      while i < line.length
        c = line[i]
        if in_single
          if c == "'"
            if i + 1 < line.length && line[i + 1] == "'"
              i += 1
            else
              in_single = false
            end
          end
        elsif in_double
          if c == "\\"
            i += 1
          elsif c == '"'
            in_double = false
          end
        elsif i.zero? && c == "'"
          in_single = true
        elsif i.zero? && c == '"'
          in_double = true
        elsif c == ":" && (i + 1 == line.length || line[i + 1] == " ")
          return i
        end
        i += 1
      end
      nil
    end

    def unquote_key_if_needed(raw_key, line_no)
      raw_key.start_with?('"', "'") ? parse_yaml_string(raw_key, line_no) : raw_key
    end

    def parse_yaml_bool(raw, key, line_no)
      raw = raw.tr("A-Z", "a-z")
      return true if raw == "true"
      return false if raw == "false"

      raise ParseError.new("Expected boolean for '#{key}', got '#{raw}'", line_no)
    end

    def parse_yaml_int(raw, key, line_no)
      raise ParseError.new("Expected positive integer for '#{key}', got '#{raw}'", line_no) unless /\A[0-9]+\z/.match?(raw)

      raw.to_i
    end

    def parse_yaml_string(raw, line_no, allow_star: false)
      raise ParseError.new("Write a text value after the key", line_no) if raw.empty?
      if raw.start_with?("[", "{", "&", "|", ">", "@", "%", "`") || (!allow_star && raw.start_with?("*"))
        raise ParseError.new("Put quotes around this text", line_no)
      end

      if raw.start_with?('"')
        raise ParseError.new("Unterminated double-quoted string", line_no) if raw.length < 2 || !raw.end_with?('"')

        out = +""
        i = 1
        limit = raw.length - 1
        while i < limit
          c = raw[i]
          raise ParseError.new("Separate quoted entries with a comma", line_no) if c == '"'
          if c == "\\"
            raise ParseError.new("Invalid trailing backslash", line_no) if i + 1 >= limit

            i += 1
            esc = raw[i]
            out << "\\" unless esc == '"' || esc == "\\"
            out << esc
          else
            out << c
          end
          i += 1
        end
        return out
      end

      if raw.start_with?("'")
        raise ParseError.new("Unterminated single-quoted string", line_no) if raw.length < 2 || !raw.end_with?("'")

        raise ParseError.new("Double a quote inside single quotes", line_no) if raw[1...-1].gsub("''", "").include?("'")
        return raw[1...-1].gsub("''", "'")
      end

      raw
    end

    def parse_list_string(raw, line_no, key)
      if !raw.start_with?("'", '"') && raw.match?(/[\p{Cc}\p{Z}&&[^ ]]/)
        raise ParseError.new("Use only spaces outside quotes", line_no)
      end
      if raw.empty? || raw == "-" || raw == "?" || raw.start_with?("- ", "? ")
        raise ParseError.new("Remove empty entries and put quotes around special text", line_no)
      end

      if /\A(?:true|false|null|~|[+-]?(?:(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[+-]?[0-9]+)?|\.inf)|\.nan)\z|\A[^"'].*:(?: |\z)/.match?(raw.tr("A-Z", "a-z")) ||
         /\A(?:0x[0-9a-fA-F]+|0o[0-7]+)\z/.match?(raw)
        raise ParseError.new("Put quotes around each text entry", line_no)
      end
      value = parse_yaml_string(raw, line_no, allow_star: key == "deny_paths")
      raise ParseError.new("Remove the empty entry or write [] for an empty list", line_no) if value.match?(/\A *\z/)
      raise ParseError.new("Put quotes around text starting with !", line_no) if key != "deny_paths" && raw.start_with?("!")
      if (key == "commands" || key == "tools") && value.match?(/\A[ *]*\z/)
        raise ParseError.new("Give the pattern more than stars and spaces", line_no)
      end
      return value unless key == "deny_paths"

      validate_pattern(value, line_no)
      normalize_deny_pattern(value)
    end

    def validate_pattern(value, line_no)
      if !value.is_a?(String) || value.match?(/\A *\z/)
        raise ParseError.new("Write a non-empty pattern", line_no)
      end
      raise ParseError.new("Remove ! and list only files to close", line_no) if value.start_with?("!")
      raise ParseError.new("Write separate entries instead of braces", line_no) if value.match?(/[{}]/)
      raise ParseError.new("Use / between folders", line_no) if value.include?("\\")
      if value == "/" || value == "./" || value.include?("//")
        raise ParseError.new("Write a name between slashes and after a leading slash", line_no)
      end
      value.delete_prefix("./").split("/").each do |part|
        raise ParseError.new("Remove . and .. except for an initial ./", line_no) if %w[. ..].include?(part)
        if part.include?("**") && part != "**"
          raise ParseError.new("Use * within a name and ** as a whole path part", line_no)
        end
      end
    end

    def parse_inline_list(raw, line_no, key = nil)
      raise ParseError.new("Expected YAML inline list '[...]', got '#{raw}'", line_no) if raw.length < 2 || !raw.start_with?("[") || !raw.end_with?("]")

      inner = trim_spaces(raw[1...-1])
      return [] if inner.empty?

      result = []
      token_start = 0
      in_single = false
      in_double = false
      i = 0
      while i <= inner.length
        if i == inner.length
          raise ParseError.new("Unterminated quote inside inline list", line_no) if in_single || in_double

          part = trim_spaces(inner[token_start...i])
          result << parse_list_string(part, line_no, key)
          break
        end

        c = inner[i]
        if in_single
          if c == "'"
            if i + 1 < inner.length && inner[i + 1] == "'"
              i += 1
            else
              in_single = false
            end
          end
        elsif in_double
          if c == "\\"
            i += 1
          elsif c == '"'
            in_double = false
          end
        elsif i == token_start && c == " "
          token_start += 1
        elsif i == token_start && c == "'"
          in_single = true
        elsif i == token_start && c == '"'
          in_double = true
        elsif c == ","
          part = trim_spaces(inner[token_start...i])
          raise ParseError.new("Empty element in inline list", line_no) if part.empty?

          result << parse_list_string(part, line_no, key)
          token_start = i + 1
        end
        i += 1
      end
      result
    end
  end

  # Zero-dependency Ruby CLI and stdio MCP server for GUARDS.md 1.0.
  module CLI
    SKIP_DIRS = %w[.git node_modules dist build .next coverage .turbo .cache __pycache__ .venv venv vendor].freeze

    class << self
      def run(argv, stdout: $stdout, stderr: $stderr, stdin: $stdin)
        args = Array(argv).map(&:to_s)
        if args.empty? || %w[-h --help help].include?(args[0])
          print_help(stdout)
          return 0
        end

        cmd = args[0]
        rest = args[1..] || []
        case cmd
        when "--version", "-v", "version"
          stdout.puts(GuardsMd::VERSION)
          0
        when "init"
          cmd_init(rest, stdout, stderr)
        when "check"
          cmd_check(rest, stdout, stderr)
        when "pipe", "redact", "stream-redact"
          cmd_pipe(rest, stdin, stdout, stderr)
        when "convert-guardrails"
          cmd_convert_guardrails(rest, stdout, stderr)
        when "verify-conformance"
          cmd_verify_conformance(rest, stdout, stderr)
        when "mcp-server"
          cmd_mcp_server(rest, stdin, stdout, stderr)
        else
          stderr.puts("Unknown subcommand #{cmd.inspect}")
          1
        end
      end

      private

      def print_help(out)
        out.puts("guards-md v#{GuardsMd::VERSION} (Ruby zero-dependency CLI for GUARDS.md 1.0)")
        out.puts
        out.puts("Usage:")
        out.puts("  guards-md init [dir] [--dir <path>] [--link-agents-md] [--no-link-agents-md] [--force] [--dry-run]")
        out.puts("  guards-md check [dir] [--dir <path>] [--json]")
        out.puts("  guards-md verify-conformance [--fixtures <path>]")
        out.puts("  guards-md convert-guardrails <source> [--out <dest>] [--dry-run] [--force]")
        out.puts("  guards-md pipe [--dir <path>]")
        out.puts("  guards-md redact [--dir <path>]")
        out.puts("  guards-md mcp-server [--dir <path>]")
        out.puts("  guards-md --version")
      end

      # Writes a new GUARDS.md. The bytes of the old one are kept beside it, and the name of that copy is returned.
      def replace_policy(guards_path, text)
        old = File.binread(guards_path)
        return nil if old.gsub("\r\n".b, "\n".b) == text.b

        n = 1
        begin
          copy = guards_path + (n == 1 ? ".bak" : ".bak-#{n}")
          File.open(copy, File::WRONLY | File::CREAT | File::EXCL | File::BINARY) { |f| f.write(old) }
        rescue Errno::EEXIST
          n += 1
          retry
        end
        File.write(guards_path, text)
        copy
      end

      def cmd_init(args, stdout, stderr)
        target_dir = Dir.pwd
        force = false
        dry_run = false
        link_agents = false
        no_link_agents = false

        i = 0
        while i < args.length
          a = args[i]
          if a == "--dir" && i + 1 < args.length
            target_dir = File.expand_path(args[i + 1])
            i += 1
          elsif a.start_with?("--dir=")
            target_dir = File.expand_path(a.sub("--dir=", ""))
          elsif a == "--force"
            force = true
          elsif a == "--dry-run"
            dry_run = true
          elsif a == "--link-agents-md"
            link_agents = true
          elsif a == "--no-link-agents-md"
            no_link_agents = true
          elsif !a.start_with?("-")
            target_dir = File.expand_path(a)
          else
            stderr.puts("Unknown option #{a.inspect} for init")
            return 1
          end
          i += 1
        end

        guards_path = File.join(target_dir, "GUARDS.md")
        there = File.exist?(guards_path) || File.symlink?(guards_path)
        if there && !force
          stderr.puts("GUARDS.md already exists at #{guards_path} (--force writes it new, and keeps the old one beside it)")
          return 1
        end
        if there && !File.file?(guards_path)
          stderr.puts("#{guards_path} is not a file. Move it away and run this again")
          return 1
        end
        if there && !File.realpath(guards_path).start_with?(File.join(File.realpath(target_dir), ""))
          stderr.puts("#{guards_path} is a link that leads out of this folder, so it is left as it is")
          return 1
        end

        if dry_run
          stdout.puts(GuardsMd::CANONICAL_GUARDS_MD)
          return 0
        end

        Dir.mkdir(target_dir) unless Dir.exist?(target_dir)
        if there
          copy = replace_policy(guards_path, GuardsMd::CANONICAL_GUARDS_MD)
        else
          File.write(guards_path, GuardsMd::CANONICAL_GUARDS_MD)
        end

        agents_path = File.join(target_dir, "AGENTS.md")
        if !no_link_agents && (link_agents || File.exist?(agents_path))
          if File.exist?(agents_path)
            cur = File.read(agents_path)
            unless cur.include?("<!-- guards-md:start -->")
              File.write(agents_path, "#{GuardsMd::AGENTS_MD_LINK_BLOCK}\n#{cur}")
            end
          else
            File.write(agents_path, "# Repository Instructions\n\n#{GuardsMd::AGENTS_MD_LINK_BLOCK}")
          end
        end

        stdout.puts("Initialized #{guards_path}")
        stdout.puts("The old GUARDS.md is kept as #{copy}") if copy
        0
      end

      def validate_tree(target_dir)
        root = File.expand_path(target_dir)
        files = discover_guards_files(root)
        if files.empty?
          return {
            "ok" => false,
            "rootDir" => root,
            "filesChecked" => 0,
            "errors" => ["No GUARDS.md found"],
            "notices" => [],
            "policies" => []
          }
        end

        parsed_by_dir = { root => GuardsMd.default_policy }
        errors = []
        notices = []
        summaries = []

        files.each do |fpath|
          rel = Pathname.new(fpath).relative_path_from(Pathname.new(root)).to_s
          begin
            markdown = File.binread(fpath)
            cur_dir = File.dirname(fpath)
            if cur_dir == root
              effective = GuardsMd.parse_policy(markdown)
            else
              parent_dir = File.dirname(cur_dir)
              parent_dir = File.dirname(parent_dir) until parsed_by_dir.key?(parent_dir)
              effective = GuardsMd.merge_policies(parsed_by_dir[parent_dir], markdown, File.dirname(rel)) do |notice|
                notices << notice
              end
            end
            parsed_by_dir[cur_dir] = effective
            summaries << {
              "file" => rel,
              "mode" => effective["mode"],
              "boundaries" => effective["boundaries"],
              "denyPathsCount" => effective["piiRedaction"]["denyPaths"].length,
              "vaultEnabled" => effective["piiRedaction"]["vaultEnabled"]
            }
          rescue GuardsMd::ParseError => e
            errors << e.message
          rescue StandardError => e
            errors << "#{rel}: #{e.message}"
          end
        end

        {
          "ok" => errors.empty?,
          "rootDir" => root,
          "filesChecked" => files.length,
          "errors" => errors,
          "notices" => notices,
          "policies" => summaries
        }
      end

      def discover_guards_files(root)
        found = []
        return found unless Dir.exist?(root)

        walk = lambda do |dir|
          Dir.children(dir).sort.each do |entry|
            full = File.join(dir, entry)
            if File.directory?(full)
              next if File.symlink?(full) || SKIP_DIRS.include?(entry)

              walk.call(full)
            elsif entry == "GUARDS.md"
              found << full
            end
          end
        end
        walk.call(root)
        found.sort_by { |f| [f.count("/"), f] }
      end

      def cmd_check(args, stdout, stderr)
        target_dir = Dir.pwd
        json_out = false
        i = 0
        while i < args.length
          a = args[i]
          if a == "--json"
            json_out = true
          elsif a == "--dir" && i + 1 < args.length
            target_dir = File.expand_path(args[i + 1])
            i += 1
          elsif a.start_with?("--dir=")
            target_dir = File.expand_path(a.sub("--dir=", ""))
          elsif !a.start_with?("-")
            target_dir = File.expand_path(a)
          else
            stderr.puts("Unknown option #{a.inspect} for check")
            return 1
          end
          i += 1
        end

        res = validate_tree(target_dir)
        stdout.puts(res["notices"]) unless json_out
        if json_out
          stdout.puts(JSON.pretty_generate(res))
        elsif res["ok"]
          stdout.puts("PASS: Verified #{res['filesChecked']} GUARDS.md file(s) under #{res['rootDir']}")
        else
          stderr.puts("FAIL: #{res['errors'].length} error(s) in GUARDS.md files under #{res['rootDir']}")
          res["errors"].each { |err| stderr.puts("  - #{err}") }
        end
        res["ok"] ? 0 : 1
      end

      def load_repo_policy(dir, path = nil)
        root = File.expand_path(dir)
        file = File.join(root, "GUARDS.md")
        policy = if File.exist?(file) || File.symlink?(file)
                   GuardsMd.parse_policy(File.binread(file))
                 else
                   GuardsMd.default_policy
                 end
        return policy unless path

        relative = Pathname.new(File.expand_path(path, root)).relative_path_from(Pathname.new(root))
        return policy if relative.each_filename.first == ".."

        folder = Pathname.new(".")
        relative.dirname.each_filename do |name|
          next if name == "."

          folder = folder.join(name)
          file = File.join(root, folder.to_s, "GUARDS.md")
          next unless File.exist?(file) || File.symlink?(file)

          policy = GuardsMd.merge_policies(policy, File.binread(file), folder.to_s)
        end
        policy
      end

      def cmd_pipe(args, stdin, stdout, stderr)
        target_dir = Dir.pwd
        i = 0
        while i < args.length
          a = args[i]
          if a == "--dir" && i + 1 < args.length
            target_dir = File.expand_path(args[i + 1])
            i += 1
          elsif a.start_with?("--dir=")
            target_dir = File.expand_path(a.sub("--dir=", ""))
          else
            stderr.puts("Unknown option #{a.inspect} for pipe")
            return 1
          end
          i += 1
        end

        begin
          policy = load_repo_policy(target_dir)
        rescue GuardsMd::ParseError => e
          stderr.puts("Malformed GUARDS.md: #{e.message}")
          return 2
        end

        chunks = Enumerator.new do |y|
          while (buf = stdin.read(4096))
            y << buf
          end
        end
        GuardsMd.guard_stream(chunks, policy: policy) do |piece|
          stdout.write(piece)
        end
        stdout.flush
        0
      end

      def cmd_mcp_server(args, stdin, stdout, stderr)
        target_dir = Dir.pwd
        i = 0
        while i < args.length
          a = args[i]
          if a == "--dir" && i + 1 < args.length
            target_dir = File.expand_path(args[i + 1])
            i += 1
          elsif a.start_with?("--dir=")
            target_dir = File.expand_path(a.sub("--dir=", ""))
          else
            stderr.puts("Unknown option #{a.inspect} for mcp-server")
            return 1
          end
          i += 1
        end

        tools = [
          {
            "name" => "guards_validate",
            "description" => "Validate GUARDS.md 1.0 YAML frontmatter or monotonic directory policy inheritance.",
            "inputSchema" => {
              "type" => "object",
              "properties" => { "markdown" => { "type" => "string" } },
              "additionalProperties" => false
            }
          },
          {
            "name" => "guards_redact",
            "description" => "Redact secrets and structured PII from text using the active GUARDS.md policy.",
            "inputSchema" => {
              "type" => "object",
              "properties" => {
                "text" => { "type" => "string" },
                "markdown" => { "type" => "string", "description" => "Only deny_paths is read. Text settings come from the project." }
              },
              "required" => ["text"],
              "additionalProperties" => false
            }
          },
          {
            "name" => "guards_check_path",
            "description" => "Check whether a path is allowed or blocked by GUARDS.md deny_paths and self-protection.",
            "inputSchema" => {
              "type" => "object",
              "properties" => {
                "path" => { "type" => "string" },
                "markdown" => { "type" => "string", "description" => "Adds only deny_paths for this call." },
                "write" => { "type" => "boolean" }
              },
              "required" => ["path"],
              "additionalProperties" => false
            }
          }
        ]

        stdin.each_line do |raw_line|
          line = raw_line.strip
          next if line.empty?

          begin
            msg = JSON.parse(line)
          rescue JSON::ParserError
            stdout.puts(JSON.generate("jsonrpc" => "2.0", "id" => nil, "error" => { "code" => -32_700, "message" => "Parse error" }))
            stdout.flush
            next
          end

          next unless msg.is_a?(Hash)

          method = msg["method"].to_s
          next if method.start_with?("notifications/") || !msg.key?("id")

          id = msg["id"]
          case method
          when "initialize"
            req_ver = msg.dig("params", "protocolVersion")
            proto = req_ver.is_a?(String) && !req_ver.empty? ? req_ver : "2024-11-05"
            res = {
              "protocolVersion" => proto,
              "capabilities" => { "tools" => { "listChanged" => false } },
              "serverInfo" => { "name" => "mcp-guards", "version" => GuardsMd::VERSION }
            }
            stdout.puts(JSON.generate("jsonrpc" => "2.0", "id" => id, "result" => res))
          when "ping"
            stdout.puts(JSON.generate("jsonrpc" => "2.0", "id" => id, "result" => {}))
          when "tools/list"
            stdout.puts(JSON.generate("jsonrpc" => "2.0", "id" => id, "result" => { "tools" => tools }))
          when "tools/call"
            handle_mcp_tool_call(target_dir, id, msg["params"] || {}, stdout)
          else
            stdout.puts(JSON.generate("jsonrpc" => "2.0", "id" => id, "error" => { "code" => -32_601, "message" => "Method not found" }))
          end
          stdout.flush
        end
        0
      end

      def handle_mcp_tool_call(dir, id, params, stdout)
        name = params["name"].to_s
        targs = params["arguments"].is_a?(Hash) ? params["arguments"] : {}

        case name
        when "guards_validate"
          if targs.key?("markdown") && !targs["markdown"].nil?
            begin
              pol = GuardsMd.parse_policy(targs["markdown"].to_s)
              out = { "ok" => true, "valid" => true, "policy" => pol }
              reply_tool(stdout, id, out, false)
            rescue StandardError => e
              out = { "ok" => false, "valid" => false, "error" => e.message }
              reply_tool(stdout, id, out, true)
            end
          else
            tree = validate_tree(dir)
            out = tree.merge("valid" => tree["ok"])
            reply_tool(stdout, id, out, !tree["ok"])
          end
        when "guards_redact"
          unless targs.key?("text")
            stdout.puts(JSON.generate("jsonrpc" => "2.0", "id" => id, "error" => { "code" => -32_602, "message" => "Missing text" }))
            return
          end
          begin
            pol = load_repo_policy(dir)
            if targs["markdown"].is_a?(String) && !targs["markdown"].empty?
              pol = GuardsMd.merge_request_policy(pol, targs["markdown"])
            end
            redacted = GuardsMd.redact_one_pass(targs["text"].to_s, policy: pol)
            reply_tool(stdout, id, { "redactedText" => redacted }, false)
          rescue StandardError => e
            reply_tool(stdout, id, { "error" => e.message }, true)
          end
        when "guards_check_path"
          unless targs.key?("path")
            stdout.puts(JSON.generate("jsonrpc" => "2.0", "id" => id, "error" => { "code" => -32_602, "message" => "Missing path" }))
            return
          end
          begin
            raw_path = targs["path"].to_s
            absolute = File.expand_path(raw_path.tr("\\", "/"), dir)
            relative = Pathname.new(absolute).relative_path_from(Pathname.new(File.expand_path(dir))).to_s
            pol = load_repo_policy(dir, absolute)
            if targs["markdown"].is_a?(String) && !targs["markdown"].empty?
              pol = GuardsMd.merge_request_policy(pol, targs["markdown"])
            end
            candidates = [raw_path, relative].uniq
            self_blocked = targs["write"] == true && candidates.any? do |path|
              GuardsMd.match_deny_path?(path, GuardsMd::SELF_PROTECTED_PATTERNS)
            end
            deny_blocked = candidates.any? { |path| GuardsMd.match_deny_path?(path, pol["piiRedaction"]["denyPaths"]) }
            denied = self_blocked || deny_blocked
            reason = self_blocked ? "GUARDS_SELF_PROTECTED_PATH" : (deny_blocked ? "GUARDS_DENY_PATH" : nil)
            reply_tool(stdout, id, { "allowed" => !denied, "denied" => denied, "path" => raw_path, "reason" => reason }, false)
          rescue StandardError => e
            reply_tool(stdout, id, { "error" => e.message }, true)
          end
        else
          stdout.puts(JSON.generate("jsonrpc" => "2.0", "id" => id, "error" => { "code" => -32_602, "message" => "Unknown tool #{name}" }))
        end
      end

      def reply_tool(stdout, id, structured, is_error)
        res = {
          "content" => [{ "type" => "text", "text" => JSON.generate(structured) }],
          "structuredContent" => structured,
          "isError" => is_error
        }
        stdout.puts(JSON.generate("jsonrpc" => "2.0", "id" => id, "result" => res))
      end

      def resolve_default_fixtures_path
        bundled = File.expand_path("../fixtures.json", __dir__)
        return bundled if File.exist?(bundled)

        repo_rel = File.expand_path("../../../conformance/guards-md-v1/fixtures.json", __dir__)
        return repo_rel if File.exist?(repo_rel)

        File.expand_path("conformance/guards-md-v1/fixtures.json", Dir.pwd)
      end

      def assert_subset_error(actual, expected, label)
        if expected.is_a?(Hash)
          return "#{label}: expected Hash, got #{actual.class}" unless actual.is_a?(Hash)
          if label.end_with?(".actions") && actual.keys != expected.keys
            return "#{label}: expected names #{expected.keys.inspect}, got #{actual.keys.inspect}"
          end
          if label.end_with?(".vaultAllowTools", ".actions") && actual != expected
            return "#{label}: expected #{expected.inspect}, got #{actual.inspect}"
          end

          expected.each do |k, v|
            return "#{label}: missing key #{k}" unless actual.key?(k)

            err = assert_subset_error(actual[k], v, "#{label}.#{k}")
            return err if err
          end
          return nil
        end

        return "#{label}: expected #{expected.inspect}, got #{actual.inspect}" unless actual == expected

        nil
      end

      def split_chunks_n(text, size)
        out = []
        idx = 0
        while idx < text.length
          out << text[idx, size]
          idx += size
        end
        out
      end

      def cmd_convert_guardrails(args, stdout, stderr)
        source = nil
        out_path = nil
        force = false
        dry_run = false
        i = 0
        while i < args.length
          a = args[i]
          if a == "--out" && i + 1 < args.length
            out_path = File.expand_path(args[i + 1])
            i += 1
          elsif a.start_with?("--out=")
            out_path = File.expand_path(a.sub("--out=", ""))
          elsif a == "--force"
            force = true
          elsif a == "--dry-run"
            dry_run = true
          elsif !a.start_with?("-") && source.nil?
            source = File.expand_path(a)
          else
            stderr.puts("Unknown option #{a.inspect} for convert-guardrails")
            return 1
          end
          i += 1
        end

        if source.nil?
          stderr.puts("Usage: guards-md convert-guardrails <source> [--out <dest>] [--dry-run] [--force]")
          return 1
        end
        unless File.exist?(source)
          stderr.puts("Source file not found: #{source}")
          return 1
        end

        begin
          converted = GuardsMd.convert_guardrails(File.read(source, encoding: "UTF-8"))
        rescue StandardError => e
          stderr.puts("Conversion failed: #{e.message}")
          return 1
        end

        if dry_run
          stdout.write(converted)
          return 0
        end

        dest = out_path || File.join(File.dirname(source), "GUARDS.md")
        if File.exist?(dest) && !force
          stderr.puts("Refusing to overwrite existing #{dest} without --force")
          return 1
        end
        File.write(dest, converted)
        stdout.puts("Converted #{source} -> #{dest}")
        0
      end

      def cmd_verify_conformance(args, stdout, stderr)
        fixtures_path = resolve_default_fixtures_path
        i = 0
        while i < args.length
          a = args[i]
          if a == "--fixtures" && i + 1 < args.length
            fixtures_path = File.expand_path(args[i + 1])
            i += 1
          elsif a.start_with?("--fixtures=")
            fixtures_path = File.expand_path(a.sub("--fixtures=", ""))
          else
            stderr.puts("Unknown option #{a.inspect} for verify-conformance")
            return 1
          end
          i += 1
        end

        unless File.exist?(fixtures_path)
          stderr.puts("Fixtures file not found: #{fixtures_path}")
          return 1
        end

        begin
          fixtures = JSON.parse(File.read(fixtures_path, encoding: "UTF-8"))
        rescue StandardError => e
          stderr.puts("Malformed fixtures JSON: #{e.message}")
          return 1
        end

        required_sections = %w[
          parseValid parseInvalid mergeMonotonic
          denyPathCases streamingVectors convertGuardrailsCases
        ]
        unless fixtures.is_a?(Hash) && required_sections.all? { |k| fixtures[k].is_a?(Array) && !fixtures[k].empty? }
          stderr.puts("Incomplete conformance fixtures in #{fixtures_path}")
          return 1
        end

        failures = []
        total = 0

        fixtures["parseValid"].each do |c|
          id = c["id"].to_s
          begin
            parsed = GuardsMd.parse_policy(c["markdown"])
            err = assert_subset_error(parsed, c["expected"], id)
            if err
              failures << err
            else
              total += 1
            end
          rescue StandardError => e
            failures << "#{id}: unexpected parse error: #{e.message}"
          end
        end

        fixtures["parseInvalid"].each do |c|
          id = c["id"].to_s
          begin
            GuardsMd.parse_policy(c["markdown"])
            failures << "#{id}: expected GuardsMd::ParseError, but parsed without error"
          rescue GuardsMd::ParseError
            total += 1
          rescue StandardError => e
            failures << "#{id}: expected GuardsMd::ParseError, got #{e.class}: #{e.message}"
          end
        end

        fixtures["mergeMonotonic"].each do |c|
          id = c["id"].to_s
          begin
            parent = GuardsMd.parse_policy(c["parentMarkdown"])
            begin
              merged = GuardsMd.merge_policies(parent, c.fetch("childMarkdown"), c.fetch("childFolder"))
            rescue GuardsMd::ParseError
              raise unless c["expectedError"]

              total += 1
              next
            end
            if c["expectedError"]
              failures << "#{id}: expected a child policy error"
              next
            end
            err = nil
            if c["expected"].is_a?(Hash) && !c["expected"].empty?
              err = assert_subset_error(merged, c["expected"], id)
            end
            if err.nil? && c["expectedContainsCategories"].is_a?(Array) && !c["expectedContainsCategories"].empty?
              cats = Array(merged.dig("piiRedaction", "categories"))
              missing = c["expectedContainsCategories"].find { |cat| !cats.include?(cat) }
              err = "#{id}: missing category #{missing}" if missing
            end
            if err
              failures << err
            else
              total += 1
            end
          rescue StandardError => e
            failures << "#{id}: merge error: #{e.message}"
          end
        end

        fixtures["denyPathCases"].each do |c|
          path_val = c["path"].to_s
          actual = GuardsMd.match_deny_path?(path_val, c["patterns"])
          if actual == c["denied"]
            total += 1
          else
            failures << "denyPath #{path_val}: expected #{c['denied']}, got #{actual}"
          end
        end

        fixtures["streamingVectors"].each do |c|
          id = c["id"].to_s
          parts = Array(c["payloadParts"]).map(&:to_s)
          payload = parts.join
          expected = c["expected"].to_s
          one_pass = GuardsMd.redact_one_pass(payload)
          if one_pass != expected
            failures << "#{id} one-pass: expected #{expected.inspect}, got #{one_pass.inspect}"
            next
          end
          part_stream = GuardsMd.guard_stream(parts).to_a.join
          if part_stream != expected
            failures << "#{id} payloadParts: expected #{expected.inspect}, got #{part_stream.inspect}"
            next
          end
          char1_stream = GuardsMd.guard_stream(payload.chars).to_a.join
          if char1_stream != expected
            failures << "#{id} (1-char): expected #{expected.inspect}, got #{char1_stream.inspect}"
            next
          end
          char3_stream = GuardsMd.guard_stream(split_chunks_n(payload, 3)).to_a.join
          if char3_stream != expected
            failures << "#{id} (3-char): expected #{expected.inspect}, got #{char3_stream.inspect}"
            next
          end
          total += 1
        end

        fixtures["convertGuardrailsCases"].each do |c|
          id = c["id"].to_s
          begin
            conv = GuardsMd.convert_guardrails(c["sourceMarkdown"])
            parsed = GuardsMd.parse_policy(conv)
            if parsed["mode"] != c["expectedMode"] || !conv.include?(c["expectedBodyContains"].to_s)
              failures << "#{id}: convert mismatch (mode=#{parsed['mode']})"
              next
            end
            deny_list = Array(parsed.dig("piiRedaction", "denyPaths"))
            missing_dp = Array(c["expectedDenyPathsContain"]).find { |dp| !deny_list.include?(dp) }
            if missing_dp
              failures << "#{id}: missing deny_path #{missing_dp}"
            else
              total += 1
            end
          rescue StandardError => e
            failures << "#{id}: convert error: #{e.message}"
          end
        end

        if failures.any? || total.zero?
          stderr.puts("CONFORMANCE FAIL (#{failures.length} failure(s)):")
          failures.each { |f| stderr.puts("  - #{f}") }
          return 1
        end

        stdout.puts("CONFORMANCE PASS: #{total} checks verified against #{fixtures_path}")
        0
      end
    end
  end
end
