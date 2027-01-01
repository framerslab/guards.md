package md.guards;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Primary static API for parsing, merging, and enforcing {@code GUARDS.md} 1.0 and 1.1 policies
 * and redacting secrets and structured PII across Java, Scala, and Kotlin runtimes.
 */
public final class Guards {

    private Guards() {}

    /** Built-in Tier-0 secret detector category identifiers. */
    public static final List<String> SECRET_CATEGORIES =
            List.of(
                    "PEM_PRIVATE_KEY",
                    "OPENAI_KEY",
                    "ANTHROPIC_KEY",
                    "GITHUB_PAT",
                    "AWS_KEY",
                    "GCP_API_KEY",
                    "STRIPE_KEY",
                    "SLACK_TOKEN",
                    "JWT_BEARER",
                    "DATABASE_URI",
                    "NPM_TOKEN",
                    "SENDGRID_KEY",
                    "HUGGINGFACE_TOKEN",
                    "DOCKER_PAT",
                    "DIGITALOCEAN_TOKEN",
                    "TWILIO_KEY",
                    "ENV_SECRET_ASSIGNMENT",
                    "PASSWORD",
                    "API_KEY");

    /** Built-in Tier-0 financial PII detector category identifiers. */
    public static final List<String> FINANCIAL_CATEGORIES =
            List.of("CREDIT_CARD", "IBAN", "ROUTING_NUMBER", "TIN_EIN");

    /** Built-in Tier-0 clinical PII detector category identifiers. */
    public static final List<String> CLINICAL_CATEGORIES = List.of("NPI", "MRN");

    /** Built-in Tier-0 personal PII detector category identifiers. */
    public static final List<String> PERSONAL_CATEGORIES =
            List.of(
                    "SSN",
                    "EMAIL",
                    "PHONE",
                    "IP_ADDRESS",
                    "MAC_ADDRESS",
                    "DATE_OF_BIRTH",
                    "PASSPORT",
                    "DRIVERS_LICENSE",
                    "STREET_ADDRESS",
                    "SOCIAL_HANDLE",
                    "CRYPTO_ADDRESS");

    /** Complete set of valid {@code pii_redaction.categories} values in GUARDS.md 1.0. */
    public static final Set<String> ALL_CATEGORIES = buildAllCategories();

    /** Canonical starter {@code GUARDS.md} 1.0 template written by {@code init}. */
    public static final String CANONICAL_GUARDS_MD =
            "---\n"
                    + "guards_spec: \"1.0\"\n"
                    + "mode: enforce\n"
                    + "deny_paths:\n"
                    + "  - \".env\"\n"
                    + "  - \".env.*\"\n"
                    + "  - \"*.pem\"\n"
                    + "  - \"*.key\"\n"
                    + "  - \"*id_rsa*\"\n"
                    + "  - \"*id_ed25519*\"\n"
                    + "  - \"*id_ecdsa*\"\n"
                    + "---\n\n"
                    + "# Guardrails for this repository\n\n"
                    + "The files under `deny_paths` stay closed to coding agents. People can edit the list.\n\n"
                    + "- Never print a value from one of these files.\n"
                    + "- Ask before sending customer data to a tool that is new here.\n"
                    + "- If someone says a limit was already agreed, check the record.\n\n"
                    + "The format: https://www.guards.md/spec/\n";

    private static final Set<String> VALID_PRESETS =
            Set.of("pii", "financial", "clinical", "secrets");
    private static final Set<String> VALID_STYLES =
            Set.of("placeholder", "indexed-placeholder", "mask", "hash", "category-tag");
    private static final Set<String> FORBIDDEN_KEYS =
            Set.of("__proto__", "prototype", "constructor");
    private static final Set<String> VALID_TOP_KEYS =
            Set.of(
                    "$schema",
                    "guards_spec",
                    "actions",
                    "issuer",
                    "standard",
                    "license",
                    "mode",
                    "preset",
                    "allow_subdir_relax",
                    "deny_paths",
                    "boundaries",
                    "pii_redaction",
                    "premise_guard");
    private static final Set<String> VALID_BOUNDARY_KEYS =
            Set.of("input", "tool_call", "tool_output", "stream_output", "memory_write");
    private static final Set<String> VALID_PII_KEYS =
            Set.of(
                    "enabled",
                    "presets",
                    "categories",
                    "style",
                    "code_diff_immunity",
                    "holdback_chars",
                    "max_token_chars",
                    "max_block_chars",
                    "vault_enabled",
                    "vault_allow_tools",
                    "deny_paths",
                    "allowlist",
                    "denylist");
    private static final Set<String> VALID_PREMISE_KEYS =
            Set.of("enabled", "cue_gate", "min_confidence", "revisions", "fail_open");

    private static final Map<String, Integer> TEXT_BOUNDARY_RANK =
            Map.of("off", 0, "flag", 1, "redact", 2, "block", 3);
    private static final Map<String, Integer> TOOL_CALL_BOUNDARY_RANK =
            Map.of("off", 0, "flag", 1, "block_secrets", 2, "redact", 3, "block", 4);
    private static final Map<String, Integer> MEMORY_WRITE_BOUNDARY_RANK =
            Map.of("off", 0, "flag", 1, "redact", 2, "verify_and_redact", 3, "block", 4);

    /**
     * Fail-closed result wrapper returned by {@link #parsePolicySafe(String)}.
     *
     * @param ok {@code true} when parsing succeeded without error
     * @param policy Parsed policy on success, or fail-closed fallback policy on error
     * @param error Error message when {@code ok} is {@code false}, otherwise {@code null}
     */
    public record ParseResult(boolean ok, GuardsPolicy policy, String error) {}

    /**
     * Returns the default strict GUARDS.md 1.0 policy ({@code enforce} mode, deny-all vault).
     *
     * @return Default {@link GuardsPolicy}
     */
    public static GuardsPolicy defaultPolicy() {
        return GuardsPolicy.defaultPolicy();
    }

    /**
     * Strictly parses a {@code GUARDS.md} 1.0 or 1.1 document and validates its YAML frontmatter.
     *
     * <p>Fails closed by throwing {@link GuardsParseException} on missing or unclosed frontmatter
     * delimiters, unsupported {@code guards_spec} versions, duplicate or unknown keys, prototype
     * pollution keys, or out-of-range numeric parameters.
     *
     * @param markdown Complete UTF-8 {@code GUARDS.md} file content
     * @return Validated immutable {@link GuardsPolicy}
     * @throws GuardsParseException When frontmatter is invalid or unsupported
     */
    public static GuardsPolicy parsePolicy(String markdown) throws GuardsParseException {
        if (markdown == null) {
            throw new GuardsParseException("Expected GUARDS.md string content", 1);
        }
        if (markdown.startsWith("\uFEFF")) markdown = markdown.substring(1);
        String normalized = markdown.replace("\r\n", "\n");
        String[] lines = normalized.split("\n", -1);
        if (lines.length == 0 || !lines[0].equals("---")) {
            throw new GuardsParseException("Start the file with --- on its own line", 1);
        }

        int endIdx = -1;
        for (int i = 1; i < lines.length; i++) {
            if (lines[i].equals("---")) {
                endIdx = i;
                break;
            }
        }
        boolean unclosed = endIdx < 0;
        if (unclosed) endIdx = lines.length;
        Header header = headerSettings(lines, endIdx);
        if (header == null) throw new GuardsParseException("Add guards_spec: \"1.0\"", 1);
        int tokenLimit = header.limit();
        Map<String, GuardsPolicy.ActionRule> actions = Map.of();
        ActionBuilder action = null;
        Map<String, Integer> at = new LinkedHashMap<>();
        boolean redaction = false, antiGaslighting = false;
        String section = null, pendingKey = null, owner = "";
        int pendingIndent = 0, pendingLine = 0, listIndent = 0;
        boolean inTools = false;
        String listLabel = "";
        List<String> active = null, top = null, legacy = null;
        GuardsPolicy defaults = GuardsPolicy.defaultPolicy();
        String issuer = defaults.issuer();
        String standard = defaults.standard();
        String license = defaults.license();
        String mode = defaults.mode();
        String preset = defaults.preset();
        boolean allowSubdirRelax = defaults.allowSubdirRelax();
        GuardsPolicy.Boundaries bDef = defaults.boundaries();
        String bInput = bDef.input();
        String bToolCall = bDef.toolCall();
        String bToolOutput = bDef.toolOutput();
        String bStreamOutput = bDef.streamOutput();
        String bMemoryWrite = bDef.memoryWrite();
        GuardsPolicy.PiiRedaction pDef = defaults.piiRedaction();
        boolean pEnabled = pDef.enabled();
        List<String> pPresets = pDef.presets();
        List<String> pCategories = pDef.categories();
        String pStyle = pDef.style();
        boolean pCodeDiffImmunity = pDef.codeDiffImmunity();
        int pHoldback = pDef.holdbackChars();
        int pMaxToken = pDef.maxTokenChars();
        int pMaxBlock = pDef.maxBlockChars();
        boolean pVaultEnabled = pDef.vaultEnabled();
        Map<String, List<String>> pVaultAllow = new LinkedHashMap<>();
        List<String> pAllowlist = pDef.allowlist();
        List<String> pDenylist = pDef.denylist();
        List<String> pDenyPaths = pDef.denyPaths();
        GuardsPolicy.PremiseGuard pgDef = defaults.premiseGuard();
        boolean pgEnabled = pgDef.enabled();
        boolean pgCueGate = pgDef.cueGate();
        double pgMinConfidence = pgDef.minConfidence();
        String pgRevisions = pgDef.revisions();
        boolean pgFailOpen = pgDef.failOpen();

        for (int i = 1; i < endIdx; i++) {
            int line = i + 1;
            Setting setting = scanLine(lines[i], line);
            String text = setting.text();
            if (text.isEmpty()) continue;
            int indent = countLeadingSpaces(lines[i]);
            if (indent % 2 != 0)
                throw new GuardsParseException("Indent each level by two spaces", line);
            if (text.startsWith("- ") || text.equals("-")) {
                if (active == null || indent != listIndent)
                    throw new GuardsParseException("Indent entries two spaces below the key", line);
                String item = parseText(spaces(text.substring(1)), line, owner.equals("deny_paths"));
                checkEntry(owner, listLabel, item, tokenLimit, line);
                active.add(item);
                pendingKey = null;
                continue;
            }
            if (pendingKey != null && indent <= pendingIndent)
                throw missingValue(pendingKey, pendingLine);
            pendingKey = null;
            active = null;
            int colon = setting.colon();
            if (colon <= 0)
                throw new GuardsParseException("Write a key followed by a colon and a space", line);
            String rawKey = spaces(text.substring(0, colon));
            String key = indent == 4 || (indent == 2 && "actions".equals(section))
                    ? parseText(rawKey, line, false) : unquoteString(rawKey, line);
            if (key.isEmpty() || FORBIDDEN_KEYS.contains(key))
                throw new GuardsParseException("Forbidden key " + key, line);
            String rest = spaces(text.substring(colon + 1));
            if (indent <= 2 && action != null) {
                actions.put(action.name, action.build());
                action = null;
            }
            if (indent == 0) {
                section = null;
                if (key.equals("redaction")) {
                    redaction = true;
                    key = "pii_redaction";
                } else if (key.equals("anti_gaslighting")) {
                    antiGaslighting = true;
                    key = "premise_guard";
                }
            }
            if (indent <= 2) inTools = false;
            if ("actions".equals(section)) {
                if (indent == 2) {
                    if (actions.containsKey(key))
                        throw new GuardsParseException("Write each action only once", line);
                    action = new ActionBuilder(key, rest, line);
                } else if (indent == 4 && action != null && action.mapping) {
                    if (!action.fields.add(key))
                        throw new GuardsParseException("Write " + key + " only once per action", line);
                    if (key.equals("decision")) {
                        action.setDecision(rest, line);
                    } else if (key.equals("commands") || key.equals("tools")) {
                        owner = key;
                        listLabel = "actions." + action.name + "." + key;
                        List<String> items;
                        if (rest.isEmpty()) {
                            pendingKey = listLabel;
                            pendingIndent = indent;
                            pendingLine = line;
                            listIndent = 6;
                            items = new ArrayList<>();
                            active = items;
                        } else {
                            items = expectStrList(parseScalar(rest, line, false), listLabel, line);
                            for (String item : items) checkEntry(owner, listLabel, item, tokenLimit, line);
                        }
                        if (key.equals("commands")) action.commands = items;
                        else action.tools = items;
                    } else {
                        throw new GuardsParseException("Use only decision, commands or tools under an action", line);
                    }
                } else {
                    throw new GuardsParseException("Indent each action and its settings by two spaces", line);
                }
                continue;
            }
            if (indent > 4 || (indent == 4 && !inTools) || (indent == 2 && section == null))
                throw new GuardsParseException("Unexpected indentation", line);
            Set<String> allowed = indent == 0 ? VALID_TOP_KEYS : switch (section) {
                case "boundaries" -> VALID_BOUNDARY_KEYS;
                case "pii_redaction" -> VALID_PII_KEYS;
                default -> VALID_PREMISE_KEYS;
            };
            String field = indent == 0 ? key : section + (indent == 4 ? ".vault_allow_tools." : ".") + key;
            String label = redaction && field.startsWith("pii_redaction") ? field.substring(4) : field;
            if (indent < 4 && !allowed.contains(key))
                throw new GuardsParseException("Unknown key " + label, line);
            if (at.putIfAbsent(field, line) != null)
                throw new GuardsParseException("Write " + label + " only once, under one name", line);
            if (redaction && field.equals("pii_redaction.deny_paths"))
                throw new GuardsParseException("Move redaction.deny_paths to the top of the file", line);
            if (rest.isEmpty()) {
                pendingKey = label;
                pendingLine = line;
                pendingIndent = indent;
            }
            if (field.equals("actions") && !header.version().equals("1.1"))
                throw new GuardsParseException("actions needs guards_spec: \"1.1\"", line);
            if (Set.of("actions", "boundaries", "pii_redaction", "premise_guard",
                    "pii_redaction.vault_allow_tools").contains(field)) {
                if (rest.isEmpty()) {
                    if (indent == 0) {
                        section = key;
                        if (key.equals("actions")) actions = new LinkedHashMap<>();
                    } else inTools = true;
                } else if (!rest.equals("{}")) {
                    throw new GuardsParseException("Expected a mapping for " + label, line);
                }
                continue;
            }
            if (indent == 4 || Set.of("deny_paths", "presets", "categories", "allowlist", "denylist").contains(key)) {
                owner = indent == 4 ? "" : key;
                listLabel = label;
                List<String> items;
                if (rest.isEmpty()) {
                    items = new ArrayList<>();
                    active = items;
                    listIndent = indent + 2;
                } else {
                    items = expectStrList(parseScalar(rest, line, owner.equals("deny_paths")), label, line);
                    for (String item : items) checkEntry(owner, listLabel, item, tokenLimit, line);
                }
                if (indent == 4) pVaultAllow.put(key, items);
                else switch (field) {
                    case "deny_paths" -> top = items;
                    case "pii_redaction.deny_paths" -> legacy = items;
                    case "pii_redaction.presets" -> pPresets = items;
                    case "pii_redaction.categories" -> pCategories = items;
                    case "pii_redaction.allowlist" -> pAllowlist = items;
                    case "pii_redaction.denylist" -> pDenylist = items;
                    default -> throw new GuardsParseException("Unknown list " + field, line);
                }
                continue;
            }
            if (rest.isEmpty()) throw missingValue(key, line);
            if (field.equals("guards_spec")) {
                if (!Set.of("1.0", "1.1").contains(unquoteString(rest, line)))
                    throw new GuardsParseException("Write guards_spec as 1.0 or 1.1", line);
                continue;
            }
            if (Set.of("$schema", "issuer", "standard", "license").contains(field)) {
                String value = parseText(rest, line, false);
                switch (field) {
                    case "issuer" -> issuer = value;
                    case "standard" -> standard = value;
                    case "license" -> license = value;
                }
                continue;
            }
            Object value = parseScalar(rest, line);
            switch (field) {
                case "mode" -> {
                    if (!(value instanceof String m) || !Set.of("enforce", "dry-run").contains(m))
                        throw new GuardsParseException("Invalid mode", line);
                    mode = m;
                }
                case "preset" -> {
                    if (!(value instanceof String name) || !Set.of("coding-agent", "support-vault",
                            "clinical-building-block", "custom").contains(name))
                        throw new GuardsParseException("Invalid preset", line);
                    preset = name;
                }
                case "allow_subdir_relax" -> allowSubdirRelax = expectBool(value, label, line);
                case "boundaries.input" -> bInput = expectRankAction(value, TEXT_BOUNDARY_RANK, key, line);
                case "boundaries.tool_call" -> bToolCall = expectRankAction(value, TOOL_CALL_BOUNDARY_RANK, key, line);
                case "boundaries.tool_output" -> bToolOutput = expectRankAction(value, TEXT_BOUNDARY_RANK, key, line);
                case "boundaries.stream_output" -> bStreamOutput = expectRankAction(value, TEXT_BOUNDARY_RANK, key, line);
                case "boundaries.memory_write" -> {
                    bMemoryWrite = expectRankAction(value, MEMORY_WRITE_BOUNDARY_RANK, key, line);
                    if (bMemoryWrite.equals("verify_and_redact")) bMemoryWrite = "redact";
                }
                case "pii_redaction.enabled" -> pEnabled = expectBool(value, label, line);
                case "pii_redaction.style" -> {
                    if (!(value instanceof String style) || !VALID_STYLES.contains(style))
                        throw new GuardsParseException("Invalid " + label, line);
                    pStyle = style;
                }
                case "pii_redaction.code_diff_immunity" -> pCodeDiffImmunity = expectBool(value, label, line);
                case "pii_redaction.holdback_chars" -> pHoldback = boundedInt(value, label, line, 64, 1024);
                case "pii_redaction.max_token_chars" -> pMaxToken = boundedInt(value, label, line, 64, 16384);
                case "pii_redaction.max_block_chars" -> pMaxBlock = boundedInt(value, label, line, 256, 65536);
                case "pii_redaction.vault_enabled" -> pVaultEnabled = expectBool(value, label, line);
                case "premise_guard.enabled" -> pgEnabled = expectBool(value, label, line);
                case "premise_guard.cue_gate" -> pgCueGate = expectBool(value, label, line);
                case "premise_guard.fail_open" -> pgFailOpen = expectBool(value, label, line);
                case "premise_guard.min_confidence" -> {
                    if (!(value instanceof Number n) || !(n.doubleValue() >= 0 && n.doubleValue() <= 1))
                        throw new GuardsParseException("min_confidence must be in [0, 1]", line);
                    pgMinConfidence = n.doubleValue();
                }
                case "premise_guard.revisions" -> {
                    if (!(value instanceof String rev) || !Set.of("allow", "deny").contains(rev))
                        throw new GuardsParseException("Invalid revisions", line);
                    pgRevisions = rev;
                }
                default -> throw new GuardsParseException("Unknown field " + field, line);
            }
        }
        if (pendingKey != null) throw missingValue(pendingKey, pendingLine);
        if (action != null) actions.put(action.name, action.build());
        if (unclosed) throw new GuardsParseException("End the settings with --- on its own line", lines.length);
        if (top != null || legacy != null) {
            List<String> paths = new ArrayList<>();
            if (top != null) paths.addAll(top);
            if (legacy != null) paths.addAll(legacy);
            pDenyPaths = uniquePaths(paths.stream().map(Guards::normalizeDenyPattern).toList());
        }
        Map<String, Integer> declarations = new LinkedHashMap<>();
        for (var entry : at.entrySet()) {
            String key = entry.getKey();
            if (key.equals("pii_redaction") && redaction) key = "redaction";
            if (key.equals("premise_guard") && antiGaslighting) key = "anti_gaslighting";
            declarations.put(key, entry.getValue());
        }
        return new GuardsPolicy(
                header.version(),
                issuer,
                standard,
                license,
                mode,
                preset,
                allowSubdirRelax,
                new GuardsPolicy.Boundaries(
                        bInput, bToolCall, bToolOutput, bStreamOutput, bMemoryWrite),
                new GuardsPolicy.PiiRedaction(
                        pEnabled,
                        pPresets,
                        pCategories,
                        pStyle,
                        pCodeDiffImmunity,
                        pHoldback,
                        pMaxToken,
                        pMaxBlock,
                        pVaultEnabled,
                        pVaultAllow,
                        pDenyPaths,
                        pAllowlist,
                        pDenylist),
                new GuardsPolicy.PremiseGuard(
                        pgEnabled, pgCueGate, pgMinConfidence, pgRevisions, pgFailOpen), declarations, actions);
    }

    private static final class ActionBuilder {
        private static final Pattern NAME = Pattern.compile("[a-z][a-z0-9_]{0,63}");
        private static final Set<String> BUILT_INS = Set.of("publish_package", "push_code", "deploy",
                "delete_data", "delete_files", "spend_money", "post_public", "send_email", "send_message");
        final String name;
        final int line;
        final boolean mapping;
        final Set<String> fields = new LinkedHashSet<>();
        String decision;
        List<String> commands = List.of(), tools = List.of();

        ActionBuilder(String name, String raw, int line) {
            if (!NAME.matcher(name).matches())
                throw new GuardsParseException("Start the action name with a lowercase letter and use up to 64 lowercase letters, digits or underscores", line);
            this.name = name;
            this.line = line;
            mapping = raw.isEmpty();
            if (!mapping) setDecision(raw, line);
        }

        void setDecision(String raw, int at) {
            decision = unquoteString(raw, at);
            if (!decision.equals("ask") && !decision.equals("deny"))
                throw new GuardsParseException("Choose ask or deny for this action", at);
        }

        GuardsPolicy.ActionRule build() {
            if (decision == null)
                throw new GuardsParseException("Give " + name + " a decision of ask or deny", line);
            if (!BUILT_INS.contains(name) && commands.isEmpty() && tools.isEmpty())
                throw new GuardsParseException("Give " + name + " at least one command or tool pattern", line);
            return new GuardsPolicy.ActionRule(decision, commands, tools);
        }
    }

    private static GuardsParseException missingValue(String key, int line) {
        return new GuardsParseException(
                "Give " + key + " a value. For an empty list write []", line);
    }

    /**
     * Reads and parses a {@code GUARDS.md} file from disk using UTF-8 encoding.
     *
     * @param path Path to a {@code GUARDS.md} file
     * @return Validated immutable {@link GuardsPolicy}
     * @throws IOException If reading the file fails
     * @throws GuardsParseException If the {@code GUARDS.md} frontmatter is malformed
     */
    public static GuardsPolicy parsePolicy(Path path) throws IOException, GuardsParseException {
        Objects.requireNonNull(path, "path");
        return parsePolicy(readPolicyText(path, true));
    }

    static String readPolicyText(Path path) throws IOException {
        return readPolicyText(path, false);
    }

    private static String readPolicyText(Path path, boolean root) throws IOException {
        ByteBuffer bytes = ByteBuffer.wrap(Files.readAllBytes(path));
        try {
            return StandardCharsets.UTF_8.newDecoder().decode(bytes).toString();
        } catch (CharacterCodingException e) {
            // Only version lookup can precede the decoding error.
            if (root) {
                String text = new String(bytes.array(), StandardCharsets.UTF_8);
                if (text.startsWith("\uFEFF")) text = text.substring(1);
                String[] lines = text.replace("\r\n", "\n").split("\n", -1);
                if (lines[0].equals("---")) headerSettings(lines, lines.length);
            }
            int line = 1;
            for (int i = 0; i < bytes.position(); i++) if (bytes.get(i) == '\n') line++;
            throw new GuardsParseException("Save the file as UTF-8", line);
        }
    }

    /**
     * Fail-closed wrapper around {@link #parsePolicy(String)} that falls back to
     * {@link #defaultPolicy()} on any parse error.
     *
     * @param markdown Complete {@code GUARDS.md} content
     * @return {@link ParseResult} containing either the parsed policy or the default strict policy
     */
    public static ParseResult parsePolicySafe(String markdown) {
        return parsePolicySafe(markdown, null);
    }

    /**
     * Fail-closed wrapper around {@link #parsePolicy(String)} that falls back to {@code fallback}
     * (or {@link #defaultPolicy()} when {@code fallback} is {@code null}) on any parse error.
     *
     * @param markdown Complete {@code GUARDS.md} content
     * @param fallback Optional fallback policy when parsing fails
     * @return {@link ParseResult} describing the outcome
     */
    public static ParseResult parsePolicySafe(String markdown, GuardsPolicy fallback) {
        try {
            return new ParseResult(true, parsePolicy(markdown), null);
        } catch (RuntimeException ex) {
            GuardsPolicy fb = fallback != null ? fallback : defaultPolicy();
            return new ParseResult(false, fb, ex.getMessage());
        }
    }

    /**
     * Adds the explicit child paths at the parent root.
     * @param parent Effective parent policy
     * @param child Parsed child policy
     * @return Parent settings with the child's paths appended
     */
    public static GuardsPolicy mergePolicies(GuardsPolicy parent, GuardsPolicy child) {
        return mergePolicies(parent, child, "");
    }

    /**
     * Adds only the paths written in a subfolder file.
     *
     * @param parent Effective parent policy
     * @param child Parsed subfolder policy
     * @param childFolder Path of the child folder relative to the configured root
     * @return Parent settings with the child's paths appended
     */
    public static GuardsPolicy mergePolicies(
            GuardsPolicy parent, GuardsPolicy child, String childFolder) {
        Map<String, Integer> keys = child.declaredLines();
        if (!keys.containsKey("deny_paths") && !keys.containsKey("pii_redaction.deny_paths")) {
            return addPaths(parent, List.of(), childFolder);
        }
        return addPaths(parent, child.piiRedaction().denyPaths(), childFolder);
    }

    /**
     * Reads only explicit path lists from a subfolder file, keeping the root settings.
     *
     * @param parent Effective parent policy
     * @param markdown Original subfolder GUARDS.md text
     * @param childFolder Subfolder relative to the configured root
     * @return Parent policy with the additional paths
     * @throws GuardsParseException If a path list cannot be read
     */
    public static GuardsPolicy mergeSubfolder(
            GuardsPolicy parent, String markdown, String childFolder) {
        return addPaths(parent, readSubfolder(markdown).paths(), childFolder);
    }

    record Subfolder(List<String> paths, boolean extra) {}

    // Skip unknown sections by indentation before interpreting any of their values.
    static Subfolder readSubfolder(String markdown) {
        if (markdown.startsWith("\uFEFF")) markdown = markdown.substring(1);
        String[] lines = markdown.replace("\r\n", "\n").split("\n", -1);
        if (!lines[0].equals("---")) return new Subfolder(List.of(), false);

        List<String> top = null, legacy = null, active = null;
        boolean inPii = false, extra = false;
        int listIndent = -1, pending = 0;
        for (int i = 1; i < lines.length; i++) {
            String raw = lines[i];
            if (raw.indexOf('\r') >= 0)
                throw new GuardsParseException("Use LF or CR LF line endings", i + 1);
            String text = spaces(raw);
            if (text.isEmpty() || text.startsWith("#")) continue;
            int line = i + 1;
            int indent = countLeadingSpaces(raw);
            boolean item = text.equals("-") || text.startsWith("- ");
            if (listIndent >= 0 && (indent > listIndent || item)) {
                if (active == null || !item || indent != listIndent + 2) {
                    throw new GuardsParseException("Indent entries two spaces below deny_paths", line);
                }
                active.add(parseText(spaces(scanLine(raw, line).text().substring(1)), line, true));
                pending = 0;
                continue;
            }
            if (pending != 0) throw missingValue("deny_paths", pending);
            listIndent = -1;
            active = null;
            if (raw.equals("---")) {
                List<String> paths = new ArrayList<>();
                if (top != null) paths.addAll(top);
                if (legacy != null) paths.addAll(legacy);
                return new Subfolder(paths.stream().map(Guards::normalizeDenyPattern).toList(), extra);
            }
            if (indent != 0 && !(inPii && indent == 2)) continue;
            int colon = text.indexOf(':');
            String key = colon < 0 ? "" : stripWrappingQuotes(candidateKey(text.substring(0, colon)));
            if (key.equals("deny_paths") && scanLine(text, 0).colon() > colon) key = "";
            if (indent == 0) {
                inPii = key.equals("pii_redaction")
                        && stripInlineComment(text.substring(colon + 1)).isEmpty();
                if (inPii || key.equals("guards_spec") || key.equals("$schema")) continue;
            }
            if (!key.equals("deny_paths")) {
                extra = true;
                continue;
            }
            if (scanLine(raw, line).colon() != colon) {
                throw new GuardsParseException("Write a space after the colon", line);
            }
            if ((indent == 0 ? top : legacy) != null) {
                throw new GuardsParseException("Write deny_paths only once at this level", line);
            }
            listIndent = indent;
            String value = stripInlineComment(text.substring(colon + 1));
            List<String> paths;
            if (value.isEmpty()) {
                paths = new ArrayList<>();
                active = paths;
                pending = line;
            } else {
                paths = expectStrList(parseScalar(value, line, true), key, line);
            }
            if (indent == 0) top = paths;
            else legacy = paths;
        }
        throw new GuardsParseException("End the settings with --- on its own line", lines.length);
    }

    private static List<String> uniquePaths(List<String> paths) {
        Map<String, String> first = new LinkedHashMap<>();
        for (String path : paths) {
            String key = path.startsWith("/") ? path.substring(1) : path;
            first.putIfAbsent(foldAscii(key), path);
        }
        return List.copyOf(first.values());
    }

    static GuardsPolicy addPaths(GuardsPolicy parent, List<String> additions, String childFolder) {
        if (List.of(childFolder.replace('\\', '/').split("/")).contains("..")) {
            throw new GuardsParseException("Remove .. from the folder");
        }
        String folder = normalizePosixPath(childFolder);
        if (folder.startsWith("!") || folder.contains("*") || folder.contains("?")
                || folder.contains("{") || folder.contains("}")) {
            throw new GuardsParseException("Folder starts with ! or contains a wildcard or brace");
        }
        if (additions.isEmpty()) return parent;
        GuardsPolicy.PiiRedaction p = parent.piiRedaction();
        List<String> paths = new ArrayList<>(p.denyPaths());
        for (String pattern : additions) {
            String relative = pattern.startsWith("/") ? pattern.substring(1) : pattern;
            paths.add(folder.isEmpty() ? pattern : folder + "/" + relative);
        }
        GuardsPolicy.PiiRedaction merged = new GuardsPolicy.PiiRedaction(
                p.enabled(), p.presets(), p.categories(), p.style(), p.codeDiffImmunity(),
                p.holdbackChars(), p.maxTokenChars(), p.maxBlockChars(), p.vaultEnabled(),
                p.vaultAllowTools(), uniquePaths(paths), p.allowlist(), p.denylist());
        return new GuardsPolicy(
                parent.guardsSpec(), parent.issuer(), parent.standard(), parent.license(),
                parent.mode(), parent.preset(), parent.allowSubdirRelax(), parent.boundaries(),
                merged, parent.premiseGuard(), parent.declaredLines(), parent.actions());
    }

    /**
     * Checks whether a repository-relative or absolute file path matches any {@code deny_paths}
     * glob pattern on the path or a leading folder. Only ASCII letters ignore case.
     *
     * @param filePath File path to test
     * @param patterns Glob patterns from {@code deny_paths}
     * @return {@code true} if {@code filePath} matches at least one pattern
     */
    public static boolean matchDenyPath(String filePath, List<String> patterns) {
        if (filePath == null || patterns == null || patterns.isEmpty()) {
            return false;
        }
        for (String pattern : patterns) validatePattern(pattern, null);
        String lower = foldAscii(normalizePosixPath(filePath));
        if (lower.isEmpty()) return false;
        String[] names = lower.split("/");
        int[][] path = new int[names.length][];
        for (int i = 0; i < names.length; i++) {
            path[i] = names[i].codePoints().toArray();
        }
        String suffix = "";
        for (String ending : List.of(".example", ".sample", ".template", ".defaults",
                ".dist", ".schema", ".d.ts", ".pub")) {
            if (lower.endsWith(ending)) {
                suffix = ending;
                break;
            }
        }
        for (String pat : patterns) {
            String pattern = foldAscii(normalizeDenyPattern(pat));
            if (matchesPath(pattern, path, suffix)) return true;
        }
        return false;
    }

    /**
     * Matches a raw file name, using one character per byte if UTF-8 decoding fails.
     * @param path File name bytes
     * @param patterns Patterns from deny_paths
     * @return Whether the path is closed
     */
    public static boolean matchDenyPathBytes(byte[] path, List<String> patterns) {
        try {
            String name = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(path)).toString();
            return matchDenyPath(name, patterns);
        } catch (CharacterCodingException e) {
            return matchDenyPath(new String(path, StandardCharsets.ISO_8859_1),
                    patterns.stream().map(p -> new String(p.getBytes(StandardCharsets.UTF_8),
                            StandardCharsets.ISO_8859_1)).toList());
        }
    }

    /**
     * Checks whether a filesystem {@link Path} or its resolved symbolic-link target matches any
     * {@code deny_paths} glob pattern relative to {@code repoRoot}.
     *
     * @param filePath Filesystem path to inspect (need not exist on disk yet)
     * @param repoRoot Workspace or repository root directory used to relativize resolved paths
     * @param patterns Glob patterns from {@code deny_paths}
     * @return {@code true} if the lexical path or any resolved symlink target matches a pattern
     */
    public static boolean matchDenyPath(Path filePath, Path repoRoot, List<String> patterns) {
        if (filePath == null || patterns == null || patterns.isEmpty()) {
            return false;
        }
        Path absRoot =
                repoRoot != null
                        ? repoRoot.toAbsolutePath().normalize()
                        : Path.of("").toAbsolutePath().normalize();
        Path realRoot = absRoot;
        try {
            if (Files.exists(absRoot)) {
                realRoot = absRoot.toRealPath();
            }
        } catch (IOException ignored) {
            // Fall back to normalized lexical root when realpath is unavailable.
        }

        Path absFile =
                filePath.isAbsolute()
                        ? filePath.normalize()
                        : absRoot.resolve(filePath).normalize();
        String lexRel =
                absFile.startsWith(absRoot)
                        ? absRoot.relativize(absFile).toString()
                        : filePath.toString();
        // Only folders under the policy root can close the requested file.
        if (matchDenyPath(lexRel, patterns)) {
            return true;
        }

        if (Files.isSymbolicLink(absFile)) {
            try {
                Path rawTarget = Files.readSymbolicLink(absFile);
                Path resolvedLex =
                        absFile.getParent() != null
                                ? absFile.getParent().resolve(rawTarget).normalize()
                                : rawTarget.normalize();
                String targetLexRel =
                        resolvedLex.startsWith(absRoot)
                                ? absRoot.relativize(resolvedLex).toString()
                                : resolvedLex.toString();
                if (matchDenyPath(targetLexRel, patterns)) {
                    return true;
                }
            } catch (IOException ignored) {
                return true;
            }
        }

        if (Files.exists(absFile)) {
            try {
                Path realTarget = absFile.toRealPath();
                String realRel =
                        realTarget.startsWith(realRoot)
                                ? realRoot.relativize(realTarget).toString()
                                : realTarget.toString();
                if (matchDenyPath(realRel, patterns)) {
                    return true;
                }
            } catch (IOException ignored) {
                return true;
            }
        }
        return false;
    }

    /**
     * Synchronously redacts all 36 built-in Tier-0 secret and structured PII categories in a
     * complete string using default GUARDS.md 1.0 settings.
     *
     * @param text Input string to redact
     * @return Redacted string
     */
    public static String redact(String text) {
        return Detectors.redactOnePass(text, Detectors.ScanOptions.DEFAULT);
    }

    /**
     * Synchronously redacts secrets and structured PII in a complete string according to the
     * categories, style, allowlist, denylist, and code-diff immunity rules of {@code policy}.
     *
     * @param text Input string to redact
     * @param policy Policy governing redaction behavior
     * @return Redacted string
     */
    public static String redact(String text, GuardsPolicy policy) {
        Objects.requireNonNull(policy, "policy");
        return Detectors.redactOnePass(text, Detectors.ScanOptions.fromPolicy(policy));
    }

    /**
     * Streams arbitrary text chunks through a default {@link StreamRedactor} and returns the
     * emitted non-empty redacted chunks in order.
     *
     * @param chunks Sequence of text chunks
     * @return Emitted redacted chunks
     */
    public static List<String> redactStream(Iterable<String> chunks) {
        Objects.requireNonNull(chunks, "chunks");
        StreamRedactor sr = new StreamRedactor();
        List<String> out = new ArrayList<>();
        for (String chunk : chunks) {
            String piece = sr.push(chunk);
            if (!piece.isEmpty()) {
                out.add(piece);
            }
        }
        String tail = sr.flush();
        if (!tail.isEmpty()) {
            out.add(tail);
        }
        return out;
    }

    /**
     * Streams arbitrary text chunks through a policy-configured {@link StreamRedactor} and returns
     * the emitted non-empty redacted chunks in order.
     *
     * @param chunks Sequence of text chunks
     * @param policy Policy governing streaming bounds, categories, lists, and tag style
     * @return Emitted redacted chunks
     */
    public static List<String> redactStream(Iterable<String> chunks, GuardsPolicy policy) {
        Objects.requireNonNull(chunks, "chunks");
        Objects.requireNonNull(policy, "policy");
        StreamRedactor sr = new StreamRedactor(policy);
        List<String> out = new ArrayList<>();
        for (String chunk : chunks) {
            String piece = sr.push(chunk);
            if (!piece.isEmpty()) {
                out.add(piece);
            }
        }
        String tail = sr.flush();
        if (!tail.isEmpty()) {
            out.add(tail);
        }
        return out;
    }

    /**
     * Converts a legacy prose or frontmatter {@code GUARDRAILS.md} document into a valid
     * {@code GUARDS.md} 1.0 policy document.
     *
     * @param sourceMarkdown Legacy {@code GUARDRAILS.md} content
     * @return Valid {@code GUARDS.md} 1.0 document string
     */
    @SuppressWarnings("unchecked")
    public static String convertGuardrails(String sourceMarkdown) {
        Objects.requireNonNull(sourceMarkdown, "sourceMarkdown");
        String norm = sourceMarkdown.replace("\r\n", "\n");
        String mode = "enforce";
        List<String> extraDeny = new ArrayList<>();
        String body = norm.trim();

        if (norm.startsWith("---\n")) {
            String[] lines = norm.split("\n", -1);
            int endIdx = -1;
            for (int i = 1; i < lines.length; i++) {
                if (lines[i].trim().equals("---")) {
                    endIdx = i;
                    break;
                }
            }
            if (endIdx != -1) {
                StringBuilder bodySb = new StringBuilder();
                for (int i = endIdx + 1; i < lines.length; i++) {
                    if (i > endIdx + 1) {
                        bodySb.append('\n');
                    }
                    bodySb.append(lines[i]);
                }
                body = bodySb.toString().trim();
                boolean inDeny = false;
                for (int i = 1; i < endIdx; i++) {
                    String t = lines[i].trim();
                    if (t.startsWith("mode:")) {
                        String val = stripWrappingQuotes(stripInlineComment(t.substring(5)));
                        if ("enforce".equals(val) || "dry-run".equals(val)) {
                            mode = val;
                        }
                        inDeny = false;
                    } else if (t.startsWith("deny_paths:")) {
                        String rest = stripInlineComment(t.substring("deny_paths:".length()));
                        if (rest.startsWith("[") && rest.endsWith("]")) {
                            Object parsed = parseScalar(rest, 1);
                            if (parsed instanceof List<?> list) {
                                for (Object item : list) {
                                    if (item instanceof String s) {
                                        extraDeny.add(s);
                                    }
                                }
                            }
                            inDeny = false;
                        } else {
                            inDeny = true;
                        }
                    } else if (inDeny && t.startsWith("- ")) {
                        Object val = parseScalar(t.substring(2), 1);
                        if (val instanceof String s) {
                            extraDeny.add(s);
                        }
                    } else if (!t.isEmpty() && !t.startsWith("#")) {
                        inDeny = false;
                    }
                }
            }
        }

        List<String> denyPaths =
                GuardsPolicy.unionPreserve(
                        List.of("**/.env", "**/.env.*", "**/*.pem", "**/*.key", "**/*id_rsa*", "**/*id_ed25519*", "**/*id_ecdsa*"),
                        extraDeny);
        StringBuilder denyBlock = new StringBuilder();
        for (int i = 0; i < denyPaths.size(); i++) {
            if (i > 0) {
                denyBlock.append('\n');
            }
            String pattern = denyPaths.get(i).replace('\\', '/');
            if (pattern.startsWith("**/") && pattern.indexOf('/', 3) < 0) {
                pattern = pattern.substring(3);
            }
            denyBlock
                    .append("  - \"")
                    .append(escapeDoubleQuotedYaml(pattern))
                    .append('"');
        }
        if (body.isEmpty()) {
            body =
                    "# Guardrails for this repository\n\n"
                            + "Never print a value from a file that `deny_paths` matches.";
        }
        String converted = "---\n"
                + "guards_spec: \"1.0\"\n"
                + "mode: "
                + mode
                + "\n"
                + "deny_paths:\n"
                + denyBlock
                + "\n"
                + "---\n\n"
                + body
                + "\n";
        parsePolicy(converted);
        return converted;
    }

    private static int boundedInt(Object value, String key, int line, int low, int high) {
        int n = expectPosInt(value, key, line);
        if (n < low || n > high) throw new GuardsParseException(key + " out of range", line);
        return n;
    }

    private static void checkEntry(String owner, String label, String item, int limit, int line) {
        if ((owner.equals("commands") || owner.equals("tools"))
                && item.chars().allMatch(c -> c == '*' || c == ' '))
            throw new GuardsParseException("Add a character other than a star or space to the pattern", line);
        if (owner.equals("presets") && !VALID_PRESETS.contains(item))
            throw new GuardsParseException("Unknown preset in " + label, line);
        if (owner.equals("categories") && !ALL_CATEGORIES.contains(item))
            throw new GuardsParseException("Unknown category in " + label, line);
        if (owner.equals("denylist") && CodePoints.count(item) > limit)
            throw new GuardsParseException("Shorten the entry in " + label + " or increase max_token_chars", line);
    }

    private static String expectRankAction(
            Object val, Map<String, Integer> rankMap, String field, int line) {
        if (!(val instanceof String s) || !rankMap.containsKey(s)) {
            throw new GuardsParseException("Invalid boundaries." + field + " action \"" + val + "\"", line);
        }
        return s;
    }

    private static boolean expectBool(Object val, String key, int lineNum) {
        if (!(val instanceof Boolean b)) {
            throw new GuardsParseException("Expected boolean for " + key, lineNum);
        }
        return b;
    }

    private static int expectPosInt(Object val, String key, int lineNum) {
        if (!(val instanceof Integer iv) || iv < 1) {
            throw new GuardsParseException("Expected positive integer for " + key, lineNum);
        }
        return iv;
    }

    private static List<String> expectStrList(Object val, String key, int lineNum) {
        if (!(val instanceof List<?> list)) {
            throw new GuardsParseException("Write " + key + " as a list, for example [one, two]", lineNum);
        }
        List<String> out = new ArrayList<>(list.size());
        for (Object item : list) {
            if (!(item instanceof String s)) {
                throw new GuardsParseException("Write " + key + " as a list, for example [one, two]", lineNum);
            }
            out.add(s);
        }
        return out;
    }

    // Recognize malformed path keys so scanLine can reject the original line.
    private static String candidateKey(String text) {
        int start = 0, end = text.length();
        while (start < end && isBlankOrControl(text.charAt(start))) start++;
        while (end > start && isBlankOrControl(text.charAt(end - 1))) end--;
        return text.substring(start, end);
    }

    private static boolean isBlankOrControl(char c) {
        return Character.isISOControl(c) || Character.isSpaceChar(c);
    }

    private static String spaces(String text) {
        int start = 0, end = text.length();
        while (start < end && text.charAt(start) == ' ') start++;
        while (end > start && text.charAt(end - 1) == ' ') end--;
        return text.substring(start, end);
    }

    private record Setting(String text, int colon) {}

    // A zero line number is for lookahead and legacy conversion only.
    private static Setting scanLine(String raw, int line) {
        int end = raw.length(), colon = -1;
        char quote = 0;
        boolean escaped = false, start = true, list = false;
        int indent = countLeadingSpaces(raw);
        for (int i = indent; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (line != 0 && (c == '\r' || (quote == 0 && c != ' '
                    && isBlankOrControl(c)))) {
                throw new GuardsParseException("Use spaces and LF or CR LF line endings", line);
            }
            if (i >= end) continue;
            if (escaped) escaped = false;
            else if (quote != 0) {
                if (quote == '"' && c == '\\') escaped = true;
                else if (quote == '\'' && c == quote && i + 1 < end && raw.charAt(i + 1) == quote)
                    escaped = true;
                else if (c == quote) quote = 0;
            } else if (c != ' ') {
                if (start && (c == '"' || c == '\'')) quote = c;
                else if (c == '#' && (i == 0 || raw.charAt(i - 1) == ' ')) end = i;
                else if (c == ':' && colon < 0 && (i + 1 == end || raw.charAt(i + 1) == ' ')) {
                    colon = i;
                    start = true;
                    continue;
                } else if (start && c == '[') {
                    list = true;
                    continue;
                }
                start = (list && c == ',') || (i == indent && raw.startsWith("- ", i));
            }
        }
        return new Setting(spaces(raw.substring(0, end)), colon < 0 ? -1 : colon - indent);
    }

    private static String stripInlineComment(String raw) {
        return scanLine(raw, 0).text();
    }

    // A denylist may precede its limit. Only unsupported versions take priority here.
    private record Header(String version, int limit) {}

    private static Header headerSettings(String[] lines, int end) {
        String spec = "1.0";
        boolean found = false, redaction = false;
        int limit = 0;
        for (int i = 1; i < end; i++) {
            if (lines[i].equals("---")) break;
            Setting setting = scanLine(lines[i], 0);
            if (setting.text().isEmpty()) continue;
            int indent = countLeadingSpaces(lines[i]);
            if (indent == 0) redaction = false;
            int colon = setting.colon();
            if (colon < 0) continue;
            String key = stripWrappingQuotes(spaces(setting.text().substring(0, colon)));
            String raw = spaces(setting.text().substring(colon + 1));
            if (indent == 0) {
                redaction = (key.equals("pii_redaction") || key.equals("redaction")) && raw.isEmpty();
                if (!key.equals("guards_spec")) continue;
                found = true;
                if (raw.isEmpty() || "[{*&|>@`".indexOf(raw.charAt(0)) >= 0) continue;
                String version;
                try {
                    scanLine(raw, i + 1);
                    version = unquoteString(raw, i + 1);
                } catch (GuardsParseException e) {
                    continue;
                }
                spec = version;
                if (!version.equals("1.0") && !version.equals("1.1")) {
                    throw new GuardsParseException("this file is written for " + version
                            + ", and this program reads 1.0 and 1.1. Update the program", i + 1);
                }
            } else if (indent == 2 && redaction && limit == 0 && key.equals("max_token_chars")
                    && isPlainAsciiNumber(raw)) {
                try {
                    int n = Integer.parseInt(raw);
                    if (n >= 64 && n <= 16384) limit = n;
                } catch (NumberFormatException ignored) {
                    // Report the bad value in file order.
                }
            }
        }
        return found ? new Header(spec, limit == 0 ? 2048 : limit) : null;
    }

    private static String escapeDoubleQuotedYaml(String s) {
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            switch (ch) {
                case '\\' -> sb.append("\\\\");
                case '"' -> sb.append("\\\"");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> sb.append(ch);
            }
        }
        return sb.toString();
    }

    private static String unquoteString(String val, int lineNum) {
        if (val.startsWith("\"")) {
            if (!val.endsWith("\"") || val.length() < 2) {
                throw new GuardsParseException("Unterminated double-quoted string", lineNum);
            }
            String inner = val.substring(1, val.length() - 1);
            StringBuilder sb = new StringBuilder(inner.length());
            for (int i = 0; i < inner.length(); i++) {
                char ch = inner.charAt(i);
                if (ch == '"') throw new GuardsParseException("Unexpected text after closing quote", lineNum);
                if (ch == '\\') {
                    if (i + 1 >= inner.length()) {
                        throw new GuardsParseException(
                                "Trailing backslash in double-quoted string", lineNum);
                    }
                    char next = inner.charAt(++i);
                    if (next != '"' && next != '\\') sb.append('\\');
                    sb.append(next);
                    continue;
                }
                sb.append(ch);
            }
            return sb.toString();
        }
        if (val.startsWith("'")) {
            if (!val.endsWith("'") || val.length() < 2) {
                throw new GuardsParseException("Unterminated single-quoted string", lineNum);
            }
            for (int i = 1; i < val.length() - 1; i++) {
                if (val.charAt(i) == '\'' && (++i >= val.length() - 1 || val.charAt(i) != '\'')) {
                    throw new GuardsParseException("Unexpected text after closing quote", lineNum);
                }
            }
            return val.substring(1, val.length() - 1).replace("''", "'");
        }
        return val;
    }

    private static String stripWrappingQuotes(String val) {
        if (val.length() >= 2
                && ((val.startsWith("\"") && val.endsWith("\""))
                        || (val.startsWith("'") && val.endsWith("'")))) {
            return val.substring(1, val.length() - 1);
        }
        return val;
    }

    private static final Pattern YAML_NUMBER = Pattern.compile(
            "[-+]?(?:[0-9]+(?:\\.[0-9]*)?|\\.[0-9]+)(?:[eE][-+]?[0-9]+)?"
                    + "|0x[0-9a-fA-F]+|0o[0-7]+|[-+]?\\.(?:inf|Inf|INF)|\\.(?:nan|NaN|NAN)");

    private static final Pattern NON_STRING_PATTERN = Pattern.compile(
            "^(?:true|false|null|~|-|\\?)$|^[\\[{]|^[^\"'].*:(?: |$)",
            Pattern.CASE_INSENSITIVE);

    private static String parseText(String raw, int lineNum, boolean denyPaths) {
        if (denyPaths && raw.replace("\\\"", "").contains("\\")) {
            throw new GuardsParseException("Use / between folders", lineNum);
        }
        String item = unquoteString(raw, lineNum);
        if (spaces(item).isEmpty()) {
            throw new GuardsParseException("Write an entry or use [] for an empty list", lineNum);
        }
        if (denyPaths) validatePattern(item, lineNum);
        if (NON_STRING_PATTERN.matcher(raw).find() || YAML_NUMBER.matcher(raw).matches()
                || (!denyPaths && raw.startsWith("*")) || "%&!|>@`".indexOf(raw.charAt(0)) >= 0
                || raw.startsWith("- ") || raw.startsWith("? ")) {
            throw new GuardsParseException("Put quotes around this text", lineNum);
        }
        return item;
    }

    private static void validatePattern(String item, Integer line) {
        if (item == null || spaces(item).isEmpty()) {
            throw new GuardsParseException("Write a non-empty pattern", line);
        }
        if (item.startsWith("!")) {
            throw new GuardsParseException("Remove !. Patterns cannot make exceptions", line);
        }
        if (item.contains("{") || item.contains("}")) {
            throw new GuardsParseException("Write separate entries instead of using braces", line);
        }
        if (item.contains("\\") || item.contains("\n") || item.contains("\r")) {
            throw new GuardsParseException("Use / between folders", line);
        }
        if (item.equals("/") || item.equals("./") || item.contains("//")) {
            throw new GuardsParseException("Write a name between slashes", line);
        }
        String path = item.startsWith("./") ? item.substring(2) : item;
        for (String part : path.split("/")) {
            if (part.equals(".") || part.equals("..")) {
                throw new GuardsParseException(
                        "Remove . and .. from the path. Only a leading ./ is allowed", line);
            }
            if (!part.equals("**") && part.contains("**")) {
                throw new GuardsParseException("Use ** as a whole path part, or * inside a name", line);
            }
        }
    }

    private static Object parseScalar(String raw, int lineNum) {
        return parseScalar(raw, lineNum, false);
    }

    private static Object parseScalar(String raw, int lineNum, boolean denyPaths) {
        String cleaned = stripInlineComment(raw);
        if (!cleaned.isEmpty() && "*&!|>".indexOf(cleaned.charAt(0)) >= 0) {
            throw new GuardsParseException("Use plain text or put it in quotes", lineNum);
        }
        if (cleaned.startsWith("[") && cleaned.endsWith("]")) {
            String inner = spaces(cleaned.substring(1, cleaned.length() - 1));
            if (inner.isEmpty()) {
                return new ArrayList<String>();
            }
            List<String> items = new ArrayList<>();
            StringBuilder current = new StringBuilder();
            boolean inSingle = false;
            boolean inDouble = false;
            for (int i = 0; i < inner.length(); i++) {
                char ch = inner.charAt(i);
                if (inDouble && ch == '\\' && i + 1 < inner.length()) {
                    current.append(ch);
                    current.append(inner.charAt(i + 1));
                    i++;
                    continue;
                }
                if (current.isEmpty() && ch == ' ') continue;
                if (ch == '\'' && !inDouble && (inSingle || current.isEmpty())) {
                    if (inSingle && i + 1 < inner.length() && inner.charAt(i + 1) == '\'') {
                        current.append("''");
                        i++;
                        continue;
                    }
                    inSingle = !inSingle;
                    current.append(ch);
                } else if (ch == '"' && !inSingle && (inDouble || current.isEmpty())) {
                    inDouble = !inDouble;
                    current.append(ch);
                } else if (ch == ',' && !inSingle && !inDouble) {
                    items.add(parseText(spaces(current.toString()), lineNum, denyPaths));
                    current.setLength(0);
                } else {
                    current.append(ch);
                }
            }
            if (inSingle || inDouble) {
                throw new GuardsParseException("Unterminated quote inside inline array", lineNum);
            }
            items.add(parseText(spaces(current.toString()), lineNum, denyPaths));
            return items;
        }
        String word = foldAscii(cleaned);
        if ("true".equals(word)) {
            return Boolean.TRUE;
        }
        if ("false".equals(word)) {
            return Boolean.FALSE;
        }
        if (isPlainAsciiNumber(cleaned)) {
            try {
                if (cleaned.indexOf('.') >= 0) {
                    double dv = Double.parseDouble(cleaned);
                    if (!Double.isFinite(dv)) {
                        throw new GuardsParseException("Invalid finite number: " + cleaned, lineNum);
                    }
                    return dv;
                }
                long lv = Long.parseLong(cleaned);
                if (lv >= Integer.MIN_VALUE && lv <= Integer.MAX_VALUE) {
                    return (int) lv;
                }
                return lv;
            } catch (NumberFormatException ex) {
                throw new GuardsParseException("Invalid numeric scalar: " + cleaned, lineNum);
            }
        }
        return unquoteString(cleaned, lineNum);
    }

    private static boolean isPlainAsciiNumber(String s) {
        if (s.isEmpty()) {
            return false;
        }
        int i = 0;
        if (s.charAt(0) == '-') {
            if (s.length() == 1) {
                return false;
            }
            i = 1;
        }
        int digitsBefore = 0;
        while (i < s.length() && s.charAt(i) >= '0' && s.charAt(i) <= '9') {
            digitsBefore++;
            i++;
        }
        if (digitsBefore == 0) {
            return false;
        }
        if (i == s.length()) {
            return true;
        }
        if (s.charAt(i) != '.') {
            return false;
        }
        i++;
        int digitsAfter = 0;
        while (i < s.length() && s.charAt(i) >= '0' && s.charAt(i) <= '9') {
            digitsAfter++;
            i++;
        }
        return digitsAfter > 0 && i == s.length();
    }

    private static int countLeadingSpaces(String s) {
        int i = 0;
        while (i < s.length() && s.charAt(i) == ' ') {
            i++;
        }
        return i;
    }

    static String normalizePosixPath(String filePath) {
        String raw = filePath.replace('\\', '/');
        boolean isAbs = raw.startsWith("/");
        String[] segments = raw.split("/", -1);
        List<String> stack = new ArrayList<>();
        for (String seg : segments) {
            if (seg.isEmpty() || ".".equals(seg)) {
                continue;
            }
            if ("..".equals(seg)) {
                if (!stack.isEmpty() && !"..".equals(stack.get(stack.size() - 1))) {
                    stack.remove(stack.size() - 1);
                } else if (!isAbs) {
                    stack.add("..");
                }
            } else {
                stack.add(seg);
            }
        }
        return String.join("/", stack);
    }

    // Keep the slash on anchored names so another pass preserves their scope.
    private static String normalizeDenyPattern(String pattern) {
        String norm = pattern.replace('\\', '/');
        if (norm.startsWith("./")) {
            while (norm.startsWith("./")) {
                norm = norm.substring(2);
            }
            norm = "/" + norm;
        }
        boolean folder = norm.length() > 1 && norm.endsWith("/");
        String name = folder ? norm.substring(0, norm.length() - 1) : norm;
        if (!norm.isEmpty() && name.indexOf('/') == -1) {
            norm = "**/" + norm;
        }
        if (folder) {
            return (norm.startsWith("/") ? norm.substring(1) : norm) + "**";
        }
        return norm;
    }

    private static String foldAscii(String value) {
        char[] chars = value.toCharArray();
        for (int i = 0; i < chars.length; i++) {
            if (chars[i] >= 'A' && chars[i] <= 'Z') chars[i] += 'a' - 'A';
        }
        return new String(chars);
    }

    // On a mismatch only the most recent star needs to absorb another character.
    private static boolean matchName(int[] pattern, int[] name) {
        int p = 0, i = 0, star = -1, retry = 0;
        while (i < name.length) {
            if (p < pattern.length && pattern[p] == '*') {
                star = p++;
                retry = i;
            } else if (p < pattern.length && (pattern[p] == '?' || pattern[p] == name[i])) {
                p++;
                i++;
            } else if (star >= 0) {
                p = star + 1;
                i = ++retry;
            } else {
                return false;
            }
        }
        while (p < pattern.length && pattern[p] == '*') p++;
        return p == pattern.length;
    }

    private static boolean matchesPath(String pattern, int[][] names, String suffix) {
        // reachable[j] means the pattern so far fits the first j names.
        int n = names.length;
        boolean[] reachable = new boolean[n + 1];
        reachable[0] = true;
        String[] parts = (pattern.startsWith("/") ? pattern.substring(1) : pattern).split("/");
        for (int k = 0; k < parts.length; k++) {
            if (parts[k].equals("**")) {
                // A final ** needs a descendant, including for the short form dir/.
                if (k == parts.length - 1) {
                    for (int j = 0; j < n; j++) {
                        if (reachable[j]) return true;
                    }
                    return false;
                }
                for (int j = 1; j <= n; j++) reachable[j] |= reachable[j - 1];
            } else {
                int[] glob = parts[k].codePoints().toArray();
                for (int j = n; j > 0; j--) {
                    reachable[j] = reachable[j - 1] && matchName(glob, names[j - 1]);
                }
                reachable[0] = false;
            }
        }
        // A closed folder also closes examples under it.
        for (int j = 1; j < n; j++) {
            if (reachable[j]) return true;
        }
        return reachable[n] && pattern.endsWith(suffix);
    }

    private static Set<String> buildAllCategories() {
        LinkedHashSet<String> all = new LinkedHashSet<>();
        all.addAll(SECRET_CATEGORIES);
        all.addAll(FINANCIAL_CATEGORIES);
        all.addAll(CLINICAL_CATEGORIES);
        all.addAll(PERSONAL_CATEGORIES);
        all.add("CUSTOM_DENYLIST");
        return Set.copyOf(all);
    }
}
