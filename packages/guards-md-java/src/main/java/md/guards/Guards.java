package md.guards;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Primary static API for parsing, merging, and enforcing {@code GUARDS.md} 1.0 policies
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

    /** Built-in {@code actions} identifiers in GUARDS.md 1.0. */
    public static final List<String> BUILTIN_ACTION_NAMES =
            List.of(
                    "send_email",
                    "send_message",
                    "post_public",
                    "deploy",
                    "publish_package",
                    "spend_money",
                    "delete_data");

    /** Canonical starter {@code GUARDS.md} 1.0 template written by {@code init}. */
    public static final String CANONICAL_GUARDS_MD =
            "---\n"
                    + "guards_spec: \"1.0\"\n"
                    + "mode: enforce\n"
                    + "pii_redaction:\n"
                    + "  deny_paths:\n"
                    + "    - \"**/.env\"\n"
                    + "    - \"**/.env.*\"\n"
                    + "    - \"**/*.pem\"\n"
                    + "    - \"**/*.key\"\n"
                    + "    - \"**/*id_rsa*\"\n"
                    + "    - \"**/*id_ed25519*\"\n"
                    + "    - \"**/*id_ecdsa*\"\n"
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
                    "issuer",
                    "standard",
                    "license",
                    "mode",
                    "preset",
                    "allow_subdir_relax",
                    "boundaries",
                    "pii_redaction",
                    "premise_guard",
                    "actions");
    private static final Set<String> VALID_ACTION_DECISIONS = Set.of("ask", "deny");
    private static final Set<String> VALID_ACTION_RULE_KEYS =
            Set.of("decision", "tools", "commands", "review");
    private static final Set<String> BUILTIN_ACTION_SET = Set.copyOf(BUILTIN_ACTION_NAMES);
    private static final Map<String, Integer> ACTION_DECISION_RANK = Map.of("ask", 1, "deny", 2);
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
     * Strictly parses a {@code GUARDS.md} 1.0 document and validates its YAML frontmatter.
     *
     * <p>Fails closed by throwing {@link GuardsParseException} on missing or unclosed frontmatter
     * delimiters, unsupported {@code guards_spec} versions, duplicate or unknown keys, prototype
     * pollution keys, or out-of-range numeric parameters.
     *
     * @param markdown Complete UTF-8 {@code GUARDS.md} file content
     * @return Validated immutable {@link GuardsPolicy}
     * @throws GuardsParseException When frontmatter is invalid or unsupported
     */
    @SuppressWarnings("unchecked")
    public static GuardsPolicy parsePolicy(String markdown) throws GuardsParseException {
        if (markdown == null) {
            throw new GuardsParseException("Expected GUARDS.md string content", 1);
        }
        String normalized = markdown.replace("\r\n", "\n");
        String[] lines = normalized.split("\n", -1);
        if (lines.length == 0 || !lines[0].trim().equals("---")) {
            throw new GuardsParseException("Missing opening YAML frontmatter delimiter \"---\"", 1);
        }

        int endIdx = -1;
        for (int i = 1; i < lines.length; i++) {
            if (lines[i].trim().equals("---")) {
                endIdx = i;
                break;
            }
        }
        if (endIdx == -1) {
            throw new GuardsParseException("Missing closing YAML frontmatter delimiter \"---\"");
        }

        Map<String, Object> root = new LinkedHashMap<>();
        Set<String> seenPaths = new HashSet<>();
        String currentSection = null;
        String currentSubMap = null;
        List<Object> currentListTarget = null;
        int currentListIndent = 0;
        boolean inDenyPaths = false;

        for (int i = 1; i < endIdx; i++) {
            int lineNum = i + 1;
            String rawLine = lines[i];
            String trimmed = rawLine.trim();
            if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                continue;
            }

            int indent = countLeadingSpaces(rawLine);
            if (indent < rawLine.length() && rawLine.charAt(indent) == '\t') {
                throw new GuardsParseException(
                        "Indentation must use spaces rather than tabs", lineNum);
            }
            if (indent % 2 != 0) {
                throw new GuardsParseException(
                        "Indentation must use multiples of 2 spaces", lineNum);
            }

            if (trimmed.startsWith("- ") || trimmed.equals("-")) {
                if (currentListTarget == null
                        || trimmed.equals("-")
                        || (indent != currentListIndent && indent != currentListIndent + 2)) {
                    throw new GuardsParseException(
                            "Unexpected list item without a parent key", lineNum);
                }
                Object itemVal = inDenyPaths
                        ? parseListString(stripInlineComment(trimmed.substring(2)), lineNum, true)
                        : parseScalar(trimmed.substring(2), lineNum);
                if (!(itemVal instanceof String)) {
                    throw new GuardsParseException("Block list items must be strings", lineNum);
                }
                currentListTarget.add(itemVal);
                continue;
            }

            currentListTarget = null;
            inDenyPaths = false;
            int colonIdx = trimmed.indexOf(':');
            if (colonIdx <= 0) {
                throw new GuardsParseException(
                        "Malformed key-value line \"" + trimmed + "\"", lineNum);
            }

            String key = unquoteString(trimmed.substring(0, colonIdx).trim(), lineNum);
            if (FORBIDDEN_KEYS.contains(key)) {
                throw new GuardsParseException("Forbidden key \"" + key + "\"", lineNum);
            }
            String rest = stripInlineComment(trimmed.substring(colonIdx + 1));

            if (indent == 0) {
                currentSection = null;
                currentSubMap = null;
                if (!seenPaths.add(key)) {
                    throw new GuardsParseException("Duplicate key \"" + key + "\"", lineNum);
                }
                if (rest.isEmpty()) {
                    root.put(key, new LinkedHashMap<String, Object>());
                    currentSection = key;
                } else if ("{}".equals(rest)) {
                    root.put(key, new LinkedHashMap<String, Object>());
                } else {
                    root.put(key, "guards_spec".equals(key)
                            ? unquoteString(rest, lineNum)
                            : parseScalar(rest, lineNum));
                }
            } else if (indent == 2) {
                if (currentSection == null
                        || !(root.get(currentSection) instanceof Map<?, ?>)) {
                    throw new GuardsParseException(
                            "Indented key \"" + key + "\" has no parent section", lineNum);
                }
                currentSubMap = null;
                Map<String, Object> parentObj = (Map<String, Object>) root.get(currentSection);
                String pathKey = currentSection + "." + key;
                if (!seenPaths.add(pathKey)) {
                    throw new GuardsParseException("Duplicate key \"" + pathKey + "\"", lineNum);
                }
                if (rest.isEmpty()) {
                    if ("vault_allow_tools".equals(key) || "actions".equals(currentSection)) {
                        parentObj.put(key, new LinkedHashMap<String, Object>());
                        currentSubMap = key;
                    } else {
                        List<Object> arr = new ArrayList<>();
                        parentObj.put(key, arr);
                        currentListTarget = arr;
                        currentListIndent = 2;
                        inDenyPaths = "deny_paths".equals(key);
                    }
                } else if ("{}".equals(rest)) {
                    parentObj.put(key, new LinkedHashMap<String, Object>());
                } else {
                    parentObj.put(key, parseScalar(rest, lineNum, "deny_paths".equals(key)));
                }
            } else if (indent == 4) {
                if (currentSection == null || currentSubMap == null) {
                    throw new GuardsParseException(
                            "Deeply indented key \"" + key + "\" has no nested map parent",
                            lineNum);
                }
                Map<String, Object> sectionObj = (Map<String, Object>) root.get(currentSection);
                Map<String, Object> subObj = (Map<String, Object>) sectionObj.get(currentSubMap);
                String toolKey = unquoteString(key, lineNum);
                if (FORBIDDEN_KEYS.contains(toolKey)) {
                    throw new GuardsParseException(
                            "Forbidden tool key \"" + toolKey + "\"", lineNum);
                }
                String pathKey = currentSection + "." + currentSubMap + "." + toolKey;
                if (!seenPaths.add(pathKey)) {
                    throw new GuardsParseException("Duplicate key \"" + pathKey + "\"", lineNum);
                }
                if (rest.isEmpty()) {
                    List<Object> arr = new ArrayList<>();
                    subObj.put(toolKey, arr);
                    currentListTarget = arr;
                    currentListIndent = 4;
                } else {
                    subObj.put(toolKey, parseScalar(rest, lineNum));
                }
            } else {
                throw new GuardsParseException(
                        "Maximum nesting depth (4 spaces) exceeded", lineNum);
            }
        }

        return validateRoot(root);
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
        return parsePolicy(Files.readString(path, StandardCharsets.UTF_8));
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
     * Merges a parent and child directory {@link GuardsPolicy} using strict monotonic tightening.
     *
     * <p>Unless the parent explicitly sets {@code allow_subdir_relax: true}, child policies can
     * only tighten enforcement modes, boundary ranks, streaming windows, {@code deny_paths},
     * custom denylists, and {@code vault_allow_tools} intersections.
     *
     * @param parent Ancestor directory policy
     * @param child Subdirectory policy
     * @return Effective merged {@link GuardsPolicy}
     */
    public static GuardsPolicy mergePolicies(GuardsPolicy parent, GuardsPolicy child) {
        Objects.requireNonNull(parent, "parent");
        Objects.requireNonNull(child, "child");

        boolean allowRelax = parent.allowSubdirRelax() && child.allowSubdirRelax();
        if (parent.allowSubdirRelax()) {
            return new GuardsPolicy(
                    child.guardsSpec(),
                    child.issuer(),
                    child.standard(),
                    child.license(),
                    child.mode(),
                    child.preset(),
                    allowRelax,
                    child.boundaries(),
                    child.piiRedaction(),
                    child.premiseGuard(),
                    child.actions());
        }

        GuardsPolicy.Boundaries pb = parent.boundaries();
        GuardsPolicy.Boundaries cb = child.boundaries();
        GuardsPolicy.PiiRedaction pp = parent.piiRedaction();
        GuardsPolicy.PiiRedaction cp = child.piiRedaction();
        GuardsPolicy.PremiseGuard pgP = parent.premiseGuard();
        GuardsPolicy.PremiseGuard pgC = child.premiseGuard();

        Set<String> parentAllowSet = new HashSet<>(pp.allowlist());
        List<String> mergedAllowlist = new ArrayList<>();
        for (String entry : cp.allowlist()) {
            if (parentAllowSet.contains(entry)) {
                mergedAllowlist.add(entry);
            }
        }

        Map<String, List<String>> vaultAllow = new LinkedHashMap<>();
        for (Map.Entry<String, List<String>> entry : pp.vaultAllowTools().entrySet()) {
            String tool = entry.getKey();
            if (!cp.vaultAllowTools().containsKey(tool)) {
                continue;
            }
            Set<String> childKeys = new HashSet<>(cp.vaultAllowTools().get(tool));
            List<String> inter = new ArrayList<>();
            for (String k : entry.getValue()) {
                if (childKeys.contains(k)) {
                    inter.add(k);
                }
            }
            if (!inter.isEmpty()) {
                vaultAllow.put(tool, inter);
            }
        }

        List<String> mergedCategories = null;
        if (pp.categories() != null || cp.categories() != null) {
            mergedCategories =
                    GuardsPolicy.unionPreserve(
                            GuardsPolicy.expandCategoriesForMerge(pp),
                            GuardsPolicy.expandCategoriesForMerge(cp));
        }

        GuardsPolicy.PiiRedaction mergedPii =
                new GuardsPolicy.PiiRedaction(
                        pp.enabled() || cp.enabled(),
                        GuardsPolicy.unionPreserve(pp.presets(), cp.presets()),
                        mergedCategories,
                        pp.style(),
                        pp.codeDiffImmunity() && cp.codeDiffImmunity(),
                        Math.max(pp.holdbackChars(), cp.holdbackChars()),
                        Math.max(pp.maxTokenChars(), cp.maxTokenChars()),
                        Math.max(pp.maxBlockChars(), cp.maxBlockChars()),
                        pp.vaultEnabled() && cp.vaultEnabled(),
                        vaultAllow,
                        GuardsPolicy.unionPreserve(pp.denyPaths(), cp.denyPaths()),
                        mergedAllowlist,
                        GuardsPolicy.unionPreserve(pp.denylist(), cp.denylist()));

        GuardsPolicy.Boundaries mergedBoundaries =
                new GuardsPolicy.Boundaries(
                        stricter(pb.input(), cb.input(), TEXT_BOUNDARY_RANK),
                        stricterToolCall(pb.toolCall(), cb.toolCall()),
                        stricter(pb.toolOutput(), cb.toolOutput(), TEXT_BOUNDARY_RANK),
                        stricter(pb.streamOutput(), cb.streamOutput(), TEXT_BOUNDARY_RANK),
                        stricter(pb.memoryWrite(), cb.memoryWrite(), MEMORY_WRITE_BOUNDARY_RANK));

        GuardsPolicy.PremiseGuard mergedPremise =
                new GuardsPolicy.PremiseGuard(
                        pgP.enabled() || pgC.enabled(),
                        pgP.cueGate() && pgC.cueGate(),
                        Math.min(pgP.minConfidence(), pgC.minConfidence()),
                        ("deny".equals(pgP.revisions()) || "deny".equals(pgC.revisions()))
                                ? "deny"
                                : "allow",
                        pgP.failOpen() && pgC.failOpen());

        String mergedMode =
                ("enforce".equals(parent.mode()) || "enforce".equals(child.mode()))
                        ? "enforce"
                        : "dry-run";
        String mergedPreset = "custom".equals(child.preset()) ? "custom" : parent.preset();

        return new GuardsPolicy(
                "1.0",
                parent.issuer(),
                parent.standard(),
                parent.license(),
                mergedMode,
                mergedPreset,
                false,
                mergedBoundaries,
                mergedPii,
                mergedPremise,
                mergeActionMaps(parent.actions(), child.actions()));
    }

    private static Map<String, GuardsPolicy.ActionRule> mergeActionMaps(
            Map<String, GuardsPolicy.ActionRule> parentActions,
            Map<String, GuardsPolicy.ActionRule> childActions) {
        Map<String, GuardsPolicy.ActionRule> out = new LinkedHashMap<>();
        Set<String> allKeys = new LinkedHashSet<>();
        allKeys.addAll(parentActions.keySet());
        allKeys.addAll(childActions.keySet());
        for (String key : allKeys) {
            if (FORBIDDEN_KEYS.contains(key)) {
                continue;
            }
            GuardsPolicy.ActionRule pRule = parentActions.get(key);
            GuardsPolicy.ActionRule cRule = childActions.get(key);
            if (pRule != null && cRule == null) {
                out.put(key, pRule);
            } else if (pRule == null && cRule != null) {
                out.put(key, cRule);
            } else if (pRule != null) {
                String dec =
                        ACTION_DECISION_RANK.getOrDefault(pRule.decision(), 0)
                                        >= ACTION_DECISION_RANK.getOrDefault(cRule.decision(), 0)
                                ? pRule.decision()
                                : cRule.decision();
                out.put(
                        key,
                        new GuardsPolicy.ActionRule(
                                dec,
                                GuardsPolicy.unionPreserve(pRule.tools(), cRule.tools()),
                                GuardsPolicy.unionPreserve(pRule.commands(), cRule.commands()),
                                GuardsPolicy.unionPreserve(pRule.review(), cRule.review())));
            }
        }
        return out;
    }

    /**
     * Checks whether a repository-relative or absolute file path matches any {@code deny_paths}
     * glob pattern (case-insensitive, with POSIX and Windows path normalization).
     *
     * @param filePath File path to test
     * @param patterns Glob patterns from {@code pii_redaction.deny_paths}
     * @return {@code true} if {@code filePath} matches at least one pattern
     */
    public static boolean matchDenyPath(String filePath, List<String> patterns) {
        if (filePath == null || patterns == null || patterns.isEmpty()) {
            return false;
        }
        String norm = normalizePosixPath(filePath);
        for (String pat : patterns) {
            if (pat != null && globToRegex(pat).matcher(norm).matches()) {
                return true;
            }
        }
        return false;
    }

    /**
     * Checks whether a filesystem {@link Path} or its resolved symbolic-link target matches any
     * {@code deny_paths} glob pattern relative to {@code repoRoot}.
     *
     * @param filePath Filesystem path to inspect (need not exist on disk yet)
     * @param repoRoot Workspace or repository root directory used to relativize resolved paths
     * @param patterns Glob patterns from {@code pii_redaction.deny_paths}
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
        if (matchDenyPath(lexRel, patterns) || matchDenyPath(filePath.toString(), patterns)) {
            return true;
        }

        if (Files.isSymbolicLink(absFile)) {
            try {
                Path rawTarget = Files.readSymbolicLink(absFile);
                if (matchDenyPath(rawTarget.toString(), patterns)) {
                    return true;
                }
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
                        String val = stripWrappingQuotes(t.substring(5).trim());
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
            denyBlock
                    .append("    - \"")
                    .append(escapeDoubleQuotedYaml(denyPaths.get(i)))
                    .append('"');
        }
        if (body.isEmpty()) {
            body =
                    "# Guardrails for this repository\n\n"
                            + "Never print a value from a file that `deny_paths` matches.";
        }
        return "---\n"
                + "guards_spec: \"1.0\"\n"
                + "mode: "
                + mode
                + "\n"
                + "boundaries:\n"
                + "  input: redact\n"
                + "  tool_call: block_secrets\n"
                + "  tool_output: redact\n"
                + "  stream_output: redact\n"
                + "  memory_write: verify_and_redact\n"
                + "pii_redaction:\n"
                + "  presets: [secrets, pii, financial, clinical]\n"
                + "  deny_paths:\n"
                + denyBlock
                + "\n"
                + "---\n\n"
                + body
                + "\n";
    }

    @SuppressWarnings("unchecked")
    private static GuardsPolicy validateRoot(Map<String, Object> root) {
        for (String topKey : root.keySet()) {
            if (FORBIDDEN_KEYS.contains(topKey)) {
                throw new GuardsParseException("Forbidden key \"" + topKey + "\"");
            }
            if (!VALID_TOP_KEYS.contains(topKey)) {
                throw new GuardsParseException("Unknown top-level key \"" + topKey + "\"");
            }
        }

        if (root.containsKey("$schema")) {
            Object schemaObj = root.get("$schema");
            if (!(schemaObj instanceof String s) || s.trim().isEmpty()) {
                throw new GuardsParseException("Expected non-empty string for $schema");
            }
        }

        if (!root.containsKey("guards_spec")) {
            throw new GuardsParseException("Missing required guards_spec: \"1.0\"");
        }
        Object specObj = root.get("guards_spec");
        String specStr = (specObj instanceof Boolean) ? "" : String.valueOf(specObj);
        if (!"1.0".equals(specStr)) {
            throw new GuardsParseException(
                    "Unsupported guards_spec version \"" + specObj + "\" (expected \"1.0\")");
        }

        GuardsPolicy defaults = GuardsPolicy.defaultPolicy();
        String issuer = defaults.issuer();
        if (root.get("issuer") instanceof String s && !s.trim().isEmpty()) {
            issuer = s.trim();
        }
        String standard = defaults.standard();
        if (root.get("standard") instanceof String s && !s.trim().isEmpty()) {
            standard = s.trim();
        }
        String license = defaults.license();
        if (root.get("license") instanceof String s && !s.trim().isEmpty()) {
            license = s.trim();
        }

        String mode = defaults.mode();
        if (root.containsKey("mode")) {
            Object mObj = root.get("mode");
            if (!(mObj instanceof String ms)
                    || (!"enforce".equals(ms) && !"dry-run".equals(ms))) {
                throw new GuardsParseException("Invalid mode \"" + mObj + "\"");
            }
            mode = ms;
        }

        String preset = defaults.preset();
        if (root.containsKey("preset")) {
            Object pObj = root.get("preset");
            if (!(pObj instanceof String ps)
                    || !Set.of(
                                    "coding-agent",
                                    "support-vault",
                                    "clinical-building-block",
                                    "custom")
                            .contains(ps)) {
                throw new GuardsParseException("Invalid preset \"" + pObj + "\"");
            }
            preset = ps;
        }

        boolean allowSubdirRelax = defaults.allowSubdirRelax();
        if (root.containsKey("allow_subdir_relax")) {
            allowSubdirRelax =
                    expectBool(root.get("allow_subdir_relax"), "allow_subdir_relax", 1);
        }

        GuardsPolicy.Boundaries bDef = defaults.boundaries();
        String bInput = bDef.input();
        String bToolCall = bDef.toolCall();
        String bToolOutput = bDef.toolOutput();
        String bStreamOutput = bDef.streamOutput();
        String bMemoryWrite = bDef.memoryWrite();

        if (root.containsKey("boundaries")) {
            Object bRaw = root.get("boundaries");
            if (!(bRaw instanceof Map<?, ?>)) {
                throw new GuardsParseException("boundaries must be a mapping");
            }
            Map<String, Object> bMap = (Map<String, Object>) bRaw;
            for (String bKey : bMap.keySet()) {
                if (!VALID_BOUNDARY_KEYS.contains(bKey)) {
                    throw new GuardsParseException("Unknown boundaries key \"" + bKey + "\"");
                }
            }
            if (bMap.containsKey("input")) {
                bInput = expectRankAction(bMap.get("input"), TEXT_BOUNDARY_RANK, "input");
            }
            if (bMap.containsKey("tool_call")) {
                bToolCall =
                        expectRankAction(
                                bMap.get("tool_call"), TOOL_CALL_BOUNDARY_RANK, "tool_call");
            }
            if (bMap.containsKey("tool_output")) {
                bToolOutput =
                        expectRankAction(
                                bMap.get("tool_output"), TEXT_BOUNDARY_RANK, "tool_output");
            }
            if (bMap.containsKey("stream_output")) {
                bStreamOutput =
                        expectRankAction(
                                bMap.get("stream_output"), TEXT_BOUNDARY_RANK, "stream_output");
            }
            if (bMap.containsKey("memory_write")) {
                bMemoryWrite =
                        expectRankAction(
                                bMap.get("memory_write"),
                                MEMORY_WRITE_BOUNDARY_RANK,
                                "memory_write");
            }
        }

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
        Map<String, List<String>> pVaultAllow = pDef.vaultAllowTools();
        List<String> pDenyPaths = pDef.denyPaths();
        List<String> pAllowlist = pDef.allowlist();
        List<String> pDenylist = pDef.denylist();

        if (root.containsKey("pii_redaction")) {
            Object pRaw = root.get("pii_redaction");
            if (!(pRaw instanceof Map<?, ?>)) {
                throw new GuardsParseException("pii_redaction must be a mapping");
            }
            Map<String, Object> pii = (Map<String, Object>) pRaw;
            for (String pKey : pii.keySet()) {
                if (!VALID_PII_KEYS.contains(pKey)) {
                    throw new GuardsParseException("Unknown pii_redaction key \"" + pKey + "\"");
                }
            }
            if (pii.containsKey("enabled")) {
                pEnabled = expectBool(pii.get("enabled"), "pii_redaction.enabled", 1);
            }
            if (pii.containsKey("presets")) {
                List<String> items =
                        expectStrList(pii.get("presets"), "pii_redaction.presets", 1);
                for (String item : items) {
                    if (!VALID_PRESETS.contains(item)) {
                        throw new GuardsParseException("Unknown PII preset \"" + item + "\"");
                    }
                }
                pPresets = items;
            }
            if (pii.containsKey("categories")) {
                List<String> items =
                        expectStrList(pii.get("categories"), "pii_redaction.categories", 1);
                for (String item : items) {
                    if (!ALL_CATEGORIES.contains(item)) {
                        throw new GuardsParseException("Unknown PII category \"" + item + "\"");
                    }
                }
                pCategories = items;
            }
            if (pii.containsKey("style")) {
                Object stObj = pii.get("style");
                if (!(stObj instanceof String st) || !VALID_STYLES.contains(st)) {
                    throw new GuardsParseException("Unknown redaction style \"" + stObj + "\"");
                }
                pStyle = st;
            }
            if (pii.containsKey("code_diff_immunity")) {
                pCodeDiffImmunity =
                        expectBool(
                                pii.get("code_diff_immunity"),
                                "pii_redaction.code_diff_immunity",
                                1);
            }
            if (pii.containsKey("holdback_chars")) {
                int hb = expectPosInt(pii.get("holdback_chars"), "pii_redaction.holdback_chars", 1);
                if (hb < 64 || hb > 1024) {
                    throw new GuardsParseException(
                            "pii_redaction.holdback_chars must be in [64, 1024]");
                }
                pHoldback = hb;
            }
            if (pii.containsKey("max_token_chars")) {
                int mt =
                        expectPosInt(
                                pii.get("max_token_chars"), "pii_redaction.max_token_chars", 1);
                if (mt < 64 || mt > 16384) {
                    throw new GuardsParseException(
                            "pii_redaction.max_token_chars must be in [64, 16384]");
                }
                pMaxToken = mt;
            }
            if (pii.containsKey("max_block_chars")) {
                int mb =
                        expectPosInt(
                                pii.get("max_block_chars"), "pii_redaction.max_block_chars", 1);
                if (mb < 256 || mb > 65536) {
                    throw new GuardsParseException(
                            "pii_redaction.max_block_chars must be in [256, 65536]");
                }
                pMaxBlock = mb;
            }
            if (pii.containsKey("vault_enabled")) {
                pVaultEnabled =
                        expectBool(pii.get("vault_enabled"), "pii_redaction.vault_enabled", 1);
            }
            if (pii.containsKey("vault_allow_tools")) {
                Object vat = pii.get("vault_allow_tools");
                if (vat instanceof List<?> list) {
                    if (!list.isEmpty()) {
                        throw new GuardsParseException(
                                "pii_redaction.vault_allow_tools must map tool names to explicit argument-key arrays");
                    }
                    pVaultAllow = Map.of();
                } else if (vat instanceof Map<?, ?> vatMap) {
                    Map<String, List<String>> allowMap = new LinkedHashMap<>();
                    for (Map.Entry<?, ?> entry : vatMap.entrySet()) {
                        String toolName = String.valueOf(entry.getKey());
                        if (FORBIDDEN_KEYS.contains(toolName)) {
                            throw new GuardsParseException(
                                    "Forbidden tool key \"" + toolName + "\"");
                        }
                        allowMap.put(
                                toolName,
                                expectStrList(
                                        entry.getValue(),
                                        "pii_redaction.vault_allow_tools." + toolName,
                                        1));
                    }
                    pVaultAllow = allowMap;
                } else {
                    throw new GuardsParseException("Invalid pii_redaction.vault_allow_tools map");
                }
            }
            if (pii.containsKey("deny_paths")) {
                pDenyPaths = expectStrList(pii.get("deny_paths"), "pii_redaction.deny_paths", 1);
                pDenyPaths.replaceAll(Guards::normalizeDenyPattern);
            }
            if (pii.containsKey("allowlist")) {
                pAllowlist = expectStrList(pii.get("allowlist"), "pii_redaction.allowlist", 1);
            }
            if (pii.containsKey("denylist")) {
                List<String> dl = expectStrList(pii.get("denylist"), "pii_redaction.denylist", 1);
                for (String term : dl) {
                    int termCp = CodePoints.count(term);
                    if (termCp > pMaxToken) {
                        throw new GuardsParseException(
                                "pii_redaction.denylist literal length ("
                                        + termCp
                                        + ") exceeds max_token_chars ("
                                        + pMaxToken
                                        + ")");
                    }
                }
                pDenylist = dl;
            }
        }

        GuardsPolicy.PremiseGuard pgDef = defaults.premiseGuard();
        boolean pgEnabled = pgDef.enabled();
        boolean pgCueGate = pgDef.cueGate();
        double pgMinConfidence = pgDef.minConfidence();
        String pgRevisions = pgDef.revisions();
        boolean pgFailOpen = pgDef.failOpen();

        if (root.containsKey("premise_guard")) {
            Object pgRaw = root.get("premise_guard");
            if (!(pgRaw instanceof Map<?, ?>)) {
                throw new GuardsParseException("premise_guard must be a mapping");
            }
            Map<String, Object> pg = (Map<String, Object>) pgRaw;
            for (String pgKey : pg.keySet()) {
                if (!VALID_PREMISE_KEYS.contains(pgKey)) {
                    throw new GuardsParseException("Unknown premise_guard key \"" + pgKey + "\"");
                }
            }
            if (pg.containsKey("enabled")) {
                pgEnabled = expectBool(pg.get("enabled"), "premise_guard.enabled", 1);
            }
            if (pg.containsKey("cue_gate")) {
                pgCueGate = expectBool(pg.get("cue_gate"), "premise_guard.cue_gate", 1);
            }
            if (pg.containsKey("min_confidence")) {
                Object mcObj = pg.get("min_confidence");
                if (!(mcObj instanceof Number num)) {
                    throw new GuardsParseException(
                            "premise_guard.min_confidence must be in [0, 1]");
                }
                double mc = num.doubleValue();
                if (Double.isNaN(mc) || mc < 0.0 || mc > 1.0) {
                    throw new GuardsParseException(
                            "premise_guard.min_confidence must be in [0, 1]");
                }
                pgMinConfidence = mc;
            }
            if (pg.containsKey("revisions")) {
                Object revObj = pg.get("revisions");
                if (!(revObj instanceof String rev)
                        || (!"allow".equals(rev) && !"deny".equals(rev))) {
                    throw new GuardsParseException(
                            "Invalid premise_guard.revisions \"" + revObj + "\"");
                }
                pgRevisions = rev;
            }
            if (pg.containsKey("fail_open")) {
                pgFailOpen = expectBool(pg.get("fail_open"), "premise_guard.fail_open", 1);
            }
        }

        Map<String, GuardsPolicy.ActionRule> parsedActions = new LinkedHashMap<>();
        if (root.containsKey("actions")) {
            Object aRaw = root.get("actions");
            if (!(aRaw instanceof Map<?, ?> rawMap)) {
                throw new GuardsParseException("actions must be a mapping");
            }
            for (Map.Entry<?, ?> entry : rawMap.entrySet()) {
                String actName = String.valueOf(entry.getKey());
                if (actName.isEmpty() || FORBIDDEN_KEYS.contains(actName)) {
                    throw new GuardsParseException(
                            "Forbidden or empty action key \"" + actName + "\"");
                }
                Object rawRule = entry.getValue();
                if (rawRule instanceof String dec) {
                    if (!VALID_ACTION_DECISIONS.contains(dec)) {
                        throw new GuardsParseException(
                                "Invalid action decision \""
                                        + dec
                                        + "\" for actions."
                                        + actName
                                        + " (expected \"ask\" or \"deny\")");
                    }
                    if (!BUILTIN_ACTION_SET.contains(actName)) {
                        throw new GuardsParseException(
                                "Unknown built-in action \""
                                        + actName
                                        + "\"; custom actions must specify { decision, tools } or { decision, commands }");
                    }
                    parsedActions.put(
                            actName,
                            new GuardsPolicy.ActionRule(dec, List.of(), List.of(), List.of()));
                } else if (rawRule instanceof Map<?, ?> ruleMap) {
                    for (Object rkObj : ruleMap.keySet()) {
                        String rk = String.valueOf(rkObj);
                        if (FORBIDDEN_KEYS.contains(rk)) {
                            throw new GuardsParseException(
                                    "Forbidden key \"" + rk + "\" in actions." + actName);
                        }
                        if (!VALID_ACTION_RULE_KEYS.contains(rk)) {
                            throw new GuardsParseException(
                                    "Unknown key \"" + rk + "\" in actions." + actName);
                        }
                    }
                    Object decObj = ruleMap.get("decision");
                    if (!(decObj instanceof String dec)
                            || !VALID_ACTION_DECISIONS.contains(dec)) {
                        throw new GuardsParseException(
                                "Invalid decision \""
                                        + decObj
                                        + "\" in actions."
                                        + actName
                                        + " (expected \"ask\" or \"deny\")");
                    }
                    List<String> tools =
                            parseActionPatternList(ruleMap, "tools", actName);
                    List<String> commands =
                            parseActionPatternList(ruleMap, "commands", actName);
                    List<String> review =
                            parseActionPatternList(ruleMap, "review", actName);
                    if (!BUILTIN_ACTION_SET.contains(actName)
                            && tools.isEmpty()
                            && commands.isEmpty()) {
                        throw new GuardsParseException(
                                "Custom action \""
                                        + actName
                                        + "\" must specify at least one pattern in tools or commands");
                    }
                    parsedActions.put(
                            actName,
                            new GuardsPolicy.ActionRule(dec, tools, commands, review));
                } else {
                    throw new GuardsParseException("Invalid rule for actions." + actName);
                }
            }
        }

        return new GuardsPolicy(
                "1.0",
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
                        pgEnabled, pgCueGate, pgMinConfidence, pgRevisions, pgFailOpen),
                parsedActions);
    }

    private static List<String> parseActionPatternList(
            Map<?, ?> ruleMap, String fieldName, String actName) {
        if (!ruleMap.containsKey(fieldName)) {
            return List.of();
        }
        String label = "actions." + actName + "." + fieldName;
        List<String> items = expectStrList(ruleMap.get(fieldName), label, 1);
        for (String item : items) {
            if (item.trim().isEmpty()) {
                throw new GuardsParseException(label + " entries must be non-empty strings");
            }
        }
        return items;
    }

    private static String expectRankAction(
            Object val, Map<String, Integer> rankMap, String field) {
        if (!(val instanceof String s) || !rankMap.containsKey(s)) {
            throw new GuardsParseException("Invalid boundaries." + field + " action \"" + val + "\"");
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
            throw new GuardsParseException("Expected string array for " + key, lineNum);
        }
        List<String> out = new ArrayList<>(list.size());
        for (Object item : list) {
            if (!(item instanceof String s)) {
                throw new GuardsParseException("Expected string array for " + key, lineNum);
            }
            out.add(s);
        }
        return out;
    }

    private static String stripInlineComment(String raw) {
        boolean inSingle = false;
        boolean inDouble = false;
        for (int i = 0; i < raw.length(); i++) {
            char ch = raw.charAt(i);
            if (inDouble && ch == '\\' && i + 1 < raw.length()) {
                i++;
                continue;
            }
            if (ch == '\'' && !inDouble) {
                inSingle = !inSingle;
            } else if (ch == '"' && !inSingle) {
                inDouble = !inDouble;
            } else if (ch == '#'
                    && !inSingle
                    && !inDouble
                    && (i == 0 || Character.isWhitespace(raw.charAt(i - 1)))) {
                return raw.substring(0, i).trim();
            }
        }
        return raw.trim();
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
                if (ch == '\\') {
                    if (i + 1 >= inner.length()) {
                        throw new GuardsParseException(
                                "Trailing backslash in double-quoted string", lineNum);
                    }
                    char next = inner.charAt(++i);
                    switch (next) {
                        case '"' -> sb.append('"');
                        case '\\' -> sb.append('\\');
                        case '/' -> sb.append('/');
                        case '0' -> sb.append('\0');
                        case 'a' -> sb.append('\u0007');
                        case 'b' -> sb.append('\b');
                        case 't' -> sb.append('\t');
                        case 'n' -> sb.append('\n');
                        case 'v' -> sb.append('\u000B');
                        case 'f' -> sb.append('\f');
                        case 'r' -> sb.append('\r');
                        case 'e' -> sb.append('\u001B');
                        case ' ' -> sb.append(' ');
                        case 'x' -> {
                            int cp = parseHexEscape(inner, i + 1, 2, lineNum);
                            sb.append((char) cp);
                            i += 2;
                        }
                        case 'u' -> {
                            int cp = parseHexEscape(inner, i + 1, 4, lineNum);
                            sb.append((char) cp);
                            i += 4;
                        }
                        case 'U' -> {
                            int cp = parseHexEscape(inner, i + 1, 8, lineNum);
                            if (!Character.isValidCodePoint(cp)) {
                                throw new GuardsParseException(
                                        "Invalid Unicode code point in \\U escape", lineNum);
                            }
                            sb.append(Character.toChars(cp));
                            i += 8;
                        }
                        default -> throw new GuardsParseException(
                                "Unsupported escape sequence '\\"
                                        + next
                                        + "' in double-quoted string",
                                lineNum);
                    }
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
            return val.substring(1, val.length() - 1).replace("''", "'");
        }
        return val;
    }

    private static int parseHexEscape(String inner, int start, int digits, int lineNum) {
        if (start + digits > inner.length()) {
            throw new GuardsParseException(
                    "Incomplete hexadecimal escape in double-quoted string", lineNum);
        }
        String hex = inner.substring(start, start + digits);
        for (int k = 0; k < hex.length(); k++) {
            char c = hex.charAt(k);
            boolean ok =
                    (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!ok) {
                throw new GuardsParseException(
                        "Invalid hexadecimal escape in double-quoted string", lineNum);
            }
        }
        return Integer.parseUnsignedInt(hex, 16);
    }

    private static String stripWrappingQuotes(String val) {
        if (val.length() >= 2
                && ((val.startsWith("\"") && val.endsWith("\""))
                        || (val.startsWith("'") && val.endsWith("'")))) {
            return val.substring(1, val.length() - 1);
        }
        return val;
    }

    private static final Pattern NON_STRING_PATTERN = Pattern.compile(
            "^(?:true|false|null|~|[-+]?(?:[0-9]+(?:\\.[0-9]*)?|\\.[0-9]+)(?:e[-+]?[0-9]+)?|0x[0-9a-f]+|0o[0-7]+|[-+]?\\.inf|\\.nan)$|^[\\[{]|^[^\"'].*:(?:[ \\t]|$)",
            Pattern.CASE_INSENSITIVE);

    private static String parseListString(String raw, int lineNum, boolean denyPaths) {
        if (denyPaths && (raw.isEmpty() || NON_STRING_PATTERN.matcher(raw).find())) {
            throw new GuardsParseException("Each deny_paths entry must be a string", lineNum);
        }
        return unquoteString(raw, lineNum);
    }

    private static Object parseScalar(String raw, int lineNum) {
        return parseScalar(raw, lineNum, false);
    }

    private static Object parseScalar(String raw, int lineNum, boolean denyPaths) {
        String cleaned = stripInlineComment(raw);
        if (cleaned.startsWith("[") && cleaned.endsWith("]")) {
            String inner = cleaned.substring(1, cleaned.length() - 1).trim();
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
                if (ch == '\'' && !inDouble) {
                    inSingle = !inSingle;
                    current.append(ch);
                } else if (ch == '"' && !inSingle) {
                    inDouble = !inDouble;
                    current.append(ch);
                } else if (ch == ',' && !inSingle && !inDouble) {
                    items.add(parseListString(current.toString().trim(), lineNum, denyPaths));
                    current.setLength(0);
                } else {
                    current.append(ch);
                }
            }
            if (inSingle || inDouble) {
                throw new GuardsParseException("Unterminated quote inside inline array", lineNum);
            }
            String tail = current.toString().trim();
            if (!tail.isEmpty()) {
                items.add(parseListString(tail, lineNum, denyPaths));
            }
            return items;
        }
        if ("true".equals(cleaned)) {
            return Boolean.TRUE;
        }
        if ("false".equals(cleaned)) {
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

    private static String stricter(String a, String b, Map<String, Integer> rank) {
        return rank.get(a) >= rank.get(b) ? a : b;
    }

    private static String stricterToolCall(String a, String b) {
        if (("block_secrets".equals(a) && "redact".equals(b))
                || ("redact".equals(a) && "block_secrets".equals(b))) {
            return "block";
        }
        return stricter(a, b, TOOL_CALL_BOUNDARY_RANK);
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

    // A pattern reads as in .gitignore: a name alone counts in every folder, a slash in front or inside ties it to the top, and one at
    // the end means the folder with everything in it. A single name at the top keeps its slash in front, so that reading the result
    // again changes nothing.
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
            norm += "**";
        }
        int first = 0;
        while (first < norm.length() && norm.charAt(first) == '/') {
            first++;
        }
        norm = norm.substring(first);
        return norm.indexOf('/') == -1 ? "/" + norm : norm;
    }

    private static Pattern globToRegex(String pattern) {
        String norm = normalizeDenyPattern(pattern);
        if (norm.startsWith("/")) {
            norm = norm.substring(1);
        }
        StringBuilder out = new StringBuilder("^");
        int i = 0;
        int n = norm.length();
        while (i < n) {
            if (norm.startsWith("**/", i)) {
                out.append("(?:[\\s\\S]*/)?");
                i += 3;
            } else if (norm.startsWith("**", i)) {
                out.append("[\\s\\S]*");
                i += 2;
            } else if (norm.charAt(i) == '*') {
                out.append("[^/]*");
                i++;
            } else if (norm.charAt(i) == '?') {
                out.append("[^/]");
                i++;
            } else {
                char ch = norm.charAt(i);
                if ("\\.+^${}()|[]".indexOf(ch) >= 0) {
                    out.append('\\');
                }
                out.append(ch);
                i++;
            }
        }
        out.append('$');
        return Pattern.compile(out.toString(), Pattern.CASE_INSENSITIVE);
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
