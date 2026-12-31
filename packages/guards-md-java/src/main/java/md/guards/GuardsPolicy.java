package md.guards;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Immutable parsed {@code GUARDS.md} 1.0 policy configuration.
 *
 * @param guardsSpec Specification version string ({@code "1.0"})
 * @param issuer Policy issuer identifier
 * @param standard Guardrail standard identifier
 * @param license Policy license identifier
 * @param mode Enforcement mode ({@code "enforce"} or {@code "dry-run"})
 * @param preset Top-level policy preset name
 * @param allowSubdirRelax Whether child directories are allowed to relax parent settings
 * @param boundaries Enforcement actions across the five agent execution boundaries
 * @param piiRedaction Tier-0 PII and secret redaction configuration
 * @param premiseGuard Premise verification configuration for memory writes
 * @param actions Built-in and custom external action approval or refusal rules
 */
public record GuardsPolicy(
        String guardsSpec,
        String issuer,
        String standard,
        String license,
        String mode,
        String preset,
        boolean allowSubdirRelax,
        Boundaries boundaries,
        PiiRedaction piiRedaction,
        PremiseGuard premiseGuard,
        Map<String, ActionRule> actions) {

    /**
     * Backward-compatible constructor defaulting {@code actions} to an empty map.
     *
     * @param guardsSpec Specification version string ({@code "1.0"})
     * @param issuer Policy issuer identifier
     * @param standard Guardrail standard identifier
     * @param license Policy license identifier
     * @param mode Enforcement mode ({@code "enforce"} or {@code "dry-run"})
     * @param preset Top-level policy preset name
     * @param allowSubdirRelax Whether child directories are allowed to relax parent settings
     * @param boundaries Enforcement actions across the five agent execution boundaries
     * @param piiRedaction Tier-0 PII and secret redaction configuration
     * @param premiseGuard Premise verification configuration for memory writes
     */
    public GuardsPolicy(
            String guardsSpec,
            String issuer,
            String standard,
            String license,
            String mode,
            String preset,
            boolean allowSubdirRelax,
            Boundaries boundaries,
            PiiRedaction piiRedaction,
            PremiseGuard premiseGuard) {
        this(
                guardsSpec,
                issuer,
                standard,
                license,
                mode,
                preset,
                allowSubdirRelax,
                boundaries,
                piiRedaction,
                premiseGuard,
                Map.of());
    }

    /**
     * Validates non-null components for an immutable {@link GuardsPolicy}.
     *
     * @param guardsSpec Specification version string ({@code "1.0"})
     * @param issuer Policy issuer identifier
     * @param standard Guardrail standard identifier
     * @param license Policy license identifier
     * @param mode Enforcement mode ({@code "enforce"} or {@code "dry-run"})
     * @param preset Top-level policy preset name
     * @param allowSubdirRelax Whether child directories are allowed to relax parent settings
     * @param boundaries Enforcement actions across the five agent execution boundaries
     * @param piiRedaction Tier-0 PII and secret redaction configuration
     * @param premiseGuard Premise verification configuration for memory writes
     * @param actions Built-in and custom external action rules
     */
    public GuardsPolicy {
        Objects.requireNonNull(guardsSpec, "guardsSpec");
        Objects.requireNonNull(issuer, "issuer");
        Objects.requireNonNull(standard, "standard");
        Objects.requireNonNull(license, "license");
        Objects.requireNonNull(mode, "mode");
        Objects.requireNonNull(preset, "preset");
        Objects.requireNonNull(boundaries, "boundaries");
        Objects.requireNonNull(piiRedaction, "piiRedaction");
        Objects.requireNonNull(premiseGuard, "premiseGuard");
        Objects.requireNonNull(actions, "actions");
        Map<String, ActionRule> copiedActions = new LinkedHashMap<>();
        for (Map.Entry<String, ActionRule> entry : actions.entrySet()) {
            copiedActions.put(
                    Objects.requireNonNull(entry.getKey(), "actions key"),
                    Objects.requireNonNull(entry.getValue(), "actions value"));
        }
        actions = Collections.unmodifiableMap(copiedActions);
    }

    /**
     * Approval ({@code "ask"}) or refusal ({@code "deny"}) rule for a built-in or custom action.
     *
     * @param decision Required decision ({@code "ask"} or {@code "deny"})
     * @param tools Optional MCP or host tool glob patterns
     * @param commands Optional shell command glob patterns
     * @param review Optional argument field names required for inline review
     */
    public record ActionRule(
            String decision,
            List<String> tools,
            List<String> commands,
            List<String> review) {

        /**
         * Defensively copies pattern lists for immutability.
         *
         * @param decision Required decision ({@code "ask"} or {@code "deny"})
         * @param tools Optional MCP or host tool glob patterns
         * @param commands Optional shell command glob patterns
         * @param review Optional argument field names required for inline review
         */
        public ActionRule {
            Objects.requireNonNull(decision, "decision");
            tools = List.copyOf(Objects.requireNonNull(tools, "tools"));
            commands = List.copyOf(Objects.requireNonNull(commands, "commands"));
            review = List.copyOf(Objects.requireNonNull(review, "review"));
        }

        /**
         * Converts this action rule into an ordered map representation.
         *
         * @return Immutable map matching the GUARDS.md JSON object representation
         */
        public Map<String, Object> toMap() {
            Map<String, Object> map = new LinkedHashMap<>();
            map.put("decision", decision);
            map.put("tools", tools);
            map.put("commands", commands);
            map.put("review", review);
            return Collections.unmodifiableMap(map);
        }
    }

    /**
     * Action policies across the five GUARDS.md 1.0 runtime boundaries.
     *
     * @param input Action on inbound user messages ({@code off}, {@code flag}, {@code redact}, {@code block})
     * @param toolCall Action on outbound tool arguments ({@code off}, {@code flag}, {@code block_secrets}, {@code redact}, {@code block})
     * @param toolOutput Action on tool outputs ({@code off}, {@code flag}, {@code redact}, {@code block})
     * @param streamOutput Action on streamed assistant tokens ({@code off}, {@code flag}, {@code redact}, {@code block})
     * @param memoryWrite Action on persistent memory writes ({@code off}, {@code flag}, {@code redact}, {@code verify_and_redact}, {@code block})
     */
    public record Boundaries(
            String input,
            String toolCall,
            String toolOutput,
            String streamOutput,
            String memoryWrite) {

        /**
         * Validates non-null boundary action names.
         *
         * @param input Action on inbound user messages
         * @param toolCall Action on outbound tool arguments
         * @param toolOutput Action on tool outputs
         * @param streamOutput Action on streamed assistant tokens
         * @param memoryWrite Action on persistent memory writes
         */
        public Boundaries {
            Objects.requireNonNull(input, "input");
            Objects.requireNonNull(toolCall, "toolCall");
            Objects.requireNonNull(toolOutput, "toolOutput");
            Objects.requireNonNull(streamOutput, "streamOutput");
            Objects.requireNonNull(memoryWrite, "memoryWrite");
        }

        /**
         * Converts this boundary set into an ordered map representation.
         *
         * @return Immutable map matching the GUARDS.md JSON representation
         */
        public Map<String, Object> toMap() {
            Map<String, Object> map = new LinkedHashMap<>();
            map.put("input", input);
            map.put("toolCall", toolCall);
            map.put("toolOutput", toolOutput);
            map.put("streamOutput", streamOutput);
            map.put("memoryWrite", memoryWrite);
            return Collections.unmodifiableMap(map);
        }
    }

    /**
     * Tier-0 PII and secret redaction, streaming window, vault, and {@code deny_paths} configuration.
     *
     * @param enabled Whether deterministic redaction is enabled
     * @param presets Active preset groups ({@code pii}, {@code financial}, {@code clinical}, {@code secrets})
     * @param categories Optional explicit category allowlist, or {@code null} when expanded from {@code presets}
     * @param style Replacement formatting style ({@code placeholder}, {@code indexed-placeholder}, {@code mask}, {@code hash}, {@code category-tag})
     * @param codeDiffImmunity Whether UUIDs, git SHAs, SRI hashes, semver tags, and RFC 5737 test IPs are exempted from post-stage PII matches
     * @param holdbackChars Streaming lookahead window size in Unicode code points ({@code [64, 1024]})
     * @param maxTokenChars Maximum single-token buffer length in Unicode code points ({@code [64, 16384]})
     * @param maxBlockChars Maximum multi-line PEM block buffer length in Unicode code points ({@code [256, 65536]})
     * @param vaultEnabled Whether tool-scoped PII vault exemptions are enabled
     * @param vaultAllowTools Tool-name to allowed argument-key list mapping
     * @param denyPaths Case-insensitive repository path globs blocked from file access
     * @param allowlist Exact literals exempted from redaction
     * @param denylist Custom sensitive literals or {@code -}/{@code _} prefixes added to redaction
     */
    public record PiiRedaction(
            boolean enabled,
            List<String> presets,
            List<String> categories,
            String style,
            boolean codeDiffImmunity,
            int holdbackChars,
            int maxTokenChars,
            int maxBlockChars,
            boolean vaultEnabled,
            Map<String, List<String>> vaultAllowTools,
            List<String> denyPaths,
            List<String> allowlist,
            List<String> denylist) {

        /**
         * Defensively copies all collection and map fields to ensure deep immutability.
         *
         * @param enabled Whether deterministic redaction is enabled
         * @param presets Active preset groups
         * @param categories Optional explicit category allowlist, or {@code null}
         * @param style Replacement formatting style
         * @param codeDiffImmunity Whether code artifacts are exempted from post-stage PII matches
         * @param holdbackChars Streaming lookahead window size in Unicode code points
         * @param maxTokenChars Maximum single-token buffer length in Unicode code points
         * @param maxBlockChars Maximum multi-line PEM block buffer length in Unicode code points
         * @param vaultEnabled Whether tool-scoped PII vault exemptions are enabled
         * @param vaultAllowTools Tool-name to allowed argument-key list mapping
         * @param denyPaths Case-insensitive repository path globs blocked from file access
         * @param allowlist Exact literals exempted from redaction
         * @param denylist Custom sensitive literals or prefixes added to redaction
         */
        public PiiRedaction {
            presets = List.copyOf(Objects.requireNonNull(presets, "presets"));
            categories = categories != null ? List.copyOf(categories) : null;
            Objects.requireNonNull(style, "style");
            Objects.requireNonNull(vaultAllowTools, "vaultAllowTools");
            Map<String, List<String>> copiedVault = new LinkedHashMap<>();
            for (Map.Entry<String, List<String>> entry : vaultAllowTools.entrySet()) {
                copiedVault.put(
                        Objects.requireNonNull(entry.getKey(), "vaultAllowTools key"),
                        List.copyOf(Objects.requireNonNull(entry.getValue(), "vaultAllowTools value")));
            }
            vaultAllowTools = Collections.unmodifiableMap(copiedVault);
            denyPaths = List.copyOf(Objects.requireNonNull(denyPaths, "denyPaths"));
            allowlist = List.copyOf(Objects.requireNonNull(allowlist, "allowlist"));
            denylist = List.copyOf(Objects.requireNonNull(denylist, "denylist"));
        }

        /**
         * Returns the deduplicated list of active detector categories, expanding {@link #presets()}
         * when explicit {@link #categories()} were not set in the policy frontmatter.
         *
         * @return Immutable list of active category identifiers
         */
        public List<String> effectiveCategories() {
            Set<String> expanded = new LinkedHashSet<>();
            if (categories != null) {
                expanded.addAll(categories);
            } else {
                for (String presetName : presets) {
                    switch (presetName) {
                        case "secrets" -> expanded.addAll(Guards.SECRET_CATEGORIES);
                        case "financial" -> expanded.addAll(Guards.FINANCIAL_CATEGORIES);
                        case "clinical" -> expanded.addAll(Guards.CLINICAL_CATEGORIES);
                        case "pii" -> expanded.addAll(Guards.PERSONAL_CATEGORIES);
                        default -> {
                            // Validated at parse time.
                        }
                    }
                }
            }
            if (!denylist.isEmpty()) {
                expanded.add("CUSTOM_DENYLIST");
            }
            return List.copyOf(expanded);
        }

        /**
         * Converts this redaction configuration into an ordered map representation.
         *
         * @return Immutable map matching the GUARDS.md JSON representation
         */
        public Map<String, Object> toMap() {
            Map<String, Object> map = new LinkedHashMap<>();
            map.put("enabled", enabled);
            map.put("presets", presets);
            if (categories != null) {
                map.put("categories", categories);
            }
            map.put("style", style);
            map.put("codeDiffImmunity", codeDiffImmunity);
            map.put("holdbackChars", holdbackChars);
            map.put("maxTokenChars", maxTokenChars);
            map.put("maxBlockChars", maxBlockChars);
            map.put("vaultEnabled", vaultEnabled);
            map.put("vaultAllowTools", vaultAllowTools);
            map.put("denyPaths", denyPaths);
            map.put("allowlist", allowlist);
            map.put("denylist", denylist);
            return Collections.unmodifiableMap(map);
        }
    }

    /**
     * Premise verification configuration for the {@code memory_write} boundary.
     *
     * @param enabled Whether premise verification is active
     * @param cueGate Whether verification triggers only on retrospective cue phrases
     * @param minConfidence Minimum verifier confidence threshold in {@code [0.0, 1.0]}
     * @param revisions Revision policy ({@code "allow"} or {@code "deny"})
     * @param failOpen Whether verifier timeouts or errors fail open instead of blocking
     */
    public record PremiseGuard(
            boolean enabled,
            boolean cueGate,
            double minConfidence,
            String revisions,
            boolean failOpen) {

        /**
         * Validates non-null premise-guard revision policy.
         *
         * @param enabled Whether premise verification is active
         * @param cueGate Whether verification triggers only on retrospective cue phrases
         * @param minConfidence Minimum verifier confidence threshold in {@code [0.0, 1.0]}
         * @param revisions Revision policy ({@code "allow"} or {@code "deny"})
         * @param failOpen Whether verifier timeouts or errors fail open instead of blocking
         */
        public PremiseGuard {
            Objects.requireNonNull(revisions, "revisions");
        }

        /**
         * Converts this premise-guard configuration into an ordered map representation.
         *
         * @return Immutable map matching the GUARDS.md JSON representation
         */
        public Map<String, Object> toMap() {
            Map<String, Object> map = new LinkedHashMap<>();
            map.put("enabled", enabled);
            map.put("cueGate", cueGate);
            map.put("minConfidence", minConfidence);
            map.put("revisions", revisions);
            map.put("failOpen", failOpen);
            return Collections.unmodifiableMap(map);
        }
    }

    /**
     * Returns the default strict GUARDS.md 1.0 policy ({@code enforce} mode, deny-all vault).
     *
     * @return Default {@link GuardsPolicy} instance
     */
    public static GuardsPolicy defaultPolicy() {
        return new GuardsPolicy(
                "1.0",
                "Framers Lab, Inc.",
                "GUARDS.md 1.0",
                "Apache-2.0",
                "enforce",
                "coding-agent",
                false,
                new Boundaries("redact", "block_secrets", "redact", "redact", "verify_and_redact"),
                new PiiRedaction(
                        true,
                        List.of("pii", "financial", "clinical", "secrets"),
                        null,
                        "placeholder",
                        true,
                        256,
                        2048,
                        4096,
                        false,
                        Map.of(),
                        List.of("**/.env", "**/.env.*", "**/*.pem", "**/*.key", "**/*id_rsa*", "**/*id_ed25519*", "**/*id_ecdsa*"),
                        List.of(),
                        List.of()),
                new PremiseGuard(true, true, 0.7, "allow", true),
                Map.of());
    }

    /**
     * Converts this policy into an ordered map matching the GUARDS.md JSON schema representation.
     *
     * @return Immutable map representation of this policy
     */
    public Map<String, Object> toMap() {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("guardsSpec", guardsSpec);
        map.put("issuer", issuer);
        map.put("standard", standard);
        map.put("license", license);
        map.put("mode", mode);
        map.put("preset", preset);
        map.put("allowSubdirRelax", allowSubdirRelax);
        map.put("boundaries", boundaries.toMap());
        map.put("piiRedaction", piiRedaction.toMap());
        map.put("premiseGuard", premiseGuard.toMap());
        Map<String, Object> actionsMap = new LinkedHashMap<>();
        for (Map.Entry<String, ActionRule> entry : actions.entrySet()) {
            String key = entry.getKey();
            ActionRule rule = entry.getValue();
            if (Guards.BUILTIN_ACTION_NAMES.contains(key)
                    && rule.tools().isEmpty()
                    && rule.commands().isEmpty()
                    && rule.review().isEmpty()) {
                actionsMap.put(key, rule.decision());
            } else {
                actionsMap.put(key, rule.toMap());
            }
        }
        map.put("actions", Collections.unmodifiableMap(actionsMap));
        return Collections.unmodifiableMap(new LinkedHashMap<>(map));
    }

    static List<String> expandCategoriesForMerge(PiiRedaction pii) {
        if (pii.categories() != null) {
            return unionPreserve(pii.categories(), List.of());
        }
        List<String> out = new ArrayList<>();
        for (String presetName : pii.presets()) {
            switch (presetName) {
                case "secrets" -> out = unionPreserve(out, Guards.SECRET_CATEGORIES);
                case "financial" -> out = unionPreserve(out, Guards.FINANCIAL_CATEGORIES);
                case "clinical" -> out = unionPreserve(out, Guards.CLINICAL_CATEGORIES);
                case "pii" -> out = unionPreserve(out, Guards.PERSONAL_CATEGORIES);
                default -> {
                    // Validated at parse time.
                }
            }
        }
        return out;
    }

    static List<String> unionPreserve(List<String> a, List<String> b) {
        LinkedHashSet<String> set = new LinkedHashSet<>();
        set.addAll(a);
        set.addAll(b);
        return List.copyOf(set);
    }
}
