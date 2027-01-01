/**
 * Zero-dependency Java 17 runtime for the GUARDS.md 1.0 open guardrail specification.
 *
 * <p>Provides strict YAML frontmatter parsing ({@link md.guards.Guards#parsePolicy(String)}),
 * monotonic directory policy merging ({@link md.guards.Guards#mergePolicies(GuardsPolicy, GuardsPolicy, String)}),
 * ASCII case-insensitive {@code deny_paths} glob matching ({@link md.guards.Guards#matchDenyPath(String, java.util.List)}),
 * legacy {@code GUARDRAILS.md} migration ({@link md.guards.Guards#convertGuardrails(String)}),
 * synchronous one-pass redaction ({@link md.guards.Guards#redact(String)}),
 * bounded Unicode code-point streaming redaction ({@link md.guards.StreamRedactor}),
 * reactive {@link java.util.concurrent.Flow.Processor} integration ({@link md.guards.GuardsFlowProcessor}),
 * and cross-language conformance verification ({@link md.guards.Conformance}).
 */
package md.guards;
