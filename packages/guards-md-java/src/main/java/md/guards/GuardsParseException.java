package md.guards;

import java.util.OptionalInt;

/**
 * Thrown when a {@code GUARDS.md} policy frontmatter block is missing, malformed,
 * contains duplicate or unknown keys, or specifies an unsupported {@code guards_spec} version.
 */
public final class GuardsParseException extends IllegalArgumentException {

    private static final long serialVersionUID = 1L;

    /**
     * Optional 1-based source line number where parsing failed, or {@code null} when document-level.
     *
     * @serial
     */
    private final Integer line;

    /**
     * Creates a parse exception without a specific source line number.
     *
     * @param message Human-readable parse failure reason
     */
    public GuardsParseException(String message) {
        this(message, null);
    }

    /**
     * Creates a parse exception associated with an optional 1-based source line number.
     *
     * @param message Human-readable parse failure reason
     * @param line Optional 1-based line number in the {@code GUARDS.md} document, or {@code null}
     */
    public GuardsParseException(String message, Integer line) {
        super((line != null ? "GUARDS.md line " + line + ": " : "GUARDS.md: ") + message);
        this.line = line;
    }

    /**
     * Returns the 1-based line number where parsing failed, or {@code null} if document-level.
     *
     * @return Nullable 1-based line number
     */
    public Integer line() {
        return line;
    }

    /**
     * Returns the optional 1-based line number where parsing failed.
     *
     * @return {@link OptionalInt} containing the 1-based line number when available
     */
    public OptionalInt lineNumber() {
        return line != null ? OptionalInt.of(line) : OptionalInt.empty();
    }
}
