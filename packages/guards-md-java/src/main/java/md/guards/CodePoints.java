package md.guards;

/**
 * Unicode code-point and UTF-16 surrogate-pair indexing utilities.
 *
 * <p>Java {@link String#length()} counts 16-bit UTF-16 code units, whereas GUARDS.md 1.0
 * specifies {@code holdback_chars}, {@code max_token_chars}, {@code max_block_chars}, and
 * left context windows in Unicode code points.
 */
final class CodePoints {

    private CodePoints() {}

    static int count(String s) {
        return s.isEmpty() ? 0 : s.codePointCount(0, s.length());
    }

    static int count(String s, int beginIndex, int endIndex) {
        if (endIndex <= beginIndex) {
            return 0;
        }
        return s.codePointCount(beginIndex, endIndex);
    }

    static String tailCodePoints(String s, int maxCodePoints) {
        if (s.isEmpty() || maxCodePoints <= 0) {
            return "";
        }
        int total = s.codePointCount(0, s.length());
        if (total <= maxCodePoints) {
            return s;
        }
        int startUnit = offsetFromStart(s, total - maxCodePoints);
        return s.substring(startUnit);
    }

    static String headCodePoints(String s, int maxCodePoints) {
        if (s.isEmpty() || maxCodePoints <= 0) {
            return "";
        }
        int total = s.codePointCount(0, s.length());
        if (total <= maxCodePoints) {
            return s;
        }
        int endUnit = offsetFromStart(s, maxCodePoints);
        return s.substring(0, endUnit);
    }

    static int offsetFromStart(String s, int codePointOffset) {
        if (codePointOffset <= 0) {
            return 0;
        }
        int total = s.codePointCount(0, s.length());
        if (codePointOffset >= total) {
            return s.length();
        }
        return clampNotBetweenSurrogates(s, s.offsetByCodePoints(0, codePointOffset));
    }

    static int stepBack(String s, int charIndex, int codePointsBack) {
        int cur = Math.max(0, Math.min(s.length(), charIndex));
        cur = clampNotBetweenSurrogates(s, cur);
        int rem = codePointsBack;
        while (cur > 0 && rem > 0) {
            cur--;
            if (cur > 0
                    && Character.isLowSurrogate(s.charAt(cur))
                    && Character.isHighSurrogate(s.charAt(cur - 1))) {
                cur--;
            }
            rem--;
        }
        return cur;
    }

    static int stepForward(String s, int charIndex, int codePointsForward) {
        int len = s.length();
        int cur = Math.max(0, Math.min(len, charIndex));
        cur = clampNotBetweenSurrogates(s, cur);
        int rem = codePointsForward;
        while (cur < len && rem > 0) {
            char c = s.charAt(cur);
            cur++;
            if (cur < len && Character.isHighSurrogate(c) && Character.isLowSurrogate(s.charAt(cur))) {
                cur++;
            }
            rem--;
        }
        return cur;
    }

    static int clampNotBetweenSurrogates(String s, int charIndex) {
        if (charIndex > 0
                && charIndex < s.length()
                && Character.isHighSurrogate(s.charAt(charIndex - 1))
                && Character.isLowSurrogate(s.charAt(charIndex))) {
            return charIndex - 1;
        }
        return charIndex;
    }
}
