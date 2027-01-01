package md.guards;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.Flow;
import java.util.regex.Matcher;

/**
 * Bounded sliding-window streaming PII and secret redactor preserving partition-equivalence
 * across arbitrary token and chunk splits.
 *
 * <p>All window parameters ({@code holdbackChars}, {@code leftContextChars},
 * {@code maxTokenChars}, and {@code maxBlockChars}) count Unicode code points rather than
 * 16-bit UTF-16 code units, and trailing UTF-16 high surrogates are buffered across
 * {@link #push(String)} calls so supplementary characters are never split.
 */
public final class StreamRedactor {

    private enum DrainMode {
        NONE,
        PEM,
        URI,
        ENV_VAL,
        ENV_VAL_DOUBLE,
        ENV_VAL_SINGLE,
        TOKEN,
        BEARER,
        PADDED,
        ASSIGNMENT,
        CUSTOM_IDENT
    }

    private final int effHoldback;
    private final int effLeft;
    private final int effMaxToken;
    private final int effMaxBlock;
    private final Detectors.ScanOptions scanOptions;
    private final boolean stripAnsi;
    private final boolean pemActive;
    private final boolean jwtActive;
    private final boolean uriActive;
    private final boolean pwdActive;
    private final Map<String, Integer> styleCounts;

    private boolean hasSurrogateCarry;
    private char surrogateCarry;
    private String ansiCarry = "";
    private boolean ansiSgrDrain;
    private String leftContext = "";
    private String buf = "";
    private int tokenRoom;
    private boolean bearerRoom;
    private DrainMode drainMode = DrainMode.NONE;
    private String drainTail = "";

    /**
     * Creates a streaming redactor with default GUARDS.md 1.0 window sizes
     * ({@code holdbackChars = 256}, {@code leftContextChars = 96},
     * {@code maxTokenChars = 2048}, {@code maxBlockChars = 4096}) across all 36 built-in detectors.
     */
    public StreamRedactor() {
        this(256, 96, 2048, 4096, Detectors.ScanOptions.DEFAULT, false);
    }

    /**
     * Creates a streaming redactor with a custom lookahead holdback window in Unicode code points.
     *
     * @param holdbackChars Lookahead window in Unicode code points (clamped to at least 32)
     */
    public StreamRedactor(int holdbackChars) {
        this(holdbackChars, 96, 2048, 4096, Detectors.ScanOptions.DEFAULT, false);
    }

    /**
     * Creates a streaming redactor with explicit Unicode code-point window bounds.
     *
     * @param holdbackChars Lookahead holdback window in Unicode code points
     * @param leftContextChars Retained left context window in Unicode code points
     * @param maxTokenChars Maximum single-token buffer length before fail-closed token drain
     * @param maxBlockChars Maximum open PEM block buffer length before fail-closed block drain
     */
    public StreamRedactor(
            int holdbackChars, int leftContextChars, int maxTokenChars, int maxBlockChars) {
        this(
                holdbackChars,
                leftContextChars,
                maxTokenChars,
                maxBlockChars,
                Detectors.ScanOptions.DEFAULT,
                false);
    }

    /**
     * Creates a streaming redactor configured from a parsed {@link GuardsPolicy}.
     *
     * @param policy Parsed {@link GuardsPolicy} controlling categories, style, lists, and window bounds
     */
    public StreamRedactor(GuardsPolicy policy) {
        this(
                Objects.requireNonNull(policy, "policy").piiRedaction().holdbackChars(),
                96,
                policy.piiRedaction().maxTokenChars(),
                policy.piiRedaction().maxBlockChars(),
                Detectors.ScanOptions.fromPolicy(policy),
                false);
    }

    StreamRedactor(GuardsPolicy policy, boolean stripAnsi) {
        this(
                Objects.requireNonNull(policy, "policy").piiRedaction().holdbackChars(),
                96,
                policy.piiRedaction().maxTokenChars(),
                policy.piiRedaction().maxBlockChars(),
                Detectors.ScanOptions.fromPolicy(policy),
                stripAnsi);
    }

    private StreamRedactor(
            int holdbackChars,
            int leftContextChars,
            int maxTokenChars,
            int maxBlockChars,
            Detectors.ScanOptions scanOptions,
            boolean stripAnsi) {
        int longestDenylistCp = 0;
        for (String term : scanOptions.denylist()) {
            if (term != null) {
                longestDenylistCp = Math.max(longestDenylistCp, CodePoints.count(term));
            }
        }
        // An allowed value can still grow into a denied identifier, even across a space.
        for (String term : scanOptions.allowlist()) {
            holdbackChars = Math.max(holdbackChars, Math.min(maxTokenChars, CodePoints.count(term)));
        }
        // Keep a split header even with the longest allowed key type.
        this.effHoldback = Math.max(51, Math.max(holdbackChars, longestDenylistCp));
        this.effLeft = Math.max(48, leftContextChars);
        this.effMaxToken = Math.max(this.effHoldback, maxTokenChars);
        this.effMaxBlock = Math.max(this.effMaxToken, maxBlockChars);
        this.scanOptions = scanOptions;
        this.stripAnsi = stripAnsi;
        Set<String> cats = scanOptions.categories();
        this.pemActive =
                scanOptions.enabled() && (cats == null || cats.contains("PEM_PRIVATE_KEY"));
        this.jwtActive = scanOptions.enabled() && (cats == null || cats.contains("JWT_BEARER"));
        this.uriActive = scanOptions.enabled() && (cats == null || cats.contains("DATABASE_URI"));
        this.pwdActive =
                scanOptions.enabled()
                        && (cats == null
                                || cats.contains("PASSWORD")
                                || cats.contains("ENV_SECRET_ASSIGNMENT"));
        this.styleCounts =
                "indexed-placeholder".equals(scanOptions.style()) ? new HashMap<>() : null;
    }

    /**
     * Creates a {@link StreamRedactor} configured from a {@link GuardsPolicy}.
     *
     * @param policy Policy supplying redaction categories, style, allowlist, denylist, and window bounds
     * @return Configured {@link StreamRedactor}
     */
    public static StreamRedactor fromPolicy(GuardsPolicy policy) {
        return new StreamRedactor(policy);
    }

    /**
     * Pushes the next UTF-16 text chunk into the bounded lookahead window and returns any prefix
     * that is safe to emit downstream.
     *
     * @param chunk Incoming text chunk (may be empty or split mid-token or mid-surrogate pair)
     * @return Safe redacted prefix ready for immediate emission, or {@code ""} when held back
     */
    public String push(String chunk) {
        if (chunk == null || chunk.isEmpty()) {
            return "";
        }

        String incoming = chunk;
        if (hasSurrogateCarry) {
            incoming = surrogateCarry + incoming;
            hasSurrogateCarry = false;
        }
        if (!incoming.isEmpty()
                && Character.isHighSurrogate(incoming.charAt(incoming.length() - 1))) {
            surrogateCarry = incoming.charAt(incoming.length() - 1);
            hasSurrogateCarry = true;
            incoming = incoming.substring(0, incoming.length() - 1);
        }
        if (incoming.isEmpty()) {
            return "";
        }

        if (stripAnsi) {
            if (ansiSgrDrain) {
                int k = 0;
                while (k < incoming.length()) {
                    char c = incoming.charAt(k);
                    if ((c >= '0' && c <= '9') || c == ';') {
                        k++;
                    } else {
                        break;
                    }
                }
                if (k == incoming.length()) {
                    return "";
                }
                if (incoming.charAt(k) == 'm') {
                    k++;
                }
                ansiSgrDrain = false;
                incoming = incoming.substring(k);
                if (incoming.isEmpty()) {
                    return "";
                }
            }
            String combinedAnsi = ansiCarry + incoming;
            ansiCarry = "";
            Matcher pm = Detectors.PARTIAL_ANSI_RE.matcher(combinedAnsi);
            if (pm.find()) {
                int tailLen = combinedAnsi.length() - pm.start();
                incoming = Detectors.stripAnsiSgr(combinedAnsi.substring(0, pm.start()));
                if (tailLen <= 64) {
                    ansiCarry = combinedAnsi.substring(pm.start());
                } else {
                    ansiSgrDrain = true;
                }
            } else {
                incoming = Detectors.stripAnsiSgr(combinedAnsi);
            }
            if (incoming.isEmpty()) {
                return "";
            }
        }

        if (!scanOptions.enabled()) {
            return incoming;
        }

        if (drainMode == DrainMode.PEM) {
            String combined = drainTail + incoming;
            Matcher endM = Detectors.PEM_END_RE.matcher(combined);
            if (endM.find()) {
                leftContext = CodePoints.tailCodePoints(leftContext + endM.group(0), effLeft);
                incoming = combined.substring(endM.end());
                drainMode = DrainMode.NONE;
                drainTail = "";
                if (incoming.isEmpty()) {
                    return "";
                }
            } else {
                drainTail = CodePoints.tailCodePoints(combined, 64);
                return "";
            }
        } else if (drainMode == DrainMode.URI) {
            int stopIdx = findUriDrainStop(incoming);
            if (stopIdx >= 0) {
                incoming = incoming.substring(stopIdx);
                drainMode = DrainMode.NONE;
                drainTail = "";
            } else {
                return "";
            }
        } else if (drainMode == DrainMode.ENV_VAL) {
            int stopIdx = findEnvValDrainStop(incoming);
            if (stopIdx >= 0) {
                incoming = incoming.substring(stopIdx);
                drainMode = DrainMode.NONE;
                drainTail = "";
            } else {
                return "";
            }
        } else if (drainMode == DrainMode.ENV_VAL_DOUBLE) {
            int stopIdx = findQuotedEnvDrainStop(incoming, '"');
            if (stopIdx >= 0) {
                incoming = incoming.substring(stopIdx);
                drainMode = DrainMode.NONE;
                drainTail = "";
            } else {
                return "";
            }
        } else if (drainMode == DrainMode.ENV_VAL_SINGLE) {
            int stopIdx = findQuotedEnvDrainStop(incoming, '\'');
            if (stopIdx >= 0) {
                incoming = incoming.substring(stopIdx);
                drainMode = DrainMode.NONE;
                drainTail = "";
            } else {
                return "";
            }
        } else if (drainMode == DrainMode.TOKEN) {
            int stopIdx = findTokenDrainStop(incoming);
            if (stopIdx >= 0) {
                incoming = incoming.substring(stopIdx);
                drainMode = DrainMode.NONE;
                drainTail = "";
            } else {
                return "";
            }
        } else if (drainMode == DrainMode.CUSTOM_IDENT
                || drainMode == DrainMode.BEARER || drainMode == DrainMode.PADDED
                || drainMode == DrainMode.ASSIGNMENT) {
            int idx = 0;
            while (idx < incoming.length()) {
                char ch = incoming.charAt(idx);
                if (drainMode == DrainMode.BEARER && ch == '=') {
                    drainMode = DrainMode.PADDED;
                }
                boolean keep = switch (drainMode) {
                    case BEARER -> Detectors.isCustomTokenChar(ch) || ".~+/=".indexOf(ch) >= 0;
                    case PADDED -> Detectors.isCustomTokenChar(ch) || "~+/=".indexOf(ch) >= 0;
                    case ASSIGNMENT -> " \t\r\n\013\f'\"`,;".indexOf(ch) < 0;
                    default -> Detectors.isCustomTokenChar(ch);
                };
                if (!keep) {
                    break;
                }
                idx++;
            }
            if (idx == incoming.length()) {
                return "";
            }
            incoming = incoming.substring(idx);
            drainMode = DrainMode.NONE;
            drainTail = "";
        }

        buf = buf + incoming;
        if (incoming.length() < tokenRoom
                && incoming.chars().allMatch(c -> Detectors.isCustomTokenChar((char) c)
                        || (bearerRoom && ".~+/".indexOf(c) >= 0))) {
            tokenRoom -= incoming.length();
            return "";
        }
        tokenRoom = 0;
        bearerRoom = false;
        String win = leftContext + buf;
        int base = leftContext.length();
        int bufCp = CodePoints.count(buf);
        int safeCut = bufCp > effHoldback ? CodePoints.offsetFromStart(buf, bufCp - effHoldback) : 0;

        int openPemStart = -1;
        if (pemActive) {
            Matcher pm = Detectors.PEM_BEGIN_RE.matcher(win);
            while (pm.find()) {
                if (pm.start() >= base
                        && !Detectors.PEM_END_RE.matcher(win.substring(pm.end())).find()) {
                    openPemStart = pm.start();
                    safeCut = Math.min(safeCut, pm.start() - base);
                    break;
                }
            }
        }

        // Token detectors cannot release anything inside an unfinished block.
        if (openPemStart >= base && bufCp <= effMaxBlock) return "";

        if (openPemStart >= base && CodePoints.count(win, openPemStart, win.length()) > effMaxBlock) {
            StringBuilder emitted = new StringBuilder();
            String prefix = buf.substring(0, openPemStart - base);
            if (!prefix.isEmpty()) {
                emitted.append(redactBufferWithLeftContext(leftContext, prefix));
            }
            Detectors.Hit pemHit = new Detectors.Hit("PEM_PRIVATE_KEY", true, 0, 0, false);
            emitted.append(
                    Detectors.formatTag(pemHit, "PEM_PRIVATE_KEY", scanOptions.style(), styleCounts));
            drainMode = DrainMode.PEM;
            drainTail = CodePoints.tailCodePoints(win, 64);
            leftContext = CodePoints.tailCodePoints(leftContext + prefix, effLeft);
            buf = "";
            return emitted.toString();
        }

        Detectors.ScanResult scan = Detectors.scanDeterministic(win, scanOptions);
        List<Detectors.Hit> bufMatches = new ArrayList<>();
        for (Detectors.Hit h : scan.hits()) {
            if (h.start() >= base) {
                bufMatches.add(h);
            }
        }

        int tokenStart = win.length();
        if (jwtActive) {
            Matcher jwt = Detectors.PENDING_JWT_RE.matcher(win);
            if (jwt.find() && jwt.start() >= base) {
                tokenStart = jwt.start();
                if (safeCut >= tokenStart - base && jwt.start(3) < 0) {
                    if (jwt.start(2) >= 0) {
                        tokenRoom = 16384 - (jwt.end(2) - jwt.start(2));
                    } else if (jwt.end(1) == jwt.end()) {
                        tokenRoom = 8192 - (jwt.end(1) - jwt.start(1));
                    }
                }
                safeCut = Math.min(safeCut, tokenStart - base);
            }
        }

        for (Detectors.Hit m : bufMatches) {
            if (m.start() >= tokenStart) {
                continue;
            }
            // Only the block limit above may start a PEM drain.
            if (m.end() == win.length() && !"PEM_PRIVATE_KEY".equals(m.category())) {
                boolean canGrow = !"CUSTOM_DENYLIST".equals(m.category()) || m.isPrefix();
                if (!canGrow) {
                    continue;
                }
                int matchCp = CodePoints.count(win, m.start(), win.length());
                String left = win.substring(Math.max(0, m.start() - 96), m.start());
                boolean bearer = ("JWT_BEARER".equals(m.category()) || "API_KEY".equals(m.category()))
                        && Detectors.AFTER_BEARER_RE.matcher(left).find();
                if (matchCp < effMaxToken && safeCut >= m.start() - base
                        && (bearer || "JWT_BEARER".equals(m.category()))) {
                    tokenRoom = effMaxToken - matchCp;
                    bearerRoom = bearer;
                }
                if (matchCp >= effMaxToken) {
                    StringBuilder emitted = new StringBuilder();
                    String prefix = buf.substring(0, m.start() - base);
                    if (!prefix.isEmpty()) {
                        emitted.append(redactBufferWithLeftContext(leftContext, prefix));
                    }
                    String matchedSlice = win.substring(m.start());
                    emitted.append(
                            Detectors.formatTag(
                                    m, matchedSlice, scanOptions.style(), styleCounts));
                    drainMode =
                            switch (m.category()) {
                                case "CUSTOM_DENYLIST" -> DrainMode.CUSTOM_IDENT;
                                case "DATABASE_URI" -> DrainMode.URI;
                                case "JWT_BEARER", "API_KEY" -> {
                                    if (bearer) {
                                        yield matchedSlice.endsWith("=") ? DrainMode.PADDED : DrainMode.BEARER;
                                    }
                                    if ("API_KEY".equals(m.category())) {
                                        yield DrainMode.TOKEN;
                                    }
                                    yield Detectors.AFTER_SECRET_RE.matcher(left).find()
                                            ? DrainMode.ASSIGNMENT : DrainMode.CUSTOM_IDENT;
                                }
                                case "ENV_SECRET_ASSIGNMENT" -> DrainMode.ASSIGNMENT;
                                case "PASSWORD" -> {
                                    char prev = m.start() > 0 ? win.charAt(m.start() - 1) : '\0';
                                    if (prev == '"') {
                                        yield DrainMode.ENV_VAL_DOUBLE;
                                    } else if (prev == '\'') {
                                        yield DrainMode.ENV_VAL_SINGLE;
                                    } else {
                                        yield DrainMode.ENV_VAL;
                                    }
                                }
                                default -> DrainMode.TOKEN;
                            };
                    drainTail = "";
                    leftContext =
                            CodePoints.tailCodePoints(
                                    leftContext
                                            + prefix
                                            + CodePoints.headCodePoints(matchedSlice, 32),
                                    effLeft);
                    buf = "";
                    return emitted.toString();
                }
                safeCut = Math.min(safeCut, m.start() - base);
            }
        }

        if (pwdActive) {
            Detectors.PendingQuotedPassword pq = Detectors.findPendingQuotedPassword(win);
            if (pq != null && pq.valStart() >= base) {
                int pqCp = CodePoints.count(win, pq.valStart(), win.length());
                if (effMaxToken <= pq.maxCpLen() && pqCp >= effMaxToken) {
                    String pqVal = win.substring(pq.valStart());
                    String sample = CodePoints.headCodePoints(pqVal, pq.maxCpLen());
                    if (Detectors.isValidPasswordValue(
                            sample, true, pq.isPwd(), pq.isScreamingEnvKey())) {
                        StringBuilder emitted = new StringBuilder();
                        String prefix = buf.substring(0, pq.valStart() - base);
                        if (!prefix.isEmpty()) {
                            emitted.append(redactBufferWithLeftContext(leftContext, prefix));
                        }
                        Detectors.Hit pwdHit =
                                new Detectors.Hit(
                                        "PASSWORD", true, pq.valStart(), win.length(), false);
                        emitted.append(
                                Detectors.formatTag(
                                        pwdHit, pqVal, scanOptions.style(), styleCounts));
                        drainMode =
                                pq.quote() == '"'
                                        ? DrainMode.ENV_VAL_DOUBLE
                                        : DrainMode.ENV_VAL_SINGLE;
                        drainTail = "";
                        leftContext =
                                CodePoints.tailCodePoints(
                                        leftContext
                                                + prefix
                                                + CodePoints.headCodePoints(pqVal, 32),
                                        effLeft);
                        buf = "";
                        return emitted.toString();
                    }
                } else if (pqCp <= pq.maxCpLen()) {
                    safeCut = Math.min(safeCut, Math.max(0, pq.matchStart() - base));
                }
            }
        }

        if (uriActive) {
            Matcher uriM = Detectors.PENDING_URI_RE.matcher(win);
            if (uriM.find() && uriM.group(1) != null) {
                int start = uriM.start(1);
                if (start >= base) {
                    int tokenCp = CodePoints.count(win, start, win.length());
                    if (tokenCp > effMaxToken) {
                        StringBuilder emitted = new StringBuilder();
                        String prefix = buf.substring(0, start - base);
                        if (!prefix.isEmpty()) {
                            emitted.append(redactBufferWithLeftContext(leftContext, prefix));
                        }
                        Detectors.Hit uriHit =
                                new Detectors.Hit("DATABASE_URI", true, start, win.length(), false);
                        emitted.append(
                                Detectors.formatTag(
                                        uriHit, uriM.group(1), scanOptions.style(), styleCounts));
                        drainMode = DrainMode.URI;
                        drainTail = "";
                        leftContext = CodePoints.tailCodePoints(leftContext + prefix, effLeft);
                        buf = "";
                        return emitted.toString();
                    }
                    safeCut = Math.min(safeCut, start - base);
                }
            }
        }

        // Retain any incomplete right-edge printable-ASCII token up to effMaxToken so detectors
        // whose minimum length exceeds holdbackChars (and growing allowlisted prefixes) complete
        // before emission while unspaced CJK/emoji streams continue flushing immediately.
        int trailingAsciiStart = findTrailingPrintableAsciiTokenStart(buf);
        if (trailingAsciiStart < buf.length()
                && CodePoints.count(buf, trailingAsciiStart, buf.length()) < effMaxToken) {
            safeCut = Math.min(safeCut, trailingAsciiStart);
        }

        if (safeCut > 0) {
            boolean adjusted = true;
            while (adjusted && safeCut > 0) {
                adjusted = false;
                int cutW = base + safeCut;
                for (Detectors.Hit m : bufMatches) {
                    if (m.start() < cutW && cutW < m.end()) {
                        int nextCut = Math.max(0, Math.min(safeCut, m.start() - base));
                        if (nextCut < safeCut) {
                            safeCut = nextCut;
                            adjusted = true;
                        }
                        break;
                    }
                }
                cutW = base + safeCut;
                for (Detectors.Span sp : scan.immuneSpans()) {
                    if (sp.start() < cutW
                            && cutW < sp.end()
                            && sp.start() >= base
                            && CodePoints.count(win, sp.start(), sp.end()) <= 128) {
                        int nextCut = Math.max(0, Math.min(safeCut, sp.start() - base));
                        if (nextCut < safeCut) {
                            safeCut = nextCut;
                            adjusted = true;
                        }
                        break;
                    }
                }
                int clamped = CodePoints.clampNotBetweenSurrogates(buf, safeCut);
                if (clamped < safeCut) {
                    safeCut = clamped;
                    adjusted = true;
                }
            }
        }

        if (safeCut > 0) {
            String raw = buf.substring(0, safeCut);
            int cutW = base + safeCut;
            StringBuilder out = new StringBuilder(raw.length());
            int cur = 0;
            for (Detectors.Hit h : bufMatches) {
                if (h.end() > cutW) {
                    continue;
                }
                int rs = h.start() - base;
                int re = h.end() - base;
                if (rs < cur || re > raw.length()) {
                    continue;
                }
                out.append(raw, cur, rs);
                out.append(
                        Detectors.formatTag(
                                h, raw.substring(rs, re), scanOptions.style(), styleCounts));
                cur = re;
            }
            out.append(raw, cur, raw.length());
            leftContext = CodePoints.tailCodePoints(leftContext + raw, effLeft);
            buf = buf.substring(safeCut);
            return out.toString();
        }

        return "";
    }

    /**
     * Flushes any held-back characters at end-of-stream and returns the final redacted tail.
     *
     * @return Redacted remainder of the buffered stream, or {@code ""} if empty
     */
    public String flush() {
        tokenRoom = 0;
        ansiSgrDrain = false;
        if (stripAnsi && !ansiCarry.isEmpty()) {
            String tailAnsi = Detectors.stripAnsiSgr(ansiCarry);
            ansiCarry = "";
            if (!tailAnsi.isEmpty() && drainMode == DrainMode.NONE) {
                buf = buf + tailAnsi;
            }
        }
        if (hasSurrogateCarry) {
            if (drainMode == DrainMode.NONE) {
                buf = buf + surrogateCarry;
            }
            hasSurrogateCarry = false;
        }
        if (drainMode != DrainMode.NONE || buf.isEmpty()) {
            drainMode = DrainMode.NONE;
            drainTail = "";
            buf = "";
            return "";
        }
        if (!scanOptions.enabled()) {
            String raw = buf;
            buf = "";
            return raw;
        }
        String result = redactBufferWithLeftContext(leftContext, buf);
        leftContext = CodePoints.tailCodePoints(leftContext + buf, effLeft);
        buf = "";
        return result;
    }

    /**
     * Wraps this {@link StreamRedactor} as a {@link java.util.concurrent.Flow.Processor} for
     * reactive {@code Flow<String>} pipelines.
     *
     * @return Reactive {@link Flow.Processor} delegating chunks to this redactor
     */
    public Flow.Processor<String, String> asFlowProcessor() {
        return new GuardsFlowProcessor(this);
    }

    private String redactBufferWithLeftContext(String left, String target) {
        String win = left + target;
        int base = left.length();
        List<Detectors.Hit> hits = Detectors.scanDeterministic(win, scanOptions).hits();
        StringBuilder out = new StringBuilder(target.length());
        int cur = 0;
        for (Detectors.Hit h : hits) {
            if (h.start() < base) {
                continue;
            }
            int rs = h.start() - base;
            int re = h.end() - base;
            if (rs < cur || re > target.length()) {
                continue;
            }
            out.append(target, cur, rs);
            out.append(
                    Detectors.formatTag(
                            h, target.substring(rs, re), scanOptions.style(), styleCounts));
            cur = re;
        }
        out.append(target, cur, target.length());
        return out.toString();
    }

    private static int findUriDrainStop(String s) {
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (isAsciiWhitespace(ch)
                    || ch == '"'
                    || ch == '\''
                    || ch == '`'
                    || ch == '<'
                    || ch == '>') {
                return i;
            }
        }
        return -1;
    }

    private static int findEnvValDrainStop(String s) {
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (isAsciiWhitespace(ch)
                    || ch == '\''
                    || ch == '"'
                    || ch == '`'
                    || ch == ','
                    || ch == ';'
                    || ch == '&'
                    || ch == '|'
                    || ch == '<'
                    || ch == '>') {
                return i;
            }
        }
        return -1;
    }

    private static int findQuotedEnvDrainStop(String s, char quote) {
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (ch == quote || ch == '\r' || ch == '\n') {
                return i;
            }
        }
        return -1;
    }

    private static int findTokenDrainStop(String s) {
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (isAsciiWhitespace(ch)
                    || ch == '"'
                    || ch == '\''
                    || ch == '`'
                    || ch == '<'
                    || ch == '>'
                    || ch == '('
                    || ch == ')'
                    || ch == '['
                    || ch == ']'
                    || ch == '{'
                    || ch == '}'
                    || ch == ','
                    || ch == ';') {
                return i;
            }
        }
        return -1;
    }

    private static int findTrailingPrintableAsciiTokenStart(String s) {
        int i = s.length();
        while (i > 0) {
            char ch = s.charAt(i - 1);
            if (ch > 0x20 && ch < 0x7F) {
                i--;
            } else {
                break;
            }
        }
        return i;
    }

    private static boolean isAsciiWhitespace(char ch) {
        return ch == ' '
                || ch == '\t'
                || ch == '\n'
                || ch == '\r'
                || ch == '\u000B'
                || ch == '\f';
    }
}
