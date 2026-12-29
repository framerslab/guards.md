package md.guards;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Zero-dependency recursive-descent RFC 8259 JSON parser and serializer.
 */
final class Json {

    private final String src;
    private int pos;

    private Json(String src) {
        this.src = src;
        this.pos = 0;
    }

    static Object parse(String jsonText) {
        if (jsonText == null) {
            throw new IllegalArgumentException("JSON input must not be null");
        }
        Json parser = new Json(jsonText);
        // Strip optional UTF-8 BOM if present at position 0
        if (!parser.src.isEmpty() && parser.src.charAt(0) == '\uFEFF') {
            parser.pos = 1;
        }
        parser.skipWhitespace();
        Object value = parser.parseValue();
        parser.skipWhitespace();
        if (parser.pos != parser.src.length()) {
            throw parser.error("Unexpected trailing token");
        }
        return value;
    }

    private Object parseValue() {
        skipWhitespace();
        if (pos >= src.length()) {
            throw error("Unexpected end of JSON input");
        }
        char ch = src.charAt(pos);
        return switch (ch) {
            case '{' -> parseObject();
            case '[' -> parseArray();
            case '"' -> parseString();
            case 't' -> parseLiteral("true", Boolean.TRUE);
            case 'f' -> parseLiteral("false", Boolean.FALSE);
            case 'n' -> parseLiteral("null", null);
            default -> {
                if (ch == '-' || (ch >= '0' && ch <= '9')) {
                    yield parseNumber();
                }
                throw error("Unexpected character '" + ch + "'");
            }
        };
    }

    private Map<String, Object> parseObject() {
        expect('{');
        Map<String, Object> map = new LinkedHashMap<>();
        skipWhitespace();
        if (peek('}')) {
            pos++;
            return map;
        }
        while (true) {
            skipWhitespace();
            if (!peek('"')) {
                throw error("Expected quoted object key");
            }
            String key = parseString();
            skipWhitespace();
            expect(':');
            Object val = parseValue();
            map.put(key, val);
            skipWhitespace();
            if (peek(',')) {
                pos++;
            } else if (peek('}')) {
                pos++;
                return map;
            } else {
                throw error("Expected ',' or '}' in JSON object");
            }
        }
    }

    private List<Object> parseArray() {
        expect('[');
        List<Object> list = new ArrayList<>();
        skipWhitespace();
        if (peek(']')) {
            pos++;
            return list;
        }
        while (true) {
            list.add(parseValue());
            skipWhitespace();
            if (peek(',')) {
                pos++;
            } else if (peek(']')) {
                pos++;
                return list;
            } else {
                throw error("Expected ',' or ']' in JSON array");
            }
        }
    }

    private String parseString() {
        expect('"');
        StringBuilder sb = new StringBuilder();
        while (pos < src.length()) {
            char ch = src.charAt(pos++);
            if (ch == '"') {
                return sb.toString();
            }
            if (ch == '\\') {
                if (pos >= src.length()) {
                    throw error("Unterminated escape sequence in JSON string");
                }
                char esc = src.charAt(pos++);
                switch (esc) {
                    case '"' -> sb.append('"');
                    case '\\' -> sb.append('\\');
                    case '/' -> sb.append('/');
                    case 'b' -> sb.append('\b');
                    case 'f' -> sb.append('\f');
                    case 'n' -> sb.append('\n');
                    case 'r' -> sb.append('\r');
                    case 't' -> sb.append('\t');
                    case 'u' -> {
                        if (pos + 4 > src.length()) {
                            throw error("Incomplete unicode escape in JSON string");
                        }
                        String hex = src.substring(pos, pos + 4);
                        pos += 4;
                        try {
                            sb.append((char) Integer.parseInt(hex, 16));
                        } catch (NumberFormatException ex) {
                            throw error("Invalid unicode escape \\u" + hex);
                        }
                    }
                    default -> throw error("Invalid escape character '\\" + esc + "'");
                }
            } else if (ch < 0x20) {
                throw error("Unescaped control character in JSON string");
            } else {
                sb.append(ch);
            }
        }
        throw error("Unterminated JSON string");
    }

    private Object parseLiteral(String literal, Object value) {
        if (!src.startsWith(literal, pos)) {
            throw error("Expected '" + literal + "'");
        }
        pos += literal.length();
        return value;
    }

    private Number parseNumber() {
        int start = pos;
        if (peek('-')) {
            pos++;
        }
        if (pos >= src.length()) {
            throw error("Invalid number");
        }
        if (src.charAt(pos) == '0') {
            pos++;
        } else if (src.charAt(pos) >= '1' && src.charAt(pos) <= '9') {
            while (pos < src.length() && src.charAt(pos) >= '0' && src.charAt(pos) <= '9') {
                pos++;
            }
        } else {
            throw error("Invalid number");
        }
        boolean isFloating = false;
        if (pos < src.length() && src.charAt(pos) == '.') {
            isFloating = true;
            pos++;
            if (pos >= src.length() || src.charAt(pos) < '0' || src.charAt(pos) > '9') {
                throw error("Expected digit after decimal point");
            }
            while (pos < src.length() && src.charAt(pos) >= '0' && src.charAt(pos) <= '9') {
                pos++;
            }
        }
        if (pos < src.length() && (src.charAt(pos) == 'e' || src.charAt(pos) == 'E')) {
            isFloating = true;
            pos++;
            if (pos < src.length() && (src.charAt(pos) == '+' || src.charAt(pos) == '-')) {
                pos++;
            }
            if (pos >= src.length() || src.charAt(pos) < '0' || src.charAt(pos) > '9') {
                throw error("Expected exponent digits");
            }
            while (pos < src.length() && src.charAt(pos) >= '0' && src.charAt(pos) <= '9') {
                pos++;
            }
        }
        String raw = src.substring(start, pos);
        try {
            if (isFloating) {
                return Double.parseDouble(raw);
            }
            long lv = Long.parseLong(raw);
            if (lv >= Integer.MIN_VALUE && lv <= Integer.MAX_VALUE) {
                return (int) lv;
            }
            return lv;
        } catch (NumberFormatException ex) {
            throw error("Invalid numeric literal '" + raw + "'");
        }
    }

    private void skipWhitespace() {
        while (pos < src.length()) {
            char ch = src.charAt(pos);
            if (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r') {
                pos++;
            } else {
                break;
            }
        }
    }

    private boolean peek(char expected) {
        return pos < src.length() && src.charAt(pos) == expected;
    }

    private void expect(char expected) {
        if (pos >= src.length() || src.charAt(pos) != expected) {
            throw error("Expected '" + expected + "'");
        }
        pos++;
    }

    private IllegalArgumentException error(String message) {
        return new IllegalArgumentException(message + " at offset " + pos);
    }

    static String stringify(Object value, boolean pretty) {
        StringBuilder sb = new StringBuilder();
        writeValue(sb, value, pretty, 0);
        return sb.toString();
    }

    private static void writeValue(StringBuilder sb, Object value, boolean pretty, int depth) {
        if (value == null) {
            sb.append("null");
        } else if (value instanceof Boolean b) {
            sb.append(b.booleanValue());
        } else if (value instanceof Number n) {
            double dv = n.doubleValue();
            if (Double.isNaN(dv) || Double.isInfinite(dv)) {
                sb.append("null");
            } else {
                sb.append(n);
            }
        } else if (value instanceof String s) {
            writeString(sb, s);
        } else if (value instanceof Map<?, ?> map) {
            if (map.isEmpty()) {
                sb.append("{}");
                return;
            }
            sb.append('{');
            if (pretty) {
                sb.append('\n');
            }
            int idx = 0;
            int size = map.size();
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                if (pretty) {
                    indent(sb, depth + 1);
                }
                writeString(sb, String.valueOf(entry.getKey()));
                sb.append(pretty ? ": " : ":");
                writeValue(sb, entry.getValue(), pretty, depth + 1);
                idx++;
                if (idx < size) {
                    sb.append(',');
                }
                if (pretty) {
                    sb.append('\n');
                }
            }
            if (pretty) {
                indent(sb, depth);
            }
            sb.append('}');
        } else if (value instanceof Collection<?> col) {
            if (col.isEmpty()) {
                sb.append("[]");
                return;
            }
            sb.append('[');
            if (pretty) {
                sb.append('\n');
            }
            int idx = 0;
            int size = col.size();
            for (Object item : col) {
                if (pretty) {
                    indent(sb, depth + 1);
                }
                writeValue(sb, item, pretty, depth + 1);
                idx++;
                if (idx < size) {
                    sb.append(',');
                }
                if (pretty) {
                    sb.append('\n');
                }
            }
            if (pretty) {
                indent(sb, depth);
            }
            sb.append(']');
        } else if (value instanceof GuardsPolicy gp) {
            writeValue(sb, gp.toMap(), pretty, depth);
        } else {
            writeString(sb, String.valueOf(value));
        }
    }

    private static void indent(StringBuilder sb, int depth) {
        sb.append("  ".repeat(Math.max(0, depth)));
    }

    private static void writeString(StringBuilder sb, String s) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            switch (ch) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (ch < 0x20) {
                        sb.append(String.format("\\u%04x", (int) ch));
                    } else {
                        sb.append(ch);
                    }
                }
            }
        }
        sb.append('"');
    }
}
