package dev.thoon;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Minimal strict RFC 8259 recursive-descent JSON parser and string serializer.
 * Zero external dependencies.
 */
final class Json {
    static final int MAX_DEPTH = 64;

    private final String src;
    private int pos;
    private int depth;

    private Json(String src) {
        this.src = src;
    }

    static Object parse(String input) {
        if (input == null) {
            throw new ThoonException("JSON input is null");
        }
        Json parser = new Json(input);
        parser.skipWhitespace();
        Object value = parser.readValue();
        parser.skipWhitespace();
        if (parser.pos != parser.src.length()) {
            throw parser.error("unexpected trailing character");
        }
        return value;
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> asObject(Object value) {
        if (value instanceof Map<?, ?> map) {
            return (Map<String, Object>) map;
        }
        return null;
    }

    @SuppressWarnings("unchecked")
    static List<Object> asArray(Object value) {
        if (value instanceof List<?> list) {
            return (List<Object>) list;
        }
        return null;
    }

    static String str(Map<String, Object> map, String key) {
        Object value = map.get(key);
        return value instanceof String s ? s : null;
    }

    static Boolean bool(Map<String, Object> map, String key) {
        Object value = map.get(key);
        return value instanceof Boolean b ? b : null;
    }

    static Long longVal(Map<String, Object> map, String key) {
        Object value = map.get(key);
        return value instanceof Number n ? n.longValue() : null;
    }

    static String stringifyObject(Map<String, ?> map) {
        StringBuilder out = new StringBuilder();
        out.append('{');
        boolean first = true;
        for (Map.Entry<String, ?> entry : map.entrySet()) {
            if (entry.getValue() == null) {
                continue;
            }
            if (!first) {
                out.append(',');
            }
            first = false;
            out.append('"').append(escape(entry.getKey())).append("\":");
            Object v = entry.getValue();
            if (v instanceof String s) {
                out.append('"').append(escape(s)).append('"');
            } else if (v instanceof Boolean || v instanceof Number) {
                out.append(v);
            } else {
                out.append('"').append(escape(v.toString())).append('"');
            }
        }
        out.append('}');
        return out.toString();
    }

    static String escape(String value) {
        if (value == null) {
            return "";
        }
        StringBuilder out = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            switch (ch) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\b' -> out.append("\\b");
                case '\f' -> out.append("\\f");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (ch < 0x20) {
                        out.append(String.format(Locale.ROOT, "\\u%04x", (int) ch));
                    } else {
                        out.append(ch);
                    }
                }
            }
        }
        return out.toString();
    }

    private Object readValue() {
        skipWhitespace();
        if (pos >= src.length()) {
            throw error("unexpected end of JSON input");
        }
        return switch (src.charAt(pos)) {
            case '{' -> readObject();
            case '[' -> readArray();
            case '"' -> readString();
            case 't' -> readLiteral("true", Boolean.TRUE);
            case 'f' -> readLiteral("false", Boolean.FALSE);
            case 'n' -> readLiteral("null", null);
            default -> {
                char c = src.charAt(pos);
                if (c == '-' || (c >= '0' && c <= '9')) {
                    yield readNumber();
                }
                throw error("unexpected character '" + c + "'");
            }
        };
    }

    private Map<String, Object> readObject() {
        if (++depth > MAX_DEPTH) {
            throw error("maximum JSON nesting depth (" + MAX_DEPTH + ") exceeded");
        }
        try {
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
                    throw error("expected object key string");
                }
                String key = readString();
                skipWhitespace();
                expect(':');
                Object value = readValue();
                map.put(key, value);
                skipWhitespace();
                if (peek('}')) {
                    pos++;
                    return map;
                }
                expect(',');
            }
        } finally {
            depth--;
        }
    }

    private List<Object> readArray() {
        if (++depth > MAX_DEPTH) {
            throw error("maximum JSON nesting depth (" + MAX_DEPTH + ") exceeded");
        }
        try {
            expect('[');
            List<Object> list = new ArrayList<>();
            skipWhitespace();
            if (peek(']')) {
                pos++;
                return list;
            }
            while (true) {
                list.add(readValue());
                skipWhitespace();
                if (peek(']')) {
                    pos++;
                    return list;
                }
                expect(',');
            }
        } finally {
            depth--;
        }
    }

    private String readString() {
        expect('"');
        StringBuilder out = new StringBuilder();
        while (pos < src.length()) {
            char ch = src.charAt(pos++);
            if (ch == '"') {
                return out.toString();
            }
            if (ch < 0x20) {
                throw error("unescaped control character in string");
            }
            if (ch != '\\') {
                out.append(ch);
                continue;
            }
            if (pos >= src.length()) {
                throw error("unterminated escape sequence");
            }
            char esc = src.charAt(pos++);
            switch (esc) {
                case '"' -> out.append('"');
                case '\\' -> out.append('\\');
                case '/' -> out.append('/');
                case 'b' -> out.append('\b');
                case 'f' -> out.append('\f');
                case 'n' -> out.append('\n');
                case 'r' -> out.append('\r');
                case 't' -> out.append('\t');
                case 'u' -> {
                    char codeUnit = readHex4();
                    if (Character.isHighSurrogate(codeUnit)) {
                        if (pos + 2 > src.length() || src.charAt(pos) != '\\' || src.charAt(pos + 1) != 'u') {
                            throw error("unpaired high surrogate");
                        }
                        pos += 2;
                        char low = readHex4();
                        if (!Character.isLowSurrogate(low)) {
                            throw error("invalid low surrogate");
                        }
                        out.append(codeUnit).append(low);
                    } else if (Character.isLowSurrogate(codeUnit)) {
                        throw error("unpaired low surrogate");
                    } else {
                        out.append(codeUnit);
                    }
                }
                default -> throw error("invalid escape '\\" + esc + "'");
            }
        }
        throw error("unterminated string");
    }

    private char readHex4() {
        if (pos + 4 > src.length()) {
            throw error("truncated unicode escape");
        }
        int val = 0;
        for (int i = 0; i < 4; i++) {
            int d = Character.digit(src.charAt(pos + i), 16);
            if (d < 0) {
                throw error("invalid hex digit in unicode escape");
            }
            val = (val << 4) | d;
        }
        pos += 4;
        return (char) val;
    }

    private Number readNumber() {
        int start = pos;
        if (peek('-')) {
            pos++;
        }
        if (pos >= src.length()) {
            throw error("invalid number");
        }
        if (src.charAt(pos) == '0') {
            pos++;
            if (pos < src.length() && isDigit(src.charAt(pos))) {
                throw error("leading zero in number");
            }
        } else if (isDigit(src.charAt(pos))) {
            while (pos < src.length() && isDigit(src.charAt(pos))) {
                pos++;
            }
        } else {
            throw error("invalid number");
        }
        boolean isFloat = false;
        if (pos < src.length() && src.charAt(pos) == '.') {
            isFloat = true;
            pos++;
            if (pos >= src.length() || !isDigit(src.charAt(pos))) {
                throw error("invalid fractional number");
            }
            while (pos < src.length() && isDigit(src.charAt(pos))) {
                pos++;
            }
        }
        if (pos < src.length() && (src.charAt(pos) == 'e' || src.charAt(pos) == 'E')) {
            isFloat = true;
            pos++;
            if (pos < src.length() && (src.charAt(pos) == '+' || src.charAt(pos) == '-')) {
                pos++;
            }
            if (pos >= src.length() || !isDigit(src.charAt(pos))) {
                throw error("invalid exponent in number");
            }
            while (pos < src.length() && isDigit(src.charAt(pos))) {
                pos++;
            }
        }
        String raw = src.substring(start, pos);
        try {
            if (!isFloat) {
                return Long.parseLong(raw);
            }
        } catch (NumberFormatException ignored) {
            // Fall through to double parsing for large integers.
        }
        try {
            double d = Double.parseDouble(raw);
            if (!Double.isFinite(d)) {
                throw error("non-finite number literal '" + raw + "'");
            }
            return d;
        } catch (NumberFormatException ex) {
            throw error("invalid number literal '" + raw + "'");
        }
    }

    private Object readLiteral(String literal, Object value) {
        if (!src.startsWith(literal, pos)) {
            throw error("expected '" + literal + "'");
        }
        pos += literal.length();
        return value;
    }

    private void skipWhitespace() {
        while (pos < src.length()) {
            char ch = src.charAt(pos);
            if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
                pos++;
            } else {
                break;
            }
        }
    }

    private boolean peek(char ch) {
        return pos < src.length() && src.charAt(pos) == ch;
    }

    private void expect(char ch) {
        if (!peek(ch)) {
            throw error("expected '" + ch + "'");
        }
        pos++;
    }

    private static boolean isDigit(char ch) {
        return ch >= '0' && ch <= '9';
    }

    private ThoonException error(String message) {
        return new ThoonException("Invalid JSON at index " + pos + ": " + message);
    }
}
