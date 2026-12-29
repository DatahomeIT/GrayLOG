package cz.datahome.graylog.cloudflare.util;

import java.lang.reflect.Array;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class MiniJson {
    private MiniJson() {
    }

    public static Object parse(String string) {
        if (string == null) {
            throw new IllegalArgumentException("JSON must not be null");
        }
        Parser parser = new Parser(string);
        Object object = parser.parseValue();
        parser.skipWhitespace();
        if (!parser.eof()) {
            throw parser.error("Unexpected trailing content");
        }
        return object;
    }

    public static Map<String, Object> asObject(Object object) {
        if (!(object instanceof Map)) {
            throw new IllegalArgumentException("Expected JSON object, got " + MiniJson.typeName(object));
        }
        Map map = (Map)object;
        return map;
    }

    public static List<Object> asArray(Object object) {
        if (!(object instanceof List)) {
            throw new IllegalArgumentException("Expected JSON array, got " + MiniJson.typeName(object));
        }
        List list = (List)object;
        return list;
    }

    public static String stringify(Object object) {
        StringBuilder stringBuilder = new StringBuilder(256);
        MiniJson.writeValue(stringBuilder, object);
        return stringBuilder.toString();
    }

    private static void writeValue(StringBuilder stringBuilder, Object object) {
        if (object == null) {
            stringBuilder.append("null");
        } else if (object instanceof String) {
            String string = (String)object;
            MiniJson.writeString(stringBuilder, string);
        } else if (object instanceof Number) {
            Number number;
            Number number2 = (Number)object;
            if (number2 instanceof Double && !Double.isFinite((Double)(number = (Double)number2))) {
                throw new IllegalArgumentException("Non-finite JSON number");
            }
            if (number2 instanceof Float && !Float.isFinite(((Float)(number = (Float)number2)).floatValue())) {
                throw new IllegalArgumentException("Non-finite JSON number");
            }
            stringBuilder.append(number2);
        } else if (object instanceof Boolean) {
            Boolean bl = (Boolean)object;
            stringBuilder.append(bl != false ? "true" : "false");
        } else if (object instanceof Map) {
            Map map = (Map)object;
            stringBuilder.append('{');
            boolean bl = true;
            for (Map.Entry<?, ?> entry : ((Map<?, ?>) map).entrySet()) {
                Object k = entry.getKey();
                if (!(k instanceof String)) {
                    throw new IllegalArgumentException("JSON object keys must be strings");
                }
                String string = (String)k;
                if (!bl) {
                    stringBuilder.append(',');
                }
                bl = false;
                MiniJson.writeString(stringBuilder, string);
                stringBuilder.append(':');
                MiniJson.writeValue(stringBuilder, entry.getValue());
            }
            stringBuilder.append('}');
        } else if (object instanceof Iterable) {
            Iterable iterable = (Iterable)object;
            stringBuilder.append('[');
            boolean bl = true;
            for (Object t : iterable) {
                if (!bl) {
                    stringBuilder.append(',');
                }
                bl = false;
                MiniJson.writeValue(stringBuilder, t);
            }
            stringBuilder.append(']');
        } else if (object.getClass().isArray()) {
            stringBuilder.append('[');
            int n = Array.getLength(object);
            for (int i = 0; i < n; ++i) {
                if (i > 0) {
                    stringBuilder.append(',');
                }
                MiniJson.writeValue(stringBuilder, Array.get(object, i));
            }
            stringBuilder.append(']');
        } else {
            MiniJson.writeString(stringBuilder, object.toString());
        }
    }

    private static void writeString(StringBuilder stringBuilder, String string) {
        stringBuilder.append('\"');
        block9: for (int i = 0; i < string.length(); ++i) {
            char c = string.charAt(i);
            switch (c) {
                case '\"': {
                    stringBuilder.append("\\\"");
                    continue block9;
                }
                case '\\': {
                    stringBuilder.append("\\\\");
                    continue block9;
                }
                case '\b': {
                    stringBuilder.append("\\b");
                    continue block9;
                }
                case '\f': {
                    stringBuilder.append("\\f");
                    continue block9;
                }
                case '\n': {
                    stringBuilder.append("\\n");
                    continue block9;
                }
                case '\r': {
                    stringBuilder.append("\\r");
                    continue block9;
                }
                case '\t': {
                    stringBuilder.append("\\t");
                    continue block9;
                }
                default: {
                    if (c < ' ') {
                        stringBuilder.append(String.format("\\u%04x", c));
                        continue block9;
                    }
                    stringBuilder.append(c);
                }
            }
        }
        stringBuilder.append('\"');
    }

    private static String typeName(Object object) {
        return object == null ? "null" : object.getClass().getSimpleName();
    }

    private static final class Parser {
        private final String in;
        private int pos;

        private Parser(String string) {
            this.in = string;
        }

        private Object parseValue() {
            this.skipWhitespace();
            if (this.eof()) {
                throw this.error("Unexpected end of JSON");
            }
            char c = this.in.charAt(this.pos);
            return switch (c) {
                case '{' -> this.parseObject();
                case '[' -> this.parseArray();
                case '\"' -> this.parseString();
                case 't' -> this.parseLiteral("true", Boolean.TRUE);
                case 'f' -> this.parseLiteral("false", Boolean.FALSE);
                case 'n' -> this.parseLiteral("null", null);
                default -> {
                    if (c == '-' || c >= '0' && c <= '9') {
                        yield this.parseNumber();
                    }
                    throw this.error("Unexpected character '" + c + "'");
                }
            };
        }

        private Map<String, Object> parseObject() {
            this.expect('{');
            LinkedHashMap<String, Object> linkedHashMap = new LinkedHashMap<String, Object>();
            this.skipWhitespace();
            if (this.peek('}')) {
                ++this.pos;
                return linkedHashMap;
            }
            while (true) {
                this.skipWhitespace();
                if (!this.peek('\"')) {
                    throw this.error("Expected string key");
                }
                String string = this.parseString();
                this.skipWhitespace();
                this.expect(':');
                Object object = this.parseValue();
                linkedHashMap.put(string, object);
                this.skipWhitespace();
                if (this.peek('}')) {
                    ++this.pos;
                    return linkedHashMap;
                }
                this.expect(',');
            }
        }

        private List<Object> parseArray() {
            this.expect('[');
            ArrayList<Object> arrayList = new ArrayList<Object>();
            this.skipWhitespace();
            if (this.peek(']')) {
                ++this.pos;
                return arrayList;
            }
            while (true) {
                arrayList.add(this.parseValue());
                this.skipWhitespace();
                if (this.peek(']')) {
                    ++this.pos;
                    return arrayList;
                }
                this.expect(',');
            }
        }

        private String parseString() {
            this.expect('\"');
            StringBuilder stringBuilder = new StringBuilder();
            block11: while (!this.eof()) {
                char c;
                if ((c = this.in.charAt(this.pos++)) == '\"') {
                    return stringBuilder.toString();
                }
                if (c != '\\') {
                    stringBuilder.append(c);
                    continue;
                }
                if (this.eof()) {
                    throw this.error("Unterminated escape");
                }
                char c2 = this.in.charAt(this.pos++);
                switch (c2) {
                    case '\"': {
                        stringBuilder.append('\"');
                        continue block11;
                    }
                    case '\\': {
                        stringBuilder.append('\\');
                        continue block11;
                    }
                    case '/': {
                        stringBuilder.append('/');
                        continue block11;
                    }
                    case 'b': {
                        stringBuilder.append('\b');
                        continue block11;
                    }
                    case 'f': {
                        stringBuilder.append('\f');
                        continue block11;
                    }
                    case 'n': {
                        stringBuilder.append('\n');
                        continue block11;
                    }
                    case 'r': {
                        stringBuilder.append('\r');
                        continue block11;
                    }
                    case 't': {
                        stringBuilder.append('\t');
                        continue block11;
                    }
                    case 'u': {
                        stringBuilder.append(this.parseUnicodeEscape());
                        continue block11;
                    }
                }
                throw this.error("Invalid escape \\" + c2 + "'");
            }
            throw this.error("Unterminated string");
        }

        private char parseUnicodeEscape() {
            if (this.pos + 4 > this.in.length()) {
                throw this.error("Incomplete unicode escape");
            }
            int n = 0;
            for (int i = 0; i < 4; ++i) {
                char c;
                int n2;
                if ((n2 = Character.digit(c = this.in.charAt(this.pos++), 16)) < 0) {
                    throw this.error("Invalid unicode escape");
                }
                n = n << 4 | n2;
            }
            return (char)n;
        }

        private Object parseLiteral(String string, Object object) {
            if (!this.in.startsWith(string, this.pos)) {
                throw this.error("Expected " + string);
            }
            this.pos += string.length();
            return object;
        }

        private Number parseNumber() {
            int n = this.pos++;
            if (this.peek('-')) {
                // empty if block
            }
            if (this.peek('0')) {
                ++this.pos;
            } else {
                this.requireDigit();
                while (!this.eof() && Character.isDigit(this.in.charAt(this.pos))) {
                    ++this.pos;
                }
            }
            boolean bl = false;
            if (!this.eof() && this.in.charAt(this.pos) == '.') {
                bl = true;
                ++this.pos;
                this.requireDigit();
                while (!this.eof() && Character.isDigit(this.in.charAt(this.pos))) {
                    ++this.pos;
                }
            }
            if (!(this.eof() || this.in.charAt(this.pos) != 'e' && this.in.charAt(this.pos) != 'E')) {
                bl = true;
                ++this.pos;
                if (!(this.eof() || this.in.charAt(this.pos) != '+' && this.in.charAt(this.pos) != '-')) {
                    ++this.pos;
                }
                this.requireDigit();
                while (!this.eof() && Character.isDigit(this.in.charAt(this.pos))) {
                    ++this.pos;
                }
            }
            String string = this.in.substring(n, this.pos);
            try {
                if (bl) {
                    return Double.valueOf(string);
                }
                return Long.valueOf(string);
            }
            catch (NumberFormatException numberFormatException) {
                throw this.error("Invalid number " + string);
            }
        }

        private void requireDigit() {
            if (this.eof() || !Character.isDigit(this.in.charAt(this.pos))) {
                throw this.error("Expected digit");
            }
        }

        private void skipWhitespace() {
            while (!this.eof()) {
                char c = this.in.charAt(this.pos);
                if (c == ' ' || c == '\n' || c == '\r' || c == '\t') {
                    ++this.pos;
                    continue;
                }
                return;
            }
        }

        private boolean peek(char c) {
            return !this.eof() && this.in.charAt(this.pos) == c;
        }

        private void expect(char c) {
            this.skipWhitespace();
            if (this.eof() || this.in.charAt(this.pos) != c) {
                throw this.error("Expected '" + c + "'");
            }
            ++this.pos;
        }

        private boolean eof() {
            return this.pos >= this.in.length();
        }

        private IllegalArgumentException error(String string) {
            return new IllegalArgumentException(string + " at offset " + this.pos);
        }
    }
}

