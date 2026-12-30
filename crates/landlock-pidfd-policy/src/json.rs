use std::collections::BTreeMap;
use std::fmt;

pub const MAX_JSON_BYTES: usize = 65_536;
pub const MAX_JSON_DEPTH: usize = 8;
pub const MAX_JSON_TOKENS: usize = 4_096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            JsonValue::Object(m) => Some(m),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            JsonValue::Int(n) => Some(*n),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    InputTooLarge {
        len: usize,
        max: usize,
    },
    NestingTooDeep {
        max: usize,
    },
    TooManyTokens {
        max: usize,
    },
    DuplicateKey {
        key: String,
    },
    UnknownField {
        field: String,
    },
    MissingField {
        field: &'static str,
    },
    InvalidType {
        field: &'static str,
        expected: &'static str,
    },
    NonIntegerNumber {
        detail: String,
    },
    ControlCharInString {
        byte: u8,
    },
    InvalidSyntax {
        offset: usize,
        message: &'static str,
    },
    TrailingTokens {
        offset: usize,
    },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::InputTooLarge { len, max } => {
                write!(f, "JSON input length {len} exceeds maximum {max} bytes")
            }
            ParseError::NestingTooDeep { max } => {
                write!(f, "JSON nesting depth exceeds maximum {max}")
            }
            ParseError::TooManyTokens { max } => {
                write!(f, "JSON token count exceeds maximum {max}")
            }
            ParseError::DuplicateKey { key } => write!(f, "duplicate JSON object key: {key}"),
            ParseError::UnknownField { field } => write!(f, "unknown policy field: {field}"),
            ParseError::MissingField { field } => write!(f, "missing required field: {field}"),
            ParseError::InvalidType { field, expected } => {
                write!(f, "invalid type for field '{field}': expected {expected}")
            }
            ParseError::NonIntegerNumber { detail } => {
                write!(f, "non-integer JSON number not permitted: {detail}")
            }
            ParseError::ControlCharInString { byte } => {
                write!(f, "unescaped control character 0x{byte:02x} in JSON string")
            }
            ParseError::InvalidSyntax { offset, message } => {
                write!(f, "JSON syntax error at byte {offset}: {message}")
            }
            ParseError::TrailingTokens { offset } => {
                write!(f, "unexpected trailing JSON token at byte {offset}")
            }
        }
    }
}

impl std::error::Error for ParseError {}

pub fn parse_json(input: &str) -> Result<JsonValue, ParseError> {
    parse_json_with_limits(input, MAX_JSON_BYTES, MAX_JSON_DEPTH, MAX_JSON_TOKENS)
}

pub fn parse_json_with_limits(
    input: &str,
    max_bytes: usize,
    max_depth: usize,
    max_tokens: usize,
) -> Result<JsonValue, ParseError> {
    if input.len() > max_bytes {
        return Err(ParseError::InputTooLarge {
            len: input.len(),
            max: max_bytes,
        });
    }
    let mut parser = Parser {
        bytes: input.as_bytes(),
        pos: 0,
        depth: 0,
        tokens: 0,
        max_depth,
        max_tokens,
    };
    let val = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(ParseError::TrailingTokens { offset: parser.pos });
    }
    Ok(val)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
    tokens: usize,
    max_depth: usize,
    max_tokens: usize,
}

impl<'a> Parser<'a> {
    fn bump_token(&mut self) -> Result<(), ParseError> {
        self.tokens = self.tokens.saturating_add(1);
        if self.tokens > self.max_tokens {
            return Err(ParseError::TooManyTokens {
                max: self.max_tokens,
            });
        }
        Ok(())
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsonValue, ParseError> {
        self.skip_ws();
        let b = self.peek().ok_or(ParseError::InvalidSyntax {
            offset: self.pos,
            message: "unexpected end of input",
        })?;
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => {
                self.bump_token()?;
                Ok(JsonValue::Str(self.parse_string()?))
            }
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_int(),
            _ => Err(ParseError::InvalidSyntax {
                offset: self.pos,
                message: "unexpected character",
            }),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, ParseError> {
        self.bump_token()?;
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(ParseError::InvalidSyntax {
                offset: self.pos,
                message: "invalid literal",
            })
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, ParseError> {
        self.bump_token()?;
        self.depth += 1;
        if self.depth > self.max_depth {
            return Err(ParseError::NestingTooDeep {
                max: self.max_depth,
            });
        }
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(ParseError::InvalidSyntax {
                    offset: self.pos,
                    message: "expected string key in object",
                });
            }
            self.bump_token()?;
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(ParseError::InvalidSyntax {
                    offset: self.pos,
                    message: "expected ':' after object key",
                });
            }
            self.pos += 1;
            let value = self.parse_value()?;
            if map.contains_key(&key) {
                return Err(ParseError::DuplicateKey { key });
            }
            map.insert(key, value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => {
                    return Err(ParseError::InvalidSyntax {
                        offset: self.pos,
                        message: "expected ',' or '}' in object",
                    });
                }
            }
        }
    }

    fn parse_array(&mut self) -> Result<JsonValue, ParseError> {
        self.bump_token()?;
        self.depth += 1;
        if self.depth > self.max_depth {
            return Err(ParseError::NestingTooDeep {
                max: self.max_depth,
            });
        }
        self.pos += 1; // '['
        let mut arr = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array(arr));
        }
        loop {
            let value = self.parse_value()?;
            arr.push(value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Array(arr));
                }
                _ => {
                    return Err(ParseError::InvalidSyntax {
                        offset: self.pos,
                        message: "expected ',' or ']' in array",
                    });
                }
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, ParseError> {
        self.pos += 1; // '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self.peek().ok_or(ParseError::InvalidSyntax {
                        offset: self.pos,
                        message: "unterminated escape sequence",
                    })?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if !self.bytes[self.pos..].starts_with(b"\\u") {
                                    return Err(ParseError::InvalidSyntax {
                                        offset: self.pos,
                                        message: "missing low surrogate in \\u escape",
                                    });
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(ParseError::InvalidSyntax {
                                        offset: self.pos,
                                        message: "invalid low surrogate in \\u escape",
                                    });
                                }
                                let cp = 0x10000
                                    + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                let ch = char::from_u32(cp).ok_or(ParseError::InvalidSyntax {
                                    offset: self.pos,
                                    message: "invalid Unicode scalar value",
                                })?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(ParseError::InvalidSyntax {
                                    offset: self.pos,
                                    message: "unpaired low surrogate in \\u escape",
                                });
                            } else {
                                let ch = char::from_u32(code as u32).ok_or(
                                    ParseError::InvalidSyntax {
                                        offset: self.pos,
                                        message: "invalid Unicode scalar value",
                                    },
                                )?;
                                out.push(ch);
                            }
                        }
                        _ => {
                            return Err(ParseError::InvalidSyntax {
                                offset: self.pos - 1,
                                message: "invalid escape sequence",
                            });
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(ParseError::ControlCharInString { byte: b });
                }
                _ => {
                    let s = std::str::from_utf8(&self.bytes[self.pos..]).map_err(|_| {
                        ParseError::InvalidSyntax {
                            offset: self.pos,
                            message: "invalid UTF-8 in string",
                        }
                    })?;
                    let ch = s.chars().next().ok_or(ParseError::InvalidSyntax {
                        offset: self.pos,
                        message: "unexpected EOF in string",
                    })?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(ParseError::InvalidSyntax {
            offset: self.pos,
            message: "unterminated JSON string",
        })
    }

    fn parse_hex4(&mut self) -> Result<u16, ParseError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(ParseError::InvalidSyntax {
                offset: self.pos,
                message: "incomplete \\uXXXX escape",
            });
        }
        let mut val: u16 = 0;
        for _ in 0..4 {
            let b = self.bytes[self.pos];
            let d = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => {
                    return Err(ParseError::InvalidSyntax {
                        offset: self.pos,
                        message: "non-hex digit in \\uXXXX escape",
                    });
                }
            };
            val = (val << 4) | d;
            self.pos += 1;
        }
        Ok(val)
    }

    fn parse_int(&mut self) -> Result<JsonValue, ParseError> {
        self.bump_token()?;
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(ParseError::InvalidSyntax {
                        offset: self.pos,
                        message: "leading zero not allowed in JSON number",
                    });
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(ParseError::InvalidSyntax {
                    offset: self.pos,
                    message: "expected digit in JSON number",
                });
            }
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            while matches!(
                self.peek(),
                Some(b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')
            ) {
                self.pos += 1;
            }
            let detail = String::from_utf8_lossy(&self.bytes[start..self.pos]).into_owned();
            return Err(ParseError::NonIntegerNumber { detail });
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
            ParseError::InvalidSyntax {
                offset: start,
                message: "invalid UTF-8 in number",
            }
        })?;
        let n = raw
            .parse::<i64>()
            .map_err(|_| ParseError::NonIntegerNumber {
                detail: raw.to_string(),
            })?;
        Ok(JsonValue::Int(n))
    }
}

pub fn to_canonical_json(value: &JsonValue) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out.push('\n');
    out
}

fn write_canonical(value: &JsonValue, out: &mut String) {
    match value {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(true) => out.push_str("true"),
        JsonValue::Bool(false) => out.push_str("false"),
        JsonValue::Int(n) => out.push_str(&n.to_string()),
        JsonValue::Str(s) => write_escaped_str(s, out),
        JsonValue::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        JsonValue::Object(map) => {
            out.push('{');
            for (i, (k, v)) in map.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_escaped_str(k, out);
                out.push(':');
                write_canonical(v, out);
            }
            out.push('}');
        }
    }
}

fn write_escaped_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}
