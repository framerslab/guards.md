// A small JSON reader and writer for the program and the tests. The library does not need it.

#ifndef GUARDS_SRC_JSON_HPP
#define GUARDS_SRC_JSON_HPP

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace guards_md {

struct Json {
  enum class Kind { null, boolean, number, text, list, object };
  Kind kind = Kind::null;
  bool truth = false;
  double number = 0;
  std::string text;
  std::vector<Json> list;
  std::vector<std::string> keys;  // of an object, next to the values in `list`

  static Json of(std::string_view value) {
    Json out;
    out.kind = Kind::text;
    out.text = std::string(value);
    return out;
  }
  static Json of(bool value) {
    Json out;
    out.kind = Kind::boolean;
    out.truth = value;
    return out;
  }
  static Json of(double value) {
    Json out;
    out.kind = Kind::number;
    out.number = value;
    return out;
  }
  static Json of(const std::vector<std::string>& values) {
    Json out;
    out.kind = Kind::list;
    for (const std::string& value : values) out.list.push_back(of(std::string_view(value)));
    return out;
  }
  static Json object() {
    Json out;
    out.kind = Kind::object;
    return out;
  }

  Json& set(std::string_view key, Json value) {
    keys.emplace_back(key);
    list.push_back(std::move(value));
    return *this;
  }

  const Json* find(std::string_view key) const {
    for (std::size_t n = 0; n < keys.size(); ++n) {
      if (keys[n] == key) return &list[n];
    }
    return nullptr;
  }
  const Json& at(std::string_view key) const {
    const Json* const value = find(key);
    if (value == nullptr) throw std::runtime_error("missing key " + std::string(key));
    return *value;
  }
  std::vector<std::string> texts() const {
    std::vector<std::string> out;
    for (const Json& value : list) out.push_back(value.text);
    return out;
  }

  // The order of the keys does not count.
  bool operator==(const Json& other) const {
    if (kind != other.kind || list.size() != other.list.size()) return false;
    if (kind == Kind::object) {
      for (std::size_t n = 0; n < keys.size(); ++n) {
        const Json* const value = other.find(keys[n]);
        if (value == nullptr || !(*value == list[n])) return false;
      }
      return true;
    }
    return truth == other.truth && !(number < other.number) && !(other.number < number) && text == other.text &&
           list == other.list;
  }
};

class JsonReader {
 public:
  explicit JsonReader(std::string_view text) : text_(text) {}

  Json read() {
    Json out = value();
    blanks();
    if (at_ != text_.size()) fail();
    return out;
  }

 private:
  [[noreturn]] void fail() const { throw std::runtime_error("invalid JSON at byte " + std::to_string(at_)); }
  char peek() const { return at_ < text_.size() ? text_[at_] : '\0'; }
  void blanks() {
    while (peek() == ' ' || peek() == '\n' || peek() == '\r' || peek() == '\t') ++at_;
  }
  void expect(char c) {
    blanks();
    if (peek() != c) fail();
    ++at_;
  }
  bool take(std::string_view word) {
    if (text_.substr(at_, word.size()) != word) return false;
    at_ += word.size();
    return true;
  }

  Json value() {
    blanks();
    if (take("null")) return Json();
    if (take("true")) return Json::of(true);
    if (take("false")) return Json::of(false);
    if (peek() == '"') return Json::of(std::string_view(string()));
    if (peek() == '[') return list();
    if (peek() == '{') return object();
    return number();
  }

  Json list() {
    Json out;
    out.kind = Json::Kind::list;
    expect('[');
    blanks();
    if (peek() == ']') {
      ++at_;
      return out;
    }
    for (;;) {
      out.list.push_back(value());
      blanks();
      if (peek() == ']') break;
      expect(',');
    }
    ++at_;
    return out;
  }

  Json object() {
    Json out = Json::object();
    expect('{');
    blanks();
    if (peek() == '}') {
      ++at_;
      return out;
    }
    for (;;) {
      blanks();
      std::string key = string();
      expect(':');
      out.set(key, value());
      blanks();
      if (peek() == '}') break;
      expect(',');
    }
    ++at_;
    return out;
  }

  Json number() {
    const std::size_t start = at_;
    const bool minus = take("-");
    double out = 0;
    double scale = 1;
    bool dot = false;
    for (;; ++at_) {
      const char c = peek();
      if (c >= '0' && c <= '9') {
        out = out * 10 + (c - '0');
        if (dot) scale *= 10;
      } else if (c == '.' && !dot) {
        dot = true;
      } else {
        break;
      }
    }
    if (at_ == start) fail();
    return Json::of((minus ? -out : out) / scale);
  }

  unsigned hex4() {
    unsigned out = 0;
    for (int n = 0; n < 4; ++n, ++at_) {
      const char c = peek();
      const unsigned digit = c >= '0' && c <= '9'   ? static_cast<unsigned>(c - '0')
                             : c >= 'a' && c <= 'f' ? static_cast<unsigned>(c - 'a') + 10U
                             : c >= 'A' && c <= 'F' ? static_cast<unsigned>(c - 'A') + 10U
                                                    : 16U;
      if (digit > 15) fail();
      out = out * 16 + digit;
    }
    return out;
  }

  std::string string() {
    if (peek() != '"') fail();
    ++at_;
    std::string out;
    while (peek() != '"') {
      if (at_ >= text_.size()) fail();
      const char c = text_[at_++];
      if (c != '\\') {
        out += c;
        continue;
      }
      const char escaped = peek();
      ++at_;
      switch (escaped) {
        case 'n': out += '\n'; break;
        case 'r': out += '\r'; break;
        case 't': out += '\t'; break;
        case 'b': out += '\b'; break;
        case 'f': out += '\f'; break;
        case 'u': {
          std::uint32_t code = hex4();
          if (code >= 0xD800 && code < 0xDC00 && take("\\u")) code = 0x10000 + ((code - 0xD800) << 10) + (hex4() - 0xDC00);
          put(out, code);
          break;
        }
        default: out += escaped; break;
      }
    }
    ++at_;
    return out;
  }

  static void put(std::string& out, std::uint32_t code) {
    const auto byte = [&out](std::uint32_t b) { out += static_cast<char>(static_cast<unsigned char>(b)); };
    if (code < 0x80) {
      byte(code);
    } else if (code < 0x800) {
      byte(0xC0 | (code >> 6));
      byte(0x80 | (code & 0x3F));
    } else if (code < 0x10000) {
      byte(0xE0 | (code >> 12));
      byte(0x80 | ((code >> 6) & 0x3F));
      byte(0x80 | (code & 0x3F));
    } else {
      byte(0xF0 | (code >> 18));
      byte(0x80 | ((code >> 12) & 0x3F));
      byte(0x80 | ((code >> 6) & 0x3F));
      byte(0x80 | (code & 0x3F));
    }
  }

  std::string_view text_;
  std::size_t at_ = 0;
};

inline Json read_json(std::string_view text) { return JsonReader(text).read(); }

inline void write_json_text(std::string& out, std::string_view text) {
  out += '"';
  for (const char c : text) {
    const unsigned char b = static_cast<unsigned char>(c);
    if (c == '"' || c == '\\') {
      out += '\\';
      out += c;
    } else if (c == '\n') {
      out += "\\n";
    } else if (b < 0x20) {
      char code[8];
      std::snprintf(code, sizeof code, "\\u%04x", static_cast<unsigned>(b));
      out += code;
    } else {
      out += c;
    }
  }
  out += '"';
}

// With two blanks for each level, as the other programs write it.
inline void write_json(std::string& out, const Json& value, std::size_t level = 0) {
  const std::string indent(2 * level + 2, ' ');
  switch (value.kind) {
    case Json::Kind::null: out += "null"; return;
    case Json::Kind::boolean: out += value.truth ? "true" : "false"; return;
    case Json::Kind::text: write_json_text(out, value.text); return;
    case Json::Kind::number: {
      char number[32];
      std::snprintf(number, sizeof number, "%.15g", value.number);
      out += number;
      return;
    }
    case Json::Kind::list:
    case Json::Kind::object: break;
  }
  const bool object = value.kind == Json::Kind::object;
  out += object ? '{' : '[';
  for (std::size_t n = 0; n < value.list.size(); ++n) {
    out += (n == 0 ? "\n" : ",\n") + indent;
    if (object) {
      write_json_text(out, value.keys[n]);
      out += ": ";
    }
    write_json(out, value.list[n], level + 1);
  }
  if (!value.list.empty()) out += '\n' + std::string(2 * level, ' ');
  out += object ? '}' : ']';
}

}  // namespace guards_md

#endif  // GUARDS_SRC_JSON_HPP
