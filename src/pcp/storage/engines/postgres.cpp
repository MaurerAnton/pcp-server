#include "pcp/storage/engines/postgres.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/duration.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstring>
#include <iomanip>
#include <limits>
#include <locale>
#include <sstream>
#include <unordered_set>
#include <utility>

namespace pcp::storage::engines {

namespace {

bool is_dollar_tag_start(unsigned char ch) noexcept {
  return std::isalpha(ch) != 0 || ch == '_' || ch >= 0x80;
}

bool is_dollar_tag_cont(unsigned char ch) noexcept {
  return std::isalnum(ch) != 0 || ch == '_' || ch >= 0x80;
}

// Проверяет, начинается ли в позиции `pos` открывающий разделитель dollar-quote (`$$` или `$tag$`).
// При успехе возвращает длину разделителя (включая оба `$`), иначе 0.
std::size_t match_dollar_quote_tag(std::string_view sql,
                                   std::size_t pos) noexcept {
  const std::size_t n = sql.size();
  if (pos >= n || sql[pos] != '$') {
    return 0;
  }
  if (pos + 1 < n && sql[pos + 1] == '$') {
    return 2;
  }
  if (pos + 1 < n && is_dollar_tag_start(static_cast<unsigned char>(sql[pos + 1]))) {
    std::size_t j = pos + 2;
    while (j < n && is_dollar_tag_cont(static_cast<unsigned char>(sql[j]))) {
      ++j;
    }
    if (j < n && sql[j] == '$') {
      return (j - pos) + 1;
    }
  }
  return 0;
}

// Общий лексер SQL PostgreSQL для замены `?` вне строковых литералов,
// идентификаторов в кавычках, dollar-quoted блоков и комментариев.
std::string rewrite_qmark_impl(std::string_view sql, bool use_dollar_numbers) {
  std::string out;
  out.reserve(sql.size() + 16);

  const std::size_t n = sql.size();
  std::size_t i = 0;
  std::size_t param_index = 0;

  while (i < n) {
    const char ch = sql[i];

    // Однострочный комментарий `-- ... \n`.
    if (ch == '-' && i + 1 < n && sql[i + 1] == '-') {
      while (i < n && sql[i] != '\n') {
        out.push_back(sql[i++]);
      }
      continue;
    }

    // Вложенный блочный комментарий PostgreSQL `/* ... */`.
    if (ch == '/' && i + 1 < n && sql[i + 1] == '*') {
      int depth = 1;
      out.push_back(sql[i++]);
      out.push_back(sql[i++]);
      while (i < n && depth > 0) {
        if (sql[i] == '/' && i + 1 < n && sql[i + 1] == '*') {
          ++depth;
          out.push_back(sql[i++]);
          out.push_back(sql[i++]);
        } else if (sql[i] == '*' && i + 1 < n && sql[i + 1] == '/') {
          --depth;
          out.push_back(sql[i++]);
          out.push_back(sql[i++]);
        } else {
          out.push_back(sql[i++]);
        }
      }
      continue;
    }

    // Строковый литерал `'...'` или escape-строка `E'...'` / `e'...'`.
    if (ch == '\'' ||
        ((ch == 'E' || ch == 'e') && i + 1 < n && sql[i + 1] == '\'' &&
         (i == 0 || !is_dollar_tag_cont(static_cast<unsigned char>(sql[i - 1]))))) {
      const bool escape_str = (ch == 'E' || ch == 'e');
      if (escape_str) {
        out.push_back(sql[i++]);
      }
      out.push_back(sql[i++]);
      while (i < n) {
        if (escape_str && sql[i] == '\\' && i + 1 < n) {
          out.push_back(sql[i++]);
          out.push_back(sql[i++]);
        } else if (sql[i] == '\'') {
          out.push_back(sql[i++]);
          if (i < n && sql[i] == '\'') {
            out.push_back(sql[i++]);
          } else {
            break;
          }
        } else {
          out.push_back(sql[i++]);
        }
      }
      continue;
    }

    // Идентификатор в двойных кавычках `"..."`.
    if (ch == '"') {
      out.push_back(sql[i++]);
      while (i < n) {
        out.push_back(sql[i++]);
        if (sql[i - 1] == '"') {
          if (i < n && sql[i] == '"') {
            out.push_back(sql[i++]);
          } else {
            break;
          }
        }
      }
      continue;
    }

    // Dollar-quoted строка `$$...$$` или `$tag$...$tag$`.
    if (ch == '$') {
      const std::size_t tag_len = match_dollar_quote_tag(sql, i);
      if (tag_len > 0) {
        const std::string_view tag = sql.substr(i, tag_len);
        out.append(tag);
        i += tag_len;
        const std::size_t close_pos = sql.find(tag, i);
        if (close_pos == std::string_view::npos) {
          out.append(sql.substr(i));
          break;
        }
        out.append(sql.substr(i, (close_pos - i) + tag_len));
        i = close_pos + tag_len;
        continue;
      }
    }

    // Неэкранированный позиционный заполнитель `?`.
    if (ch == '?') {
      if (use_dollar_numbers) {
        ++param_index;
        out.push_back('$');
        out.append(std::to_string(param_index));
      } else {
        out.append("%s");
      }
      ++i;
      continue;
    }

    out.push_back(sql[i++]);
  }

  return out;
}

uint16_t read_be_u16(const uint8_t* p) noexcept {
  return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) |
                               static_cast<uint16_t>(p[1]));
}

uint32_t read_be_u32(const uint8_t* p) noexcept {
  return (static_cast<uint32_t>(p[0]) << 24) |
         (static_cast<uint32_t>(p[1]) << 16) |
         (static_cast<uint32_t>(p[2]) << 8) |
         static_cast<uint32_t>(p[3]);
}

uint64_t read_be_u64(const uint8_t* p) noexcept {
  return (static_cast<uint64_t>(read_be_u32(p)) << 32) |
         static_cast<uint64_t>(read_be_u32(p + 4));
}

void write_be_u32(uint32_t v, std::vector<uint8_t>& out) {
  out.push_back(static_cast<uint8_t>((v >> 24) & 0xFFU));
  out.push_back(static_cast<uint8_t>((v >> 16) & 0xFFU));
  out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFU));
  out.push_back(static_cast<uint8_t>(v & 0xFFU));
}

void write_be_u64(uint64_t v, std::vector<uint8_t>& out) {
  write_be_u32(static_cast<uint32_t>(v >> 32), out);
  write_be_u32(static_cast<uint32_t>(v & 0xFFFFFFFFULL), out);
}

int hex_nibble(char ch) noexcept {
  if (ch >= '0' && ch <= '9') {
    return ch - '0';
  }
  if (ch >= 'a' && ch <= 'f') {
    return 10 + (ch - 'a');
  }
  if (ch >= 'A' && ch <= 'F') {
    return 10 + (ch - 'A');
  }
  return -1;
}

std::string format_numeric_double(double val) {
  if (std::isnan(val)) {
    return "NaN";
  }
  if (std::isinf(val)) {
    return val > 0.0 ? "Infinity" : "-Infinity";
  }
  std::ostringstream oss;
  oss.imbue(std::locale::classic());
  oss << std::setprecision(17) << val;
  return oss.str();
}

std::string to_upper_ascii(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  for (const char ch : input) {
    out.push_back(static_cast<char>(
        std::toupper(static_cast<unsigned char>(ch))));
  }
  return out;
}

bool is_valid_pg_lock_mode(std::string_view upper_mode) noexcept {
  return upper_mode == "ACCESS SHARE" || upper_mode == "ROW SHARE" ||
         upper_mode == "ROW EXCLUSIVE" ||
         upper_mode == "SHARE UPDATE EXCLUSIVE" || upper_mode == "SHARE" ||
         upper_mode == "SHARE ROW EXCLUSIVE" || upper_mode == "EXCLUSIVE" ||
         upper_mode == "ACCESS EXCLUSIVE";
}

#ifdef PCP_HAS_POSTGRES

struct PgResultDeleter {
  void operator()(PGresult* res) const noexcept {
    if (res != nullptr) {
      PQclear(res);
    }
  }
};
using PgResultPtr = std::unique_ptr<PGresult, PgResultDeleter>;

std::string extract_first_pg_keyword(std::string_view sql) {
  std::size_t i = 0;
  const std::size_t n = sql.size();
  while (i < n) {
    while (i < n && std::isspace(static_cast<unsigned char>(sql[i])) != 0) {
      ++i;
    }
    if (i + 1 < n && sql[i] == '-' && sql[i + 1] == '-') {
      i += 2;
      while (i < n && sql[i] != '\n') {
        ++i;
      }
      continue;
    }
    if (i + 1 < n && sql[i] == '/' && sql[i + 1] == '*') {
      int depth = 1;
      i += 2;
      while (i < n && depth > 0) {
        if (i + 1 < n && sql[i] == '/' && sql[i + 1] == '*') {
          ++depth;
          i += 2;
        } else if (i + 1 < n && sql[i] == '*' && sql[i + 1] == '/') {
          --depth;
          i += 2;
        } else {
          ++i;
        }
      }
      continue;
    }
    break;
  }
  const std::size_t start = i;
  while (i < n && std::isalpha(static_cast<unsigned char>(sql[i])) != 0) {
    ++i;
  }
  std::string kw;
  kw.reserve(i - start);
  for (std::size_t j = start; j < i; ++j) {
    kw.push_back(static_cast<char>(
        std::toupper(static_cast<unsigned char>(sql[j]))));
  }
  return kw;
}

bool is_tx_control_keyword(std::string_view kw) noexcept {
  return kw == "BEGIN" || kw == "START" || kw == "COMMIT" || kw == "END" ||
         kw == "ROLLBACK" || kw == "ABORT";
}

[[noreturn]] void throw_pg_result_error(PGconn* conn, PGresult* res) {
  const bool closed = (conn == nullptr || PQstatus(conn) == CONNECTION_BAD);
  if (res == nullptr) {
    const char* err = (conn != nullptr) ? PQerrorMessage(conn) : "null PGconn";
    throw_pg_error(std::nullopt, closed,
                   std::string("postgres error: ") + (err ? err : "unknown error"));
  }

  const char* sqlstate_ptr = PQresultErrorField(res, PG_DIAG_SQLSTATE);
  std::optional<std::string_view> sqlstate;
  if (sqlstate_ptr != nullptr && sqlstate_ptr[0] != '\0') {
    sqlstate = std::string_view(sqlstate_ptr);
  }

  const char* msg_ptr = PQresultErrorMessage(res);
  std::string msg;
  if (sqlstate.has_value()) {
    msg = "postgres error " + std::string(*sqlstate) + ": ";
  } else {
    msg = "postgres error: ";
  }
  msg += (msg_ptr != nullptr && msg_ptr[0] != '\0')
             ? std::string(msg_ptr)
             : std::string(PQresStatus(PQresultStatus(res)));

  throw_pg_error(sqlstate, closed, msg);
}

#endif  // PCP_HAS_POSTGRES

}  // namespace

// ============================================================================
// Классификация ошибок PostgreSQL (rust/src/database/postgres/errors.rs)
// ============================================================================

PgErrorKind classify_pg_sqlstate(std::optional<std::string_view> sqlstate,
                                 bool connection_closed) noexcept {
  if (!sqlstate.has_value()) {
    return connection_closed ? PgErrorKind::OperationalError
                             : PgErrorKind::DatabaseError;
  }
  if (sqlstate->size() < 2) {
    return PgErrorKind::DatabaseError;
  }

  const std::string_view cls = sqlstate->substr(0, 2);
  if (cls == "23") {
    return PgErrorKind::IntegrityError;
  }
  if (cls == "08" || cls == "26" || cls == "27" || cls == "28" || cls == "34" ||
      cls == "40" || cls == "53" || cls == "54" || cls == "55" || cls == "57" ||
      cls == "58" || cls == "HV") {
    return PgErrorKind::OperationalError;
  }
  if (cls == "20" || cls == "21" || cls == "3D" || cls == "3F" || cls == "42" ||
      cls == "44") {
    return PgErrorKind::ProgrammingError;
  }
  if (cls == "22") {
    return PgErrorKind::DataError;
  }
  if (cls == "0A") {
    return PgErrorKind::NotSupportedError;
  }
  if (cls == "F0" || cls == "P0" || cls == "XX") {
    return PgErrorKind::InternalError;
  }
  return PgErrorKind::DatabaseError;
}

[[noreturn]] void throw_pg_error(std::optional<std::string_view> sqlstate,
                                 bool connection_closed,
                                 const std::string& message) {
  std::optional<std::string> code_owned;
  if (sqlstate.has_value()) {
    code_owned = std::string(*sqlstate);
  }
  switch (classify_pg_sqlstate(sqlstate, connection_closed)) {
    case PgErrorKind::IntegrityError:
      throw IntegrityError(message, std::move(code_owned));
    case PgErrorKind::OperationalError:
      throw OperationalError(message, std::move(code_owned));
    case PgErrorKind::ProgrammingError:
      throw ProgrammingError(message, std::move(code_owned));
    case PgErrorKind::DataError:
      throw DataError(message, std::move(code_owned));
    case PgErrorKind::InternalError:
      throw InternalError(message, std::move(code_owned));
    case PgErrorKind::NotSupportedError:
      throw NotSupportedError(message, std::move(code_owned));
    case PgErrorKind::DatabaseError:
    default:
      throw DatabaseError(message, std::move(code_owned));
  }
}

bool is_pg_deadlock_sqlstate(std::string_view sqlstate) noexcept {
  // 40001 = serialization_failure, 40P01 = deadlock_detected (postgres.py:227-229).
  return sqlstate == "40001" || sqlstate == "40P01";
}

// ============================================================================
// Кодирование / декодирование wire-значений PostgreSQL (value.rs)
// ============================================================================

uint32_t pg_type_oid_for_value(const SqlValue& value) noexcept {
  return std::visit(
      [](const auto& v) noexcept -> uint32_t {
        using T = std::decay_t<decltype(v)>;
        if constexpr (std::is_same_v<T, std::monostate> ||
                      std::is_same_v<T, std::string>) {
          return PgOid::UNSPECIFIED;
        } else if constexpr (std::is_same_v<T, bool>) {
          return PgOid::BOOL;
        } else if constexpr (std::is_same_v<T, int64_t>) {
          if (v >= static_cast<int64_t>(std::numeric_limits<int32_t>::min()) &&
              v <= static_cast<int64_t>(std::numeric_limits<int32_t>::max())) {
            return PgOid::INT4;
          }
          return PgOid::INT8;
        } else if constexpr (std::is_same_v<T, double>) {
          return PgOid::NUMERIC;
        } else {
          static_assert(std::is_same_v<T, std::vector<uint8_t>>);
          return PgOid::BYTEA;
        }
      },
      value);
}

PgEncodedParam encode_pg_value(const SqlValue& value) {
  PgEncodedParam out;
  out.oid = pg_type_oid_for_value(value);

  std::visit(
      [&out](const auto& v) {
        using T = std::decay_t<decltype(v)>;
        if constexpr (std::is_same_v<T, std::monostate>) {
          out.is_null = true;
          out.format = PgWireFormat::Text;
        } else if constexpr (std::is_same_v<T, bool>) {
          out.format = PgWireFormat::Binary;
          out.bytes.push_back(v ? uint8_t{1} : uint8_t{0});
        } else if constexpr (std::is_same_v<T, int64_t>) {
          out.format = PgWireFormat::Binary;
          if (out.oid == PgOid::INT4) {
            out.bytes.reserve(4);
            write_be_u32(static_cast<uint32_t>(static_cast<int32_t>(v)),
                         out.bytes);
          } else {
            out.bytes.reserve(8);
            write_be_u64(static_cast<uint64_t>(v), out.bytes);
          }
        } else if constexpr (std::is_same_v<T, double>) {
          out.format = PgWireFormat::Text;
          const std::string text = format_numeric_double(v);
          out.bytes.assign(text.begin(), text.end());
        } else if constexpr (std::is_same_v<T, std::string>) {
          if (v.find('\0') != std::string::npos) {
            throw DataError("PostgreSQL string parameter cannot contain NUL byte",
                            std::string("22021"));
          }
          out.format = PgWireFormat::Text;
          out.bytes.assign(v.begin(), v.end());
        } else if constexpr (std::is_same_v<T, std::vector<uint8_t>>) {
          out.format = PgWireFormat::Binary;
          out.bytes = v;
        }
      },
      value);

  return out;
}

bool pg_binary_type_accepted(uint32_t oid) noexcept {
  switch (oid) {
    case PgOid::BOOL:
    case PgOid::INT2:
    case PgOid::INT4:
    case PgOid::INT8:
    case PgOid::FLOAT4:
    case PgOid::FLOAT8:
    case PgOid::NUMERIC:
    case PgOid::TEXT:
    case PgOid::VARCHAR:
    case PgOid::NAME:
    case PgOid::BPCHAR:
    case PgOid::BYTEA:
      return true;
    default:
      return false;
  }
}

std::string numeric_binary_to_string(std::span<const uint8_t> raw) {
  if (raw.size() < 8) {
    throw DataError("invalid NUMERIC header: expected at least 8 bytes, got " +
                    std::to_string(raw.size()));
  }

  const std::size_t ndigits = read_be_u16(raw.data());
  const int32_t weight = static_cast<int16_t>(read_be_u16(raw.data() + 2));
  const uint16_t sign = read_be_u16(raw.data() + 4);
  const std::size_t dscale = read_be_u16(raw.data() + 6);

  const std::span<const uint8_t> payload = raw.subspan(8);
  if (payload.size() != 2U * ndigits) {
    throw DataError("invalid NUMERIC length: expected " +
                    std::to_string(ndigits) + " groups, got " +
                    std::to_string(payload.size()) + " bytes");
  }

  const std::size_t num_integer_groups =
      static_cast<std::size_t>(std::max<int32_t>(weight, 0)) + 1U;

  std::string out;
  out.reserve(2U + 4U * num_integer_groups + ((dscale + 3U) & ~std::size_t{3}));

  switch (sign) {
    case 0x0000:
      break;
    case 0x4000:
      out.push_back('-');
      break;
    case 0xC000:
      return "NaN";
    case 0xD000:
      return "Infinity";
    case 0xF000:
      return "-Infinity";
    default: {
      std::ostringstream oss;
      oss << "invalid NUMERIC sign 0x" << std::hex << std::setw(4)
          << std::setfill('0') << sign;
      throw DataError(oss.str());
    }
  }

  const std::size_t splitting_index =
      (weight >= 0) ? std::min(num_integer_groups * 2U, payload.size()) : 0U;
  const std::span<const uint8_t> integer_bytes = payload.subspan(0, splitting_index);
  const std::span<const uint8_t> fractional_bytes = payload.subspan(splitting_index);

  const std::size_t int_groups_present = integer_bytes.size() / 2U;
  const std::size_t padding_integer =
      (num_integer_groups > int_groups_present)
          ? (num_integer_groups - int_groups_present)
          : 0U;
  const std::size_t padding_fractional =
      static_cast<std::size_t>(std::max<int32_t>(-(weight + 1), 0));

  auto append_padded_group = [&out](uint16_t group) {
    char buf[4];
    buf[0] = static_cast<char>('0' + (group / 1000) % 10);
    buf[1] = static_cast<char>('0' + (group / 100) % 10);
    buf[2] = static_cast<char>('0' + (group / 10) % 10);
    buf[3] = static_cast<char>('0' + (group % 10));
    out.append(buf, 4);
  };

  bool first = true;
  auto write_int = [&](uint16_t group) {
    if (first) {
      out.append(std::to_string(group));
      first = false;
    } else {
      append_padded_group(group);
    }
  };

  for (std::size_t pos = 0; pos < integer_bytes.size(); pos += 2) {
    const uint16_t group = read_be_u16(integer_bytes.data() + pos);
    if (group >= 10000) {
      throw DataError("invalid NUMERIC group " + std::to_string(group));
    }
    write_int(group);
  }
  for (std::size_t k = 0; k < padding_integer; ++k) {
    write_int(0);
  }

  if (dscale > 0) {
    out.push_back('.');
    const std::size_t frac_start = out.size();

    for (std::size_t k = 0; k < padding_fractional; ++k) {
      out.append("0000", 4);
    }
    for (std::size_t pos = 0; pos < fractional_bytes.size(); pos += 2) {
      const uint16_t group = read_be_u16(fractional_bytes.data() + pos);
      if (group >= 10000) {
        throw DataError("invalid NUMERIC group " + std::to_string(group));
      }
      append_padded_group(group);
    }

    const std::size_t written = out.size() - frac_start;
    if (written < dscale) {
      out.append(dscale - written, '0');
    } else if (written > dscale) {
      out.resize(frac_start + dscale);
    }
  }

  return out;
}

std::vector<uint8_t> decode_pg_bytea_text(std::string_view raw) {
  std::vector<uint8_t> out;

  // Формат hex: `\x<even-hex-digits>`.
  if (raw.size() >= 2 && raw[0] == '\\' && (raw[1] == 'x' || raw[1] == 'X')) {
    const std::size_t hex_len = raw.size() - 2;
    if ((hex_len % 2) != 0) {
      throw DataError("Invalid PostgreSQL hex bytea literal: odd length");
    }
    out.reserve(hex_len / 2);
    for (std::size_t i = 2; i < raw.size(); i += 2) {
      const int hi = hex_nibble(raw[i]);
      const int lo = hex_nibble(raw[i + 1]);
      if (hi < 0 || lo < 0) {
        throw DataError("Invalid hex digit in PostgreSQL bytea literal");
      }
      out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
  }

  // Формат escape: `\\` -> `\`, `\NNN` (3 восьмеричных цифры) -> байт.
  out.reserve(raw.size());
  for (std::size_t i = 0; i < raw.size();) {
    if (raw[i] == '\\') {
      if (i + 1 < raw.size() && raw[i + 1] == '\\') {
        out.push_back(static_cast<uint8_t>('\\'));
        i += 2;
        continue;
      }
      if (i + 3 < raw.size() && raw[i + 1] >= '0' && raw[i + 1] <= '3' &&
          raw[i + 2] >= '0' && raw[i + 2] <= '7' && raw[i + 3] >= '0' &&
          raw[i + 3] <= '7') {
        const unsigned int b =
            static_cast<unsigned int>((raw[i + 1] - '0') << 6) |
            static_cast<unsigned int>((raw[i + 2] - '0') << 3) |
            static_cast<unsigned int>(raw[i + 3] - '0');
        out.push_back(static_cast<uint8_t>(b));
        i += 4;
        continue;
      }
    }
    out.push_back(static_cast<uint8_t>(raw[i++]));
  }
  return out;
}

SqlValue decode_pg_text_value(uint32_t oid, std::string_view raw) {
  switch (oid) {
    case PgOid::BOOL:
      return (!raw.empty() &&
              (raw[0] == 't' || raw[0] == 'T' || raw[0] == '1' ||
               raw[0] == 'y' || raw[0] == 'Y'));

    case PgOid::INT2:
    case PgOid::INT4:
    case PgOid::INT8:
    case PgOid::OID:
      try {
        return static_cast<int64_t>(std::stoll(std::string(raw)));
      } catch (const std::exception& ex) {
        throw DataError(std::string("Failed to decode PostgreSQL integer: ") +
                        ex.what());
      }

    case PgOid::FLOAT4:
    case PgOid::FLOAT8:
    case PgOid::NUMERIC: {
      const std::string s(raw);
      const std::string upper = to_upper_ascii(raw);
      if (upper == "NAN") {
        return std::numeric_limits<double>::quiet_NaN();
      }
      if (upper == "INFINITY" || upper == "INF" || upper == "+INFINITY" ||
          upper == "+INF") {
        return std::numeric_limits<double>::infinity();
      }
      if (upper == "-INFINITY" || upper == "-INF") {
        return -std::numeric_limits<double>::infinity();
      }
      std::istringstream iss(s);
      iss.imbue(std::locale::classic());
      double d = 0.0;
      iss >> d;
      if (iss.fail()) {
        throw DataError("Failed to decode PostgreSQL numeric/float: '" + s +
                        "'");
      }
      if (!iss.eof()) {
        iss >> std::ws;
        if (!iss.eof()) {
          throw DataError("Failed to decode PostgreSQL numeric/float: '" + s +
                          "'");
        }
      }
      return d;
    }

    case PgOid::BYTEA:
      return decode_pg_bytea_text(raw);

    default:
      return std::string(raw);
  }
}

SqlValue decode_pg_binary_value(uint32_t oid, std::span<const uint8_t> raw) {
  switch (oid) {
    case PgOid::BOOL:
      if (raw.size() != 1) {
        throw DataError("Invalid binary BOOL length: " +
                        std::to_string(raw.size()));
      }
      return raw[0] != 0;

    case PgOid::INT2:
      if (raw.size() != 2) {
        throw DataError("Invalid binary INT2 length: " +
                        std::to_string(raw.size()));
      }
      return static_cast<int64_t>(static_cast<int16_t>(read_be_u16(raw.data())));

    case PgOid::INT4:
      if (raw.size() != 4) {
        throw DataError("Invalid binary INT4 length: " +
                        std::to_string(raw.size()));
      }
      return static_cast<int64_t>(static_cast<int32_t>(read_be_u32(raw.data())));

    case PgOid::INT8:
      if (raw.size() != 8) {
        throw DataError("Invalid binary INT8 length: " +
                        std::to_string(raw.size()));
      }
      return static_cast<int64_t>(read_be_u64(raw.data()));

    case PgOid::FLOAT4: {
      if (raw.size() != 4) {
        throw DataError("Invalid binary FLOAT4 length: " +
                        std::to_string(raw.size()));
      }
      const uint32_t bits = read_be_u32(raw.data());
      float f = 0.0f;
      std::memcpy(&f, &bits, sizeof(float));
      return static_cast<double>(f);
    }

    case PgOid::FLOAT8: {
      if (raw.size() != 8) {
        throw DataError("Invalid binary FLOAT8 length: " +
                        std::to_string(raw.size()));
      }
      const uint64_t bits = read_be_u64(raw.data());
      double d = 0.0;
      std::memcpy(&d, &bits, sizeof(double));
      return d;
    }

    case PgOid::NUMERIC: {
      const std::string dec_str = numeric_binary_to_string(raw);
      return decode_pg_text_value(PgOid::NUMERIC, dec_str);
    }

    case PgOid::TEXT:
    case PgOid::VARCHAR:
    case PgOid::NAME:
    case PgOid::BPCHAR: {
      const std::string_view sv(reinterpret_cast<const char*>(raw.data()),
                                raw.size());
      if (!pcp::util::is_valid_utf8(sv)) {
        throw DataError("Invalid UTF-8 bytes in PostgreSQL text column");
      }
      return std::string(sv);
    }

    case PgOid::BYTEA:
      return std::vector<uint8_t>(raw.begin(), raw.end());

    default:
      throw DataError("Unsupported binary PostgreSQL column OID: " +
                      std::to_string(oid));
  }
}

std::string format_pg_array_literal(const std::vector<SqlValue>& values) {
  std::string out;
  out.push_back('{');
  for (std::size_t i = 0; i < values.size(); ++i) {
    if (i > 0) {
      out.push_back(',');
    }
    std::visit(
        [&out](const auto& v) {
          using T = std::decay_t<decltype(v)>;
          if constexpr (std::is_same_v<T, std::monostate>) {
            out.append("NULL");
          } else if constexpr (std::is_same_v<T, int64_t>) {
            out.append(std::to_string(v));
          } else if constexpr (std::is_same_v<T, double>) {
            out.append(format_numeric_double(v));
          } else if constexpr (std::is_same_v<T, bool>) {
            out.push_back(v ? 't' : 'f');
          } else if constexpr (std::is_same_v<T, std::string>) {
            out.push_back('"');
            for (const char ch : v) {
              if (ch == '\\' || ch == '"') {
                out.push_back('\\');
              }
              out.push_back(ch);
            }
            out.push_back('"');
          } else if constexpr (std::is_same_v<T, std::vector<uint8_t>>) {
            static constexpr char HEX[] = "0123456789abcdef";
            out.append("\"\\\\x");
            for (const uint8_t b : v) {
              out.push_back(HEX[(b >> 4) & 0x0F]);
              out.push_back(HEX[b & 0x0F]);
            }
            out.push_back('"');
          }
        },
        values[i]);
  }
  out.push_back('}');
  return out;
}

// ============================================================================
// Хелперы SQL-диалекта PostgreSQL (компилируются всегда)
// ============================================================================

std::string rewrite_qmark_to_dollar(std::string_view sql) {
  return rewrite_qmark_impl(sql, /*use_dollar_numbers=*/true);
}

std::string rewrite_qmark_to_percent_s(std::string_view sql) {
  return rewrite_qmark_impl(sql, /*use_dollar_numbers=*/false);
}

std::string build_lock_table_sql(std::string_view table,
                                 std::string_view mode) {
  validate_sql_identifier(table, "table name", /*allow_qualified=*/true);
  const std::string upper_mode = to_upper_ascii(mode);
  if (!is_valid_pg_lock_mode(upper_mode)) {
    throw ProgrammingError("Invalid PostgreSQL LOCK TABLE mode: '" +
                           std::string(mode) + "'");
  }
  return "LOCK TABLE " + std::string(table) + " IN " + upper_mode + " MODE";
}

std::string build_any_list_clause(std::string_view column,
                                  bool negative,
                                  std::string_view placeholder) {
  validate_sql_identifier(column, "column name", /*allow_qualified=*/true);
  if (!negative) {
    return std::string(column) + " = ANY(" + std::string(placeholder) + ")";
  }
  return std::string(column) + " != ALL(" + std::string(placeholder) + ")";
}

std::string build_upsert_sql(
    std::string_view table,
    const std::vector<std::string>& key_columns,
    const std::vector<std::string>& update_columns,
    const std::vector<std::string>& insertion_columns,
    std::string_view where_clause,
    const std::vector<std::string>& returning_columns) {
  validate_sql_identifier(table, "table name", /*allow_qualified=*/true);
  if (key_columns.empty()) {
    throw ProgrammingError("build_upsert_sql requires at least one key column");
  }

  std::vector<std::string> all_columns;
  std::unordered_set<std::string> seen;
  auto add_col = [&](const std::string& col) {
    validate_sql_identifier(col, "column name", /*allow_qualified=*/false);
    if (seen.insert(col).second) {
      all_columns.push_back(col);
    }
  };

  for (const auto& col : key_columns) {
    add_col(col);
  }
  for (const auto& col : update_columns) {
    add_col(col);
  }
  for (const auto& col : insertion_columns) {
    add_col(col);
  }

  std::ostringstream oss;
  oss << "INSERT INTO " << table << " (";
  for (std::size_t i = 0; i < all_columns.size(); ++i) {
    if (i > 0) {
      oss << ", ";
    }
    oss << all_columns[i];
  }
  oss << ") VALUES (";
  for (std::size_t i = 0; i < all_columns.size(); ++i) {
    if (i > 0) {
      oss << ", ";
    }
    oss << '?';
  }
  oss << ") ON CONFLICT (";
  for (std::size_t i = 0; i < key_columns.size(); ++i) {
    if (i > 0) {
      oss << ", ";
    }
    oss << key_columns[i];
  }
  oss << ") ";

  if (update_columns.empty()) {
    oss << "DO NOTHING";
  } else {
    oss << "DO UPDATE SET ";
    for (std::size_t i = 0; i < update_columns.size(); ++i) {
      if (i > 0) {
        oss << ", ";
      }
      oss << update_columns[i] << " = EXCLUDED." << update_columns[i];
    }
    if (!where_clause.empty()) {
      oss << " WHERE " << where_clause;
    }
  }

  if (!returning_columns.empty()) {
    oss << " RETURNING ";
    for (std::size_t i = 0; i < returning_columns.size(); ++i) {
      validate_sql_identifier(returning_columns[i], "returning column",
                              /*allow_qualified=*/false);
      if (i > 0) {
        oss << ", ";
      }
      oss << returning_columns[i];
    }
  }

  return oss.str();
}

std::string format_pg_server_version(int numver) {
  if (numver <= 0) {
    return "";
  }
  // https://www.postgresql.org/docs/current/libpq-status.html#LIBPQ-PQSERVERVERSION
  if (numver >= 100000) {
    return std::to_string(numver / 10000) + "." + std::to_string(numver % 10000);
  }
  return std::to_string(numver / 10000) + "." +
         std::to_string((numver % 10000) / 100) + "." +
         std::to_string(numver % 100);
}

// ============================================================================
// PostgresCursor
// ============================================================================

PostgresCursor::PostgresCursor(PostgresConnection& conn) : conn_(conn) {
  if (conn_.is_closed()) {
    throw InterfaceError("Cannot operate on a closed PostgreSQL connection.");
  }
}

PostgresCursor::~PostgresCursor() {
  try {
    close();
  } catch (...) {
  }
}

void PostgresCursor::ensure_open() const {
  if (closed_) {
    throw InterfaceError("Cannot operate on a closed PostgreSQL cursor.");
  }
  if (conn_.is_closed()) {
    throw InterfaceError("Cannot operate on a closed PostgreSQL connection.");
  }
}

void PostgresCursor::reset_result_state() {
  description_.clear();
  rows_.clear();
  row_pos_ = 0;
  rowcount_ = -1;
}

#ifdef PCP_HAS_POSTGRES

void PostgresCursor::execute_rewritten(const std::string& pg_sql,
                                       const SqlParams& params,
                                       bool ensure_txn) {
  reset_result_state();

  if (ensure_txn) {
    const std::string kw = extract_first_pg_keyword(pg_sql);
    if (!kw.empty() && !is_tx_control_keyword(kw)) {
      conn_.ensure_transaction_started();
    }
  }

  PGconn* pg_conn = conn_.raw_handle();
  const int n_params = static_cast<int>(params.size());

  std::vector<PgEncodedParam> encoded;
  std::vector<Oid> param_types;
  std::vector<const char*> param_values;
  std::vector<int> param_lengths;
  std::vector<int> param_formats;

  // Буфер для NUL-терминированных текстовых параметров (требование PQexecParams).
  static constexpr char EMPTY_NON_NULL[1] = {'\0'};

  if (n_params > 0) {
    encoded.reserve(params.size());
    param_types.reserve(params.size());
    param_values.reserve(params.size());
    param_lengths.reserve(params.size());
    param_formats.reserve(params.size());

    for (const auto& param : params) {
      encoded.push_back(encode_pg_value(param));
      auto& enc = encoded.back();
      if (!enc.is_null && enc.format == PgWireFormat::Text) {
        // PQexecParams ожидает NUL-терминированную C-строку для text-формата.
        enc.bytes.push_back(uint8_t{0});
      }
    }

    for (const auto& enc : encoded) {
      param_types.push_back(static_cast<Oid>(enc.oid));
      param_formats.push_back(static_cast<int>(enc.format));
      if (enc.is_null) {
        param_values.push_back(nullptr);
        param_lengths.push_back(0);
      } else if (enc.format == PgWireFormat::Text) {
        param_values.push_back(reinterpret_cast<const char*>(enc.bytes.data()));
        param_lengths.push_back(0);
      } else {
        // Для пустого BYTEA передаём ненулевой указатель, иначе libpq трактует его как NULL.
        param_values.push_back(enc.bytes.empty()
                                   ? EMPTY_NON_NULL
                                   : reinterpret_cast<const char*>(enc.bytes.data()));
        param_lengths.push_back(static_cast<int>(enc.bytes.size()));
      }
    }
  }

  PgResultPtr res(PQexecParams(
      pg_conn,
      pg_sql.c_str(),
      n_params,
      n_params > 0 ? param_types.data() : nullptr,
      n_params > 0 ? param_values.data() : nullptr,
      n_params > 0 ? param_lengths.data() : nullptr,
      n_params > 0 ? param_formats.data() : nullptr,
      /*resultFormat=*/0));

  if (!res) {
    throw_pg_result_error(pg_conn, nullptr);
  }

  const ExecStatusType status = PQresultStatus(res.get());
  if (status == PGRES_TUPLES_OK) {
    const int nfields = PQnfields(res.get());
    const int ntuples = PQntuples(res.get());

    description_.reserve(static_cast<std::size_t>(std::max(nfields, 0)));
    for (int col = 0; col < nfields; ++col) {
      const char* fname = PQfname(res.get(), col);
      ColumnDescription desc;
      desc.name = (fname != nullptr) ? fname : "";
      desc.type_code = static_cast<int>(PQftype(res.get(), col));
      description_.push_back(std::move(desc));
    }

    rows_.reserve(static_cast<std::size_t>(std::max(ntuples, 0)));
    for (int r = 0; r < ntuples; ++r) {
      SqlRow row;
      row.reserve(static_cast<std::size_t>(std::max(nfields, 0)));
      for (int c = 0; c < nfields; ++c) {
        if (PQgetisnull(res.get(), r, c) != 0) {
          row.emplace_back(std::monostate{});
        } else {
          const char* val_ptr = PQgetvalue(res.get(), r, c);
          const int val_len = PQgetlength(res.get(), r, c);
          const uint32_t col_oid = static_cast<uint32_t>(PQftype(res.get(), c));
          if (PQfformat(res.get(), c) == 1) {
            const auto* bytes = reinterpret_cast<const uint8_t*>(val_ptr);
            row.push_back(decode_pg_binary_value(
                col_oid,
                std::span<const uint8_t>(bytes, static_cast<std::size_t>(val_len))));
          } else {
            row.push_back(decode_pg_text_value(
                col_oid,
                std::string_view(val_ptr ? val_ptr : "",
                                 static_cast<std::size_t>(std::max(val_len, 0)))));
          }
        }
      }
      rows_.push_back(std::move(row));
    }
    rowcount_ = static_cast<int64_t>(ntuples);
  } else if (status == PGRES_COMMAND_OK) {
    const char* cmd_tuples = PQcmdTuples(res.get());
    if (cmd_tuples != nullptr && cmd_tuples[0] != '\0') {
      try {
        rowcount_ = static_cast<int64_t>(std::stoll(cmd_tuples));
      } catch (...) {
        rowcount_ = -1;
      }
    } else {
      rowcount_ = -1;
    }
  } else if (status == PGRES_EMPTY_QUERY) {
    rowcount_ = -1;
  } else {
    throw_pg_result_error(pg_conn, res.get());
  }
}

#endif  // PCP_HAS_POSTGRES

void PostgresCursor::execute(std::string_view sql, const SqlParams& params) {
  ensure_open();

#ifdef PCP_HAS_POSTGRES
  const std::string pg_sql = rewrite_qmark_to_dollar(sql);
  execute_rewritten(pg_sql, params, /*ensure_txn=*/true);
#else
  reset_result_state();
  throw NotSupportedError(
      "PostgreSQL support is not enabled in this build (PCP_HAS_POSTGRES not defined).");
#endif
}

void PostgresCursor::executemany(std::string_view sql,
                                 const std::vector<SqlParams>& param_sets) {
  ensure_open();
  reset_result_state();

  if (param_sets.empty()) {
    rowcount_ = 0;
    return;
  }

#ifdef PCP_HAS_POSTGRES
  const std::string pg_sql = rewrite_qmark_to_dollar(sql);
  int64_t total_affected = 0;
  bool any_counted = false;

  for (const auto& params : param_sets) {
    execute_rewritten(pg_sql, params, /*ensure_txn=*/true);
    if (rowcount_ >= 0) {
      total_affected += rowcount_;
      any_counted = true;
    }
  }
  rowcount_ = any_counted ? total_affected : -1;
#else
  throw NotSupportedError(
      "PostgreSQL support is not enabled in this build (PCP_HAS_POSTGRES not defined).");
#endif
}

void PostgresCursor::executescript(std::string_view script) {
  ensure_open();
  reset_result_state();

#ifdef PCP_HAS_POSTGRES
  // Для консистентности с SQLite любая открытая транзакция фиксируется до скрипта.
  if (conn_.in_transaction()) {
    conn_.commit();
  }

  PGconn* pg_conn = conn_.raw_handle();
  const std::string script_str(script);
  PgResultPtr res(PQexec(pg_conn, script_str.c_str()));
  if (!res) {
    throw_pg_result_error(pg_conn, nullptr);
  }
  const ExecStatusType status = PQresultStatus(res.get());
  if (status != PGRES_COMMAND_OK && status != PGRES_TUPLES_OK &&
      status != PGRES_EMPTY_QUERY) {
    throw_pg_result_error(pg_conn, res.get());
  }
  rowcount_ = -1;
#else
  throw NotSupportedError(
      "PostgreSQL support is not enabled in this build (PCP_HAS_POSTGRES not defined).");
#endif
}

std::optional<SqlRow> PostgresCursor::fetchone() {
  ensure_open();
  if (row_pos_ >= rows_.size()) {
    return std::nullopt;
  }
  return rows_[row_pos_++];
}

std::vector<SqlRow> PostgresCursor::fetchmany(std::size_t size) {
  ensure_open();
  std::vector<SqlRow> batch;
  const std::size_t remaining =
      (row_pos_ < rows_.size()) ? (rows_.size() - row_pos_) : 0U;
  const std::size_t count = std::min(size, remaining);
  batch.reserve(count);
  for (std::size_t i = 0; i < count; ++i) {
    batch.push_back(rows_[row_pos_++]);
  }
  return batch;
}

std::vector<SqlRow> PostgresCursor::fetchall() {
  ensure_open();
  std::vector<SqlRow> rest;
  if (row_pos_ < rows_.size()) {
    rest.reserve(rows_.size() - row_pos_);
    while (row_pos_ < rows_.size()) {
      rest.push_back(rows_[row_pos_++]);
    }
  }
  return rest;
}

void PostgresCursor::close() {
  if (closed_) {
    return;
  }
  reset_result_state();
  closed_ = true;
}

// ============================================================================
// PostgresConnection
// ============================================================================

PostgresConnection::PostgresConnection(const std::string& conninfo) {
#ifdef PCP_HAS_POSTGRES
  conn_ = PQconnectdb(conninfo.c_str());
  if (conn_ == nullptr) {
    throw OperationalError("Failed to allocate PostgreSQL connection (PQconnectdb)");
  }
  if (PQstatus(conn_) != CONNECTION_OK) {
    const char* err = PQerrorMessage(conn_);
    const std::string msg =
        std::string("Failed to connect to PostgreSQL: ") + (err ? err : "unknown error");
    PQfinish(conn_);
    conn_ = nullptr;
    throw OperationalError(msg);
  }
  closed_ = false;
#else
  (void)conninfo;
  throw NotSupportedError(
      "Cannot open PostgreSQL connection -- built without PCP_HAS_POSTGRES");
#endif
}

PostgresConnection::~PostgresConnection() {
  try {
    close();
  } catch (...) {
  }
}

void PostgresConnection::ensure_open() const {
  if (is_closed()) {
    throw InterfaceError("PostgreSQL connection is already closed.");
  }
}

#ifdef PCP_HAS_POSTGRES

void PostgresConnection::exec_control_command(const char* sql) {
  PgResultPtr res(PQexec(conn_, sql));
  if (!res) {
    throw_pg_result_error(conn_, nullptr);
  }
  const ExecStatusType st = PQresultStatus(res.get());
  if (st != PGRES_COMMAND_OK && st != PGRES_TUPLES_OK) {
    throw_pg_result_error(conn_, res.get());
  }
}

#endif  // PCP_HAS_POSTGRES

std::unique_ptr<Cursor> PostgresConnection::cursor() {
  ensure_open();
  return std::make_unique<PostgresCursor>(*this);
}

void PostgresConnection::close() {
  if (closed_) {
    return;
  }
#ifdef PCP_HAS_POSTGRES
  if (conn_ != nullptr) {
    PQfinish(conn_);
    conn_ = nullptr;
  }
#endif
  closed_ = true;
}

void PostgresConnection::commit() {
  ensure_open();
#ifdef PCP_HAS_POSTGRES
  if (in_transaction()) {
    exec_control_command("COMMIT");
  }
#endif
}

void PostgresConnection::rollback() {
  ensure_open();
#ifdef PCP_HAS_POSTGRES
  if (in_transaction()) {
    exec_control_command("ROLLBACK");
  }
#endif
}

bool PostgresConnection::in_transaction() const noexcept {
#ifdef PCP_HAS_POSTGRES
  if (closed_ || conn_ == nullptr || PQstatus(conn_) == CONNECTION_BAD) {
    return false;
  }
  const PGTransactionStatusType st = PQtransactionStatus(conn_);
  return st == PQTRANS_INTRANS || st == PQTRANS_INERROR || st == PQTRANS_ACTIVE;
#else
  return false;
#endif
}

bool PostgresConnection::is_closed() const noexcept {
#ifdef PCP_HAS_POSTGRES
  return closed_ || conn_ == nullptr || PQstatus(conn_) == CONNECTION_BAD;
#else
  return closed_;
#endif
}

void PostgresConnection::set_autocommit(bool autocommit) {
  ensure_open();
  if (in_transaction()) {
    throw ProgrammingError("set_autocommit cannot be used inside a transaction");
  }
  autocommit_ = autocommit;
}

void PostgresConnection::set_isolation_level(
    std::optional<IsolationLevel> level) {
  ensure_open();
  isolation_level_ = level.value_or(IsolationLevel::REPEATABLE_READ);
}

int PostgresConnection::server_version_num() const noexcept {
#ifdef PCP_HAS_POSTGRES
  if (is_closed()) {
    return 0;
  }
  return PQserverVersion(conn_);
#else
  return 0;
#endif
}

void PostgresConnection::ensure_transaction_started() {
  ensure_open();
#ifdef PCP_HAS_POSTGRES
  if (autocommit_ || PQtransactionStatus(conn_) != PQTRANS_IDLE) {
    return;
  }
  switch (isolation_level_) {
    case IsolationLevel::READ_COMMITTED:
      exec_control_command("BEGIN ISOLATION LEVEL READ COMMITTED");
      break;
    case IsolationLevel::REPEATABLE_READ:
      exec_control_command("BEGIN ISOLATION LEVEL REPEATABLE READ");
      break;
    case IsolationLevel::SERIALIZABLE:
      exec_control_command("BEGIN ISOLATION LEVEL SERIALIZABLE");
      break;
  }
#endif
}

// ============================================================================
// PostgresEngine
// ============================================================================

PostgresEngine::PostgresEngine(
    const config::DatabaseConnectionConfig& database_config)
    : DatabaseEngine(database_config) {
  allow_unsafe_locale_ = config_.allow_unsafe_locale;

  if (config_.config.is_object()) {
    const auto& cfg = config_.config;

    if (cfg.contains("allow_unsafe_locale") &&
        cfg["allow_unsafe_locale"].is_boolean()) {
      allow_unsafe_locale_ = cfg["allow_unsafe_locale"].get<bool>();
    }

    if (cfg.contains("synchronous_commit") &&
        cfg["synchronous_commit"].is_boolean()) {
      synchronous_commit_ = cfg["synchronous_commit"].get<bool>();
    }

    if (cfg.contains("statement_timeout")) {
      if (cfg["statement_timeout"].is_null()) {
        statement_timeout_ms_.reset();
      } else if (cfg["statement_timeout"].is_number_integer() ||
                 cfg["statement_timeout"].is_number_unsigned()) {
        statement_timeout_ms_ = cfg["statement_timeout"].get<int64_t>();
      } else if (cfg["statement_timeout"].is_string()) {
        statement_timeout_ms_ = pcp::util::parse_duration_ms(
            cfg["statement_timeout"].get<std::string>());
      }
    }

    if (cfg.contains("idle_in_transaction_session_timeout")) {
      if (cfg["idle_in_transaction_session_timeout"].is_null()) {
        idle_in_transaction_session_timeout_ms_.reset();
      } else if (cfg["idle_in_transaction_session_timeout"].is_number_integer() ||
                 cfg["idle_in_transaction_session_timeout"].is_number_unsigned()) {
        idle_in_transaction_session_timeout_ms_ =
            cfg["idle_in_transaction_session_timeout"].get<int64_t>();
      } else if (cfg["idle_in_transaction_session_timeout"].is_string()) {
        idle_in_transaction_session_timeout_ms_ = pcp::util::parse_duration_ms(
            cfg["idle_in_transaction_session_timeout"].get<std::string>());
      }
    } else if (config_.idle_in_transaction_session_timeout.has_value()) {
      idle_in_transaction_session_timeout_ms_ =
          config_.idle_in_transaction_session_timeout;
    }
  } else if (config_.idle_in_transaction_session_timeout.has_value()) {
    idle_in_transaction_session_timeout_ms_ =
        config_.idle_in_transaction_session_timeout;
  }
}

bool PostgresEngine::is_deadlock(const std::exception& error) const noexcept {
  const auto* db_err = dynamic_cast<const DatabaseError*>(&error);
  if (db_err == nullptr || !db_err->pgcode.has_value()) {
    return false;
  }
  return is_pg_deadlock_sqlstate(*db_err->pgcode);
}

bool PostgresEngine::is_connection_closed(
    const Connection& conn) const noexcept {
  return conn.is_closed();
}

std::string PostgresEngine::convert_param_style(std::string_view sql) const {
  return rewrite_qmark_to_dollar(sql);
}

void PostgresEngine::lock_table(Cursor& txn, std::string_view table) const {
  txn.execute(build_lock_table_sql(table, "EXCLUSIVE"));
}

bool PostgresEngine::in_transaction(const Connection& conn) const noexcept {
  return conn.in_transaction();
}

void PostgresEngine::attempt_to_set_autocommit(Connection& conn,
                                               bool autocommit) const {
  conn.set_autocommit(autocommit);
}

void PostgresEngine::attempt_to_set_isolation_level(
    Connection& conn,
    std::optional<IsolationLevel> isolation_level) const {
  conn.set_isolation_level(
      isolation_level.value_or(default_isolation_level_));
}

void PostgresEngine::execute_script(Cursor& cursor,
                                    std::string_view script) const {
  const std::string expanded = replace_auto_increment_placeholder(
      script, auto_increment_primary_key_sql());

  // Соответствует postgres.py:274-289: текущая транзакция фиксируется в
  // cursor.executescript(), затем скрипт выполняется внутри новой транзакции,
  // которая остаётся открытой для последующего commit() вызывающей стороной.
  cursor.executescript("BEGIN TRANSACTION;\n" + expanded);
}

std::pair<std::string, std::string> PostgresEngine::get_db_locale(
    Cursor& txn) const {
  txn.execute(
      "SELECT datcollate, datctype FROM pg_database "
      "WHERE datname = current_database()");
  const auto row = txn.fetchone();
  if (!row.has_value() || row->size() < 2) {
    throw IncorrectDatabaseSetup(
        "Failed to query PostgreSQL database locale from pg_database.");
  }
  return {sql_as_str((*row)[0]), sql_as_str((*row)[1])};
}

void PostgresEngine::check_database(Connection& db_conn,
                                    bool allow_outdated_version) const {
  auto log = pcp::logging::get_logger("pcp.storage.engines.postgres");

  const int ver = db_conn.server_version_num();
  version_.store(ver, std::memory_order_release);

  if (!allow_outdated_version && ver < MIN_POSTGRES_VERSION_NUMBER) {
    throw std::runtime_error("Synapse requires PostgreSQL 14 or above.");
  }

  auto txn = db_conn.cursor();
  txn->execute("SHOW SERVER_ENCODING");
  const auto rows = txn->fetchall();
  if (!rows.empty() && !rows[0].empty()) {
    const std::string encoding = sql_as_str(rows[0][0]);
    if (encoding != "UTF8") {
      throw IncorrectDatabaseSetup(
          "Database has incorrect encoding: '" + encoding +
          "' instead of 'UTF8'\n"
          "See docs/postgres.md for more information.");
    }
  }

  const auto [collation, ctype] = get_db_locale(*txn);
  if (collation != "C") {
    log->warning("Database has incorrect collation of '" + collation +
                 "'. Should be 'C'");
    if (!allow_unsafe_locale_) {
      throw IncorrectDatabaseSetup(
          "Database has incorrect collation of '" + collation +
          "'. Should be 'C'\n"
          "See docs/postgres.md for more information. You can override this check by "
          "setting 'allow_unsafe_locale' to true in the database config.");
    }
  }

  if (ctype != "C") {
    if (!allow_unsafe_locale_) {
      log->warning("Database has incorrect ctype of '" + ctype +
                   "'. Should be 'C'");
      throw IncorrectDatabaseSetup(
          "Database has incorrect ctype of '" + ctype +
          "'. Should be 'C'\n"
          "See docs/postgres.md for more information. You can override this check by "
          "setting 'allow_unsafe_locale' to true in the database config.");
    }
  }

  txn->close();
}

void PostgresEngine::check_new_database(Cursor& txn) const {
  if (allow_unsafe_locale_) {
    return;
  }

  const auto [collation, ctype] = get_db_locale(txn);

  std::vector<std::string> errors;
  if (collation != "C") {
    errors.push_back("    - 'COLLATE' is set to '" + collation +
                     "'. Should be 'C'");
  }
  if (ctype != "C") {
    errors.push_back("    - 'CTYPE' is set to '" + ctype + "'. Should be 'C'");
  }

  if (!errors.empty()) {
    std::string joined;
    for (std::size_t i = 0; i < errors.size(); ++i) {
      if (i > 0) {
        joined.push_back('\n');
      }
      joined += errors[i];
    }
    throw IncorrectDatabaseSetup(
        "Database is incorrectly configured:\n\n" + joined +
        "\n\nSee docs/postgres.md for more information. You can override this check by "
        "setting 'allow_unsafe_locale' to true in the database config.");
  }
}

void PostgresEngine::on_new_connection(Connection& db_conn) const {
  db_conn.set_isolation_level(default_isolation_level_);

  auto cursor = db_conn.cursor();

  // Устанавливаем вывод bytea в формате escape (postgres.py:196).
  cursor->execute("SET bytea_output TO escape");

  // Асинхронный commit, если отключён synchronous_commit (postgres.py:201-202).
  if (!synchronous_commit_) {
    cursor->execute("SET synchronous_commit TO OFF");
  }

  // Используем set_config(..., ?, false), так как utility-команда SET не поддерживает
  // позиционные параметры $1 в расширенном протоколе libpq PQexecParams.
  if (statement_timeout_ms_.has_value()) {
    cursor->execute("SELECT set_config('statement_timeout', ?, false)",
                    {std::to_string(*statement_timeout_ms_)});
  }

  if (idle_in_transaction_session_timeout_ms_.has_value()) {
    cursor->execute(
        "SELECT set_config('idle_in_transaction_session_timeout', ?, false)",
        {std::to_string(*idle_in_transaction_session_timeout_ms_)});
  }

  cursor->close();
  db_conn.commit();
}

std::string PostgresEngine::server_version() const {
  return format_pg_server_version(version_.load(std::memory_order_acquire));
}

std::unique_ptr<Connection> PostgresEngine::open_connection(
    bool init_connection) const {
#ifdef PCP_HAS_POSTGRES
  auto conn = std::make_unique<PostgresConnection>(
      config_.build_postgres_conninfo());
  const int ver = conn->server_version_num();
  if (ver > 0) {
    version_.store(ver, std::memory_order_release);
  }
  if (init_connection) {
    on_new_connection(*conn);
  }
  return conn;
#else
  throw NotSupportedError(
      "Cannot create PostgresConnection -- built without PCP_HAS_POSTGRES");
#endif
}

}  // namespace pcp::storage::engines
