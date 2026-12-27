// Реализация обработчиков аутентификации, UIAA (User-Interactive Authentication),
// управления токенами доступа/обновления/входа, хеширования паролей
// (OpenSSL PBKDF2/scrypt + совместимый OpenBSD EksBlowfish bcrypt),
// сторонних провайдеров парольной аутентификации и macaroon-аутентификации.
// Перевод synapse/handlers/auth.py (2508 строк) Matrix Synapse v1.167.1 в C++23.

#include "pcp/handlers/auth.hpp"

#include "pcp/api/auth_blocking.hpp"
#include "pcp/api/urls.hpp"
#include "pcp/http/client.hpp"
#include "pcp/http/server.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/module_api/module_api.hpp"
#include "pcp/push/pushers.hpp"
#include "pcp/storage/databases/main/appservice_ips_lock.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/deviceinbox.hpp"
#include "pcp/storage/databases/main/devices.hpp"
#include "pcp/storage/databases/main/profile_filtering_tags.hpp"
#include "pcp/storage/databases/main/registration.hpp"
#include "pcp/storage/databases/main/room.hpp"
#include "pcp/util/hash.hpp"
#include "pcp/util/stringutils.hpp"
#include "pcp/util/threepids.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cmath>
#include <cstring>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <unordered_set>

namespace pcp::handlers {

namespace {

inline constexpr std::string_view kInvalidUsernameOrPassword =
    "Invalid username or password";

std::shared_ptr<pcp::logging::Logger> auth_logger() {
  static auto logger = pcp::logging::get_logger("synapse.handlers.auth");
  return logger;
}

// Преобразует ASCII-символы строки к нижнему регистру.
std::string to_lower_ascii(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  for (const unsigned char ch : input) {
    out.push_back(static_cast<char>(std::tolower(ch)));
  }
  return out;
}

// Безопасный разбор целого числа из string_view.
std::optional<std::int64_t> parse_int64_strict(std::string_view sv) noexcept {
  if (sv.empty()) {
    return std::nullopt;
  }
  std::int64_t value = 0;
  const char* begin = sv.data();
  const char* end = sv.data() + sv.size();
  const auto res = std::from_chars(begin, end, value);
  if (res.ec != std::errc{} || res.ptr != end) {
    return std::nullopt;
  }
  return value;
}

// ============================================================================
// Кодирование и декодирование UTF-8 + нормализация NFKC для паролей
// ============================================================================

bool decode_utf8_next(std::string_view s,
                      std::size_t& pos,
                      std::uint32_t& cp) noexcept {
  if (pos >= s.size()) {
    return false;
  }
  const unsigned char b0 = static_cast<unsigned char>(s[pos]);
  if (b0 < 0x80u) {
    cp = b0;
    ++pos;
    return true;
  }
  if ((b0 & 0xE0u) == 0xC0u && pos + 1 < s.size()) {
    const unsigned char b1 = static_cast<unsigned char>(s[pos + 1]);
    if ((b1 & 0xC0u) == 0x80u) {
      const std::uint32_t v =
          ((static_cast<std::uint32_t>(b0 & 0x1Fu) << 6) |
           static_cast<std::uint32_t>(b1 & 0x3Fu));
      if (v >= 0x80u) {
        cp = v;
        pos += 2;
        return true;
      }
    }
  } else if ((b0 & 0xF0u) == 0xE0u && pos + 2 < s.size()) {
    const unsigned char b1 = static_cast<unsigned char>(s[pos + 1]);
    const unsigned char b2 = static_cast<unsigned char>(s[pos + 2]);
    if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u) {
      const std::uint32_t v =
          ((static_cast<std::uint32_t>(b0 & 0x0Fu) << 12) |
           (static_cast<std::uint32_t>(b1 & 0x3Fu) << 6) |
           static_cast<std::uint32_t>(b2 & 0x3Fu));
      if (v >= 0x800u && !(v >= 0xD800u && v <= 0xDFFFu)) {
        cp = v;
        pos += 3;
        return true;
      }
    }
  } else if ((b0 & 0xF8u) == 0xF0u && pos + 3 < s.size()) {
    const unsigned char b1 = static_cast<unsigned char>(s[pos + 1]);
    const unsigned char b2 = static_cast<unsigned char>(s[pos + 2]);
    const unsigned char b3 = static_cast<unsigned char>(s[pos + 3]);
    if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u &&
        (b3 & 0xC0u) == 0x80u) {
      const std::uint32_t v =
          ((static_cast<std::uint32_t>(b0 & 0x07u) << 18) |
           (static_cast<std::uint32_t>(b1 & 0x3Fu) << 12) |
           (static_cast<std::uint32_t>(b2 & 0x3Fu) << 6) |
           static_cast<std::uint32_t>(b3 & 0x3Fu));
      if (v >= 0x10000u && v <= 0x10FFFFu) {
        cp = v;
        pos += 4;
        return true;
      }
    }
  }
  // Некорректный байт сохраняем как есть (для побайтовой устойчивости).
  cp = 0xFFFFFFFFu;
  ++pos;
  return true;
}

void append_utf8_cp(std::string& out, std::uint32_t cp) {
  if (cp < 0x80u) {
    out.push_back(static_cast<char>(cp));
  } else if (cp < 0x800u) {
    out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
    out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
  } else if (cp < 0x10000u) {
    out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
    out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
    out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
  } else if (cp <= 0x10FFFFu) {
    out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
    out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
    out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
    out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
  }
}

// Композиция базовых латинских и кириллических пар (базовый символ + комбинирующий диакритик)
// для соответствия NFKC/NFC распространённым паролям.
std::optional<std::uint32_t> try_compose_pair(std::uint32_t base,
                                              std::uint32_t comb) noexcept {
  struct ComposeEntry {
    std::uint32_t base;
    std::uint32_t comb;
    std::uint32_t composed;
  };
  static constexpr std::array<ComposeEntry, 62> kComposeTable = {{
      // Латиница (заглавные и строчные с grave/acute/circumflex/tilde/diaeresis/ring/cedilla).
      {0x0041u, 0x0300u, 0x00C0u}, {0x0041u, 0x0301u, 0x00C1u},
      {0x0041u, 0x0302u, 0x00C2u}, {0x0041u, 0x0303u, 0x00C3u},
      {0x0041u, 0x0308u, 0x00C4u}, {0x0041u, 0x030Au, 0x00C5u},
      {0x0043u, 0x0327u, 0x00C7u}, {0x0045u, 0x0300u, 0x00C8u},
      {0x0045u, 0x0301u, 0x00C9u}, {0x0045u, 0x0302u, 0x00CAu},
      {0x0045u, 0x0308u, 0x00CBu}, {0x0049u, 0x0300u, 0x00CCu},
      {0x0049u, 0x0301u, 0x00CDu}, {0x0049u, 0x0302u, 0x00CEu},
      {0x0049u, 0x0308u, 0x00CFu}, {0x004Eu, 0x0303u, 0x00D1u},
      {0x004Fu, 0x0300u, 0x00D2u}, {0x004Fu, 0x0301u, 0x00D3u},
      {0x004Fu, 0x0302u, 0x00D4u}, {0x004Fu, 0x0303u, 0x00D5u},
      {0x004Fu, 0x0308u, 0x00D6u}, {0x0055u, 0x0300u, 0x00D9u},
      {0x0055u, 0x0301u, 0x00DAu}, {0x0055u, 0x0302u, 0x00DBu},
      {0x0055u, 0x0308u, 0x00DCu}, {0x0059u, 0x0301u, 0x00DDu},
      {0x0061u, 0x0300u, 0x00E0u}, {0x0061u, 0x0301u, 0x00E1u},
      {0x0061u, 0x0302u, 0x00E2u}, {0x0061u, 0x0303u, 0x00E3u},
      {0x0061u, 0x0308u, 0x00E4u}, {0x0061u, 0x030Au, 0x00E5u},
      {0x0063u, 0x0327u, 0x00E7u}, {0x0065u, 0x0300u, 0x00E8u},
      {0x0065u, 0x0301u, 0x00E9u}, {0x0065u, 0x0302u, 0x00EAu},
      {0x0065u, 0x0308u, 0x00EBu}, {0x0069u, 0x0300u, 0x00ECu},
      {0x0069u, 0x0301u, 0x00EDu}, {0x0069u, 0x0302u, 0x00EEu},
      {0x0069u, 0x0308u, 0x00EFu}, {0x006Eu, 0x0303u, 0x00F1u},
      {0x006Fu, 0x0300u, 0x00F2u}, {0x006Fu, 0x0301u, 0x00F3u},
      {0x006Fu, 0x0302u, 0x00F4u}, {0x006Fu, 0x0303u, 0x00F5u},
      {0x006Fu, 0x0308u, 0x00F6u}, {0x0075u, 0x0300u, 0x00F9u},
      {0x0075u, 0x0301u, 0x00FAu}, {0x0075u, 0x0302u, 0x00FBu},
      {0x0075u, 0x0308u, 0x00FCu}, {0x0079u, 0x0301u, 0x00FDu},
      {0x0079u, 0x0308u, 0x00FFu},
      // Кириллица: Й, й, Ё, ё, Ї, ї, Ѓ, ѓ, Ќ, ќ.
      {0x0418u, 0x0306u, 0x0419u}, {0x0438u, 0x0306u, 0x0439u},
      {0x0415u, 0x0308u, 0x0401u}, {0x0435u, 0x0308u, 0x0451u},
      {0x0406u, 0x0308u, 0x0407u}, {0x0456u, 0x0308u, 0x0457u},
      {0x0413u, 0x0301u, 0x0403u}, {0x0433u, 0x0301u, 0x0453u},
      {0x041Au, 0x0301u, 0x040Cu},
  }};
  for (const auto& entry : kComposeTable) {
    if (entry.base == base && entry.comb == comb) {
      return entry.composed;
    }
  }
  return std::nullopt;
}

// ============================================================================
// Чистая C++23 реализация OpenBSD EksBlowfish bcrypt ($2a$, $2b$, $2y$)
// ============================================================================

inline constexpr std::string_view kBcryptBase64Alphabet =
    "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

static constexpr std::array<std::uint32_t, 18> kBlowfishInitP = {
    0x243f6a88u, 0x85a308d3u, 0x13198a2eu, 0x03707344u, 0xa4093822u, 0x299f31d0u,
    0x082efa98u, 0xec4e6c89u, 0x452821e6u, 0x38d01377u, 0xbe5466cfu, 0x34e90c6cu,
    0xc0ac29b7u, 0xc97c50ddu, 0x3f84d5b5u, 0xb5470917u, 0x9216d5d9u, 0x8979fb1bu,
};

static constexpr std::array<std::array<std::uint32_t, 256>, 4> kBlowfishInitS = {{
    {
        0xd1310ba6u, 0x98dfb5acu, 0x2ffd72dbu, 0xd01adfb7u, 0xb8e1afedu, 0x6a267e96u, 0xba7c9045u, 0xf12c7f99u,
        0x24a19947u, 0xb3916cf7u, 0x0801f2e2u, 0x858efc16u, 0x636920d8u, 0x71574e69u, 0xa458fea3u, 0xf4933d7eu,
        0x0d95748fu, 0x728eb658u, 0x718bcd58u, 0x82154aeeu, 0x7b54a41du, 0xc25a59b5u, 0x9c30d539u, 0x2af26013u,
        0xc5d1b023u, 0x286085f0u, 0xca417918u, 0xb8db38efu, 0x8e79dcb0u, 0x603a180eu, 0x6c9e0e8bu, 0xb01e8a3eu,
        0xd71577c1u, 0xbd314b27u, 0x78af2fdau, 0x55605c60u, 0xe65525f3u, 0xaa55ab94u, 0x57489862u, 0x63e81440u,
        0x55ca396au, 0x2aab10b6u, 0xb4cc5c34u, 0x1141e8ceu, 0xa15486afu, 0x7c72e993u, 0xb3ee1411u, 0x636fbc2au,
        0x2ba9c55du, 0x741831f6u, 0xce5c3e16u, 0x9b87931eu, 0xafd6ba33u, 0x6c24cf5cu, 0x7a325381u, 0x28958677u,
        0x3b8f4898u, 0x6b4bb9afu, 0xc4bfe81bu, 0x66282193u, 0x61d809ccu, 0xfb21a991u, 0x487cac60u, 0x5dec8032u,
        0xef845d5du, 0xe98575b1u, 0xdc262302u, 0xeb651b88u, 0x23893e81u, 0xd396acc5u, 0x0f6d6ff3u, 0x83f44239u,
        0x2e0b4482u, 0xa4842004u, 0x69c8f04au, 0x9e1f9b5eu, 0x21c66842u, 0xf6e96c9au, 0x670c9c61u, 0xabd388f0u,
        0x6a51a0d2u, 0xd8542f68u, 0x960fa728u, 0xab5133a3u, 0x6eef0b6cu, 0x137a3be4u, 0xba3bf050u, 0x7efb2a98u,
        0xa1f1651du, 0x39af0176u, 0x66ca593eu, 0x82430e88u, 0x8cee8619u, 0x456f9fb4u, 0x7d84a5c3u, 0x3b8b5ebeu,
        0xe06f75d8u, 0x85c12073u, 0x401a449fu, 0x56c16aa6u, 0x4ed3aa62u, 0x363f7706u, 0x1bfedf72u, 0x429b023du,
        0x37d0d724u, 0xd00a1248u, 0xdb0fead3u, 0x49f1c09bu, 0x075372c9u, 0x80991b7bu, 0x25d479d8u, 0xf6e8def7u,
        0xe3fe501au, 0xb6794c3bu, 0x976ce0bdu, 0x04c006bau, 0xc1a94fb6u, 0x409f60c4u, 0x5e5c9ec2u, 0x196a2463u,
        0x68fb6fafu, 0x3e6c53b5u, 0x1339b2ebu, 0x3b52ec6fu, 0x6dfc511fu, 0x9b30952cu, 0xcc814544u, 0xaf5ebd09u,
        0xbee3d004u, 0xde334afdu, 0x660f2807u, 0x192e4bb3u, 0xc0cba857u, 0x45c8740fu, 0xd20b5f39u, 0xb9d3fbdbu,
        0x5579c0bdu, 0x1a60320au, 0xd6a100c6u, 0x402c7279u, 0x679f25feu, 0xfb1fa3ccu, 0x8ea5e9f8u, 0xdb3222f8u,
        0x3c7516dfu, 0xfd616b15u, 0x2f501ec8u, 0xad0552abu, 0x323db5fau, 0xfd238760u, 0x53317b48u, 0x3e00df82u,
        0x9e5c57bbu, 0xca6f8ca0u, 0x1a87562eu, 0xdf1769dbu, 0xd542a8f6u, 0x287effc3u, 0xac6732c6u, 0x8c4f5573u,
        0x695b27b0u, 0xbbca58c8u, 0xe1ffa35du, 0xb8f011a0u, 0x10fa3d98u, 0xfd2183b8u, 0x4afcb56cu, 0x2dd1d35bu,
        0x9a53e479u, 0xb6f84565u, 0xd28e49bcu, 0x4bfb9790u, 0xe1ddf2dau, 0xa4cb7e33u, 0x62fb1341u, 0xcee4c6e8u,
        0xef20cadau, 0x36774c01u, 0xd07e9efeu, 0x2bf11fb4u, 0x95dbda4du, 0xae909198u, 0xeaad8e71u, 0x6b93d5a0u,
        0xd08ed1d0u, 0xafc725e0u, 0x8e3c5b2fu, 0x8e7594b7u, 0x8ff6e2fbu, 0xf2122b64u, 0x8888b812u, 0x900df01cu,
        0x4fad5ea0u, 0x688fc31cu, 0xd1cff191u, 0xb3a8c1adu, 0x2f2f2218u, 0xbe0e1777u, 0xea752dfeu, 0x8b021fa1u,
        0xe5a0cc0fu, 0xb56f74e8u, 0x18acf3d6u, 0xce89e299u, 0xb4a84fe0u, 0xfd13e0b7u, 0x7cc43b81u, 0xd2ada8d9u,
        0x165fa266u, 0x80957705u, 0x93cc7314u, 0x211a1477u, 0xe6ad2065u, 0x77b5fa86u, 0xc75442f5u, 0xfb9d35cfu,
        0xebcdaf0cu, 0x7b3e89a0u, 0xd6411bd3u, 0xae1e7e49u, 0x00250e2du, 0x2071b35eu, 0x226800bbu, 0x57b8e0afu,
        0x2464369bu, 0xf009b91eu, 0x5563911du, 0x59dfa6aau, 0x78c14389u, 0xd95a537fu, 0x207d5ba2u, 0x02e5b9c5u,
        0x83260376u, 0x6295cfa9u, 0x11c81968u, 0x4e734a41u, 0xb3472dcau, 0x7b14a94au, 0x1b510052u, 0x9a532915u,
        0xd60f573fu, 0xbc9bc6e4u, 0x2b60a476u, 0x81e67400u, 0x08ba6fb5u, 0x571be91fu, 0xf296ec6bu, 0x2a0dd915u,
        0xb6636521u, 0xe7b9f9b6u, 0xff34052eu, 0xc5855664u, 0x53b02d5du, 0xa99f8fa1u, 0x08ba4799u, 0x6e85076au,
    },
    {
        0x4b7a70e9u, 0xb5b32944u, 0xdb75092eu, 0xc4192623u, 0xad6ea6b0u, 0x49a7df7du, 0x9cee60b8u, 0x8fedb266u,
        0xecaa8c71u, 0x699a17ffu, 0x5664526cu, 0xc2b19ee1u, 0x193602a5u, 0x75094c29u, 0xa0591340u, 0xe4183a3eu,
        0x3f54989au, 0x5b429d65u, 0x6b8fe4d6u, 0x99f73fd6u, 0xa1d29c07u, 0xefe830f5u, 0x4d2d38e6u, 0xf0255dc1u,
        0x4cdd2086u, 0x8470eb26u, 0x6382e9c6u, 0x021ecc5eu, 0x09686b3fu, 0x3ebaefc9u, 0x3c971814u, 0x6b6a70a1u,
        0x687f3584u, 0x52a0e286u, 0xb79c5305u, 0xaa500737u, 0x3e07841cu, 0x7fdeae5cu, 0x8e7d44ecu, 0x5716f2b8u,
        0xb03ada37u, 0xf0500c0du, 0xf01c1f04u, 0x0200b3ffu, 0xae0cf51au, 0x3cb574b2u, 0x25837a58u, 0xdc0921bdu,
        0xd19113f9u, 0x7ca92ff6u, 0x94324773u, 0x22f54701u, 0x3ae5e581u, 0x37c2dadcu, 0xc8b57634u, 0x9af3dda7u,
        0xa9446146u, 0x0fd0030eu, 0xecc8c73eu, 0xa4751e41u, 0xe238cd99u, 0x3bea0e2fu, 0x3280bba1u, 0x183eb331u,
        0x4e548b38u, 0x4f6db908u, 0x6f420d03u, 0xf60a04bfu, 0x2cb81290u, 0x24977c79u, 0x5679b072u, 0xbcaf89afu,
        0xde9a771fu, 0xd9930810u, 0xb38bae12u, 0xdccf3f2eu, 0x5512721fu, 0x2e6b7124u, 0x501adde6u, 0x9f84cd87u,
        0x7a584718u, 0x7408da17u, 0xbc9f9abcu, 0xe94b7d8cu, 0xec7aec3au, 0xdb851dfau, 0x63094366u, 0xc464c3d2u,
        0xef1c1847u, 0x3215d908u, 0xdd433b37u, 0x24c2ba16u, 0x12a14d43u, 0x2a65c451u, 0x50940002u, 0x133ae4ddu,
        0x71dff89eu, 0x10314e55u, 0x81ac77d6u, 0x5f11199bu, 0x043556f1u, 0xd7a3c76bu, 0x3c11183bu, 0x5924a509u,
        0xf28fe6edu, 0x97f1fbfau, 0x9ebabf2cu, 0x1e153c6eu, 0x86e34570u, 0xeae96fb1u, 0x860e5e0au, 0x5a3e2ab3u,
        0x771fe71cu, 0x4e3d06fau, 0x2965dcb9u, 0x99e71d0fu, 0x803e89d6u, 0x5266c825u, 0x2e4cc978u, 0x9c10b36au,
        0xc6150ebau, 0x94e2ea78u, 0xa5fc3c53u, 0x1e0a2df4u, 0xf2f74ea7u, 0x361d2b3du, 0x1939260fu, 0x19c27960u,
        0x5223a708u, 0xf71312b6u, 0xebadfe6eu, 0xeac31f66u, 0xe3bc4595u, 0xa67bc883u, 0xb17f37d1u, 0x018cff28u,
        0xc332ddefu, 0xbe6c5aa5u, 0x65582185u, 0x68ab9802u, 0xeecea50fu, 0xdb2f953bu, 0x2aef7dadu, 0x5b6e2f84u,
        0x1521b628u, 0x29076170u, 0xecdd4775u, 0x619f1510u, 0x13cca830u, 0xeb61bd96u, 0x0334fe1eu, 0xaa0363cfu,
        0xb5735c90u, 0x4c70a239u, 0xd59e9e0bu, 0xcbaade14u, 0xeecc86bcu, 0x60622ca7u, 0x9cab5cabu, 0xb2f3846eu,
        0x648b1eafu, 0x19bdf0cau, 0xa02369b9u, 0x655abb50u, 0x40685a32u, 0x3c2ab4b3u, 0x319ee9d5u, 0xc021b8f7u,
        0x9b540b19u, 0x875fa099u, 0x95f7997eu, 0x623d7da8u, 0xf837889au, 0x97e32d77u, 0x11ed935fu, 0x16681281u,
        0x0e358829u, 0xc7e61fd6u, 0x96dedfa1u, 0x7858ba99u, 0x57f584a5u, 0x1b227263u, 0x9b83c3ffu, 0x1ac24696u,
        0xcdb30aebu, 0x532e3054u, 0x8fd948e4u, 0x6dbc3128u, 0x58ebf2efu, 0x34c6ffeau, 0xfe28ed61u, 0xee7c3c73u,
        0x5d4a14d9u, 0xe864b7e3u, 0x42105d14u, 0x203e13e0u, 0x45eee2b6u, 0xa3aaabeau, 0xdb6c4f15u, 0xfacb4fd0u,
        0xc742f442u, 0xef6abbb5u, 0x654f3b1du, 0x41cd2105u, 0xd81e799eu, 0x86854dc7u, 0xe44b476au, 0x3d816250u,
        0xcf62a1f2u, 0x5b8d2646u, 0xfc8883a0u, 0xc1c7b6a3u, 0x7f1524c3u, 0x69cb7492u, 0x47848a0bu, 0x5692b285u,
        0x095bbf00u, 0xad19489du, 0x1462b174u, 0x23820e00u, 0x58428d2au, 0x0c55f5eau, 0x1dadf43eu, 0x233f7061u,
        0x3372f092u, 0x8d937e41u, 0xd65fecf1u, 0x6c223bdbu, 0x7cde3759u, 0xcbee7460u, 0x4085f2a7u, 0xce77326eu,
        0xa6078084u, 0x19f8509eu, 0xe8efd855u, 0x61d99735u, 0xa969a7aau, 0xc50c06c2u, 0x5a04abfcu, 0x800bcadcu,
        0x9e447a2eu, 0xc3453484u, 0xfdd56705u, 0x0e1e9ec9u, 0xdb73dbd3u, 0x105588cdu, 0x675fda79u, 0xe3674340u,
        0xc5c43465u, 0x713e38d8u, 0x3d28f89eu, 0xf16dff20u, 0x153e21e7u, 0x8fb03d4au, 0xe6e39f2bu, 0xdb83adf7u,
    },
    {
        0xe93d5a68u, 0x948140f7u, 0xf64c261cu, 0x94692934u, 0x411520f7u, 0x7602d4f7u, 0xbcf46b2eu, 0xd4a20068u,
        0xd4082471u, 0x3320f46au, 0x43b7d4b7u, 0x500061afu, 0x1e39f62eu, 0x97244546u, 0x14214f74u, 0xbf8b8840u,
        0x4d95fc1du, 0x96b591afu, 0x70f4ddd3u, 0x66a02f45u, 0xbfbc09ecu, 0x03bd9785u, 0x7fac6dd0u, 0x31cb8504u,
        0x96eb27b3u, 0x55fd3941u, 0xda2547e6u, 0xabca0a9au, 0x28507825u, 0x530429f4u, 0x0a2c86dau, 0xe9b66dfbu,
        0x68dc1462u, 0xd7486900u, 0x680ec0a4u, 0x27a18deeu, 0x4f3ffea2u, 0xe887ad8cu, 0xb58ce006u, 0x7af4d6b6u,
        0xaace1e7cu, 0xd3375fecu, 0xce78a399u, 0x406b2a42u, 0x20fe9e35u, 0xd9f385b9u, 0xee39d7abu, 0x3b124e8bu,
        0x1dc9faf7u, 0x4b6d1856u, 0x26a36631u, 0xeae397b2u, 0x3a6efa74u, 0xdd5b4332u, 0x6841e7f7u, 0xca7820fbu,
        0xfb0af54eu, 0xd8feb397u, 0x454056acu, 0xba489527u, 0x55533a3au, 0x20838d87u, 0xfe6ba9b7u, 0xd096954bu,
        0x55a867bcu, 0xa1159a58u, 0xcca92963u, 0x99e1db33u, 0xa62a4a56u, 0x3f3125f9u, 0x5ef47e1cu, 0x9029317cu,
        0xfdf8e802u, 0x04272f70u, 0x80bb155cu, 0x05282ce3u, 0x95c11548u, 0xe4c66d22u, 0x48c1133fu, 0xc70f86dcu,
        0x07f9c9eeu, 0x41041f0fu, 0x404779a4u, 0x5d886e17u, 0x325f51ebu, 0xd59bc0d1u, 0xf2bcc18fu, 0x41113564u,
        0x257b7834u, 0x602a9c60u, 0xdff8e8a3u, 0x1f636c1bu, 0x0e12b4c2u, 0x02e1329eu, 0xaf664fd1u, 0xcad18115u,
        0x6b2395e0u, 0x333e92e1u, 0x3b240b62u, 0xeebeb922u, 0x85b2a20eu, 0xe6ba0d99u, 0xde720c8cu, 0x2da2f728u,
        0xd0127845u, 0x95b794fdu, 0x647d0862u, 0xe7ccf5f0u, 0x5449a36fu, 0x877d48fau, 0xc39dfd27u, 0xf33e8d1eu,
        0x0a476341u, 0x992eff74u, 0x3a6f6eabu, 0xf4f8fd37u, 0xa812dc60u, 0xa1ebddf8u, 0x991be14cu, 0xdb6e6b0du,
        0xc67b5510u, 0x6d672c37u, 0x2765d43bu, 0xdcd0e804u, 0xf1290dc7u, 0xcc00ffa3u, 0xb5390f92u, 0x690fed0bu,
        0x667b9ffbu, 0xcedb7d9cu, 0xa091cf0bu, 0xd9155ea3u, 0xbb132f88u, 0x515bad24u, 0x7b9479bfu, 0x763bd6ebu,
        0x37392eb3u, 0xcc115979u, 0x8026e297u, 0xf42e312du, 0x6842ada7u, 0xc66a2b3bu, 0x12754cccu, 0x782ef11cu,
        0x6a124237u, 0xb79251e7u, 0x06a1bbe6u, 0x4bfb6350u, 0x1a6b1018u, 0x11caedfau, 0x3d25bdd8u, 0xe2e1c3c9u,
        0x44421659u, 0x0a121386u, 0xd90cec6eu, 0xd5abea2au, 0x64af674eu, 0xda86a85fu, 0xbebfe988u, 0x64e4c3feu,
        0x9dbc8057u, 0xf0f7c086u, 0x60787bf8u, 0x6003604du, 0xd1fd8346u, 0xf6381fb0u, 0x7745ae04u, 0xd736fcccu,
        0x83426b33u, 0xf01eab71u, 0xb0804187u, 0x3c005e5fu, 0x77a057beu, 0xbde8ae24u, 0x55464299u, 0xbf582e61u,
        0x4e58f48fu, 0xf2ddfda2u, 0xf474ef38u, 0x8789bdc2u, 0x5366f9c3u, 0xc8b38e74u, 0xb475f255u, 0x46fcd9b9u,
        0x7aeb2661u, 0x8b1ddf84u, 0x846a0e79u, 0x915f95e2u, 0x466e598eu, 0x20b45770u, 0x8cd55591u, 0xc902de4cu,
        0xb90bace1u, 0xbb8205d0u, 0x11a86248u, 0x7574a99eu, 0xb77f19b6u, 0xe0a9dc09u, 0x662d09a1u, 0xc4324633u,
        0xe85a1f02u, 0x09f0be8cu, 0x4a99a025u, 0x1d6efe10u, 0x1ab93d1du, 0x0ba5a4dfu, 0xa186f20fu, 0x2868f169u,
        0xdcb7da83u, 0x573906feu, 0xa1e2ce9bu, 0x4fcd7f52u, 0x50115e01u, 0xa70683fau, 0xa002b5c4u, 0x0de6d027u,
        0x9af88c27u, 0x773f8641u, 0xc3604c06u, 0x61a806b5u, 0xf0177a28u, 0xc0f586e0u, 0x006058aau, 0x30dc7d62u,
        0x11e69ed7u, 0x2338ea63u, 0x53c2dd94u, 0xc2c21634u, 0xbbcbee56u, 0x90bcb6deu, 0xebfc7da1u, 0xce591d76u,
        0x6f05e409u, 0x4b7c0188u, 0x39720a3du, 0x7c927c24u, 0x86e3725fu, 0x724d9db9u, 0x1ac15bb4u, 0xd39eb8fcu,
        0xed545578u, 0x08fca5b5u, 0xd83d7cd3u, 0x4dad0fc4u, 0x1e50ef5eu, 0xb161e6f8u, 0xa28514d9u, 0x6c51133cu,
        0x6fd5c7e7u, 0x56e14ec4u, 0x362abfceu, 0xddc6c837u, 0xd79a3234u, 0x92638212u, 0x670efa8eu, 0x406000e0u,
    },
    {
        0x3a39ce37u, 0xd3faf5cfu, 0xabc27737u, 0x5ac52d1bu, 0x5cb0679eu, 0x4fa33742u, 0xd3822740u, 0x99bc9bbeu,
        0xd5118e9du, 0xbf0f7315u, 0xd62d1c7eu, 0xc700c47bu, 0xb78c1b6bu, 0x21a19045u, 0xb26eb1beu, 0x6a366eb4u,
        0x5748ab2fu, 0xbc946e79u, 0xc6a376d2u, 0x6549c2c8u, 0x530ff8eeu, 0x468dde7du, 0xd5730a1du, 0x4cd04dc6u,
        0x2939bbdbu, 0xa9ba4650u, 0xac9526e8u, 0xbe5ee304u, 0xa1fad5f0u, 0x6a2d519au, 0x63ef8ce2u, 0x9a86ee22u,
        0xc089c2b8u, 0x43242ef6u, 0xa51e03aau, 0x9cf2d0a4u, 0x83c061bau, 0x9be96a4du, 0x8fe51550u, 0xba645bd6u,
        0x2826a2f9u, 0xa73a3ae1u, 0x4ba99586u, 0xef5562e9u, 0xc72fefd3u, 0xf752f7dau, 0x3f046f69u, 0x77fa0a59u,
        0x80e4a915u, 0x87b08601u, 0x9b09e6adu, 0x3b3ee593u, 0xe990fd5au, 0x9e34d797u, 0x2cf0b7d9u, 0x022b8b51u,
        0x96d5ac3au, 0x017da67du, 0xd1cf3ed6u, 0x7c7d2d28u, 0x1f9f25cfu, 0xadf2b89bu, 0x5ad6b472u, 0x5a88f54cu,
        0xe029ac71u, 0xe019a5e6u, 0x47b0acfdu, 0xed93fa9bu, 0xe8d3c48du, 0x283b57ccu, 0xf8d56629u, 0x79132e28u,
        0x785f0191u, 0xed756055u, 0xf7960e44u, 0xe3d35e8cu, 0x15056dd4u, 0x88f46dbau, 0x03a16125u, 0x0564f0bdu,
        0xc3eb9e15u, 0x3c9057a2u, 0x97271aecu, 0xa93a072au, 0x1b3f6d9bu, 0x1e6321f5u, 0xf59c66fbu, 0x26dcf319u,
        0x7533d928u, 0xb155fdf5u, 0x03563482u, 0x8aba3cbbu, 0x28517711u, 0xc20ad9f8u, 0xabcc5167u, 0xccad925fu,
        0x4de81751u, 0x3830dc8eu, 0x379d5862u, 0x9320f991u, 0xea7a90c2u, 0xfb3e7bceu, 0x5121ce64u, 0x774fbe32u,
        0xa8b6e37eu, 0xc3293d46u, 0x48de5369u, 0x6413e680u, 0xa2ae0810u, 0xdd6db224u, 0x69852dfdu, 0x09072166u,
        0xb39a460au, 0x6445c0ddu, 0x586cdecfu, 0x1c20c8aeu, 0x5bbef7ddu, 0x1b588d40u, 0xccd2017fu, 0x6bb4e3bbu,
        0xdda26a7eu, 0x3a59ff45u, 0x3e350a44u, 0xbcb4cdd5u, 0x72eacea8u, 0xfa6484bbu, 0x8d6612aeu, 0xbf3c6f47u,
        0xd29be463u, 0x542f5d9eu, 0xaec2771bu, 0xf64e6370u, 0x740e0d8du, 0xe75b1357u, 0xf8721671u, 0xaf537d5du,
        0x4040cb08u, 0x4eb4e2ccu, 0x34d2466au, 0x0115af84u, 0xe1b00428u, 0x95983a1du, 0x06b89fb4u, 0xce6ea048u,
        0x6f3f3b82u, 0x3520ab82u, 0x011a1d4bu, 0x277227f8u, 0x611560b1u, 0xe7933fdcu, 0xbb3a792bu, 0x344525bdu,
        0xa08839e1u, 0x51ce794bu, 0x2f32c9b7u, 0xa01fbac9u, 0xe01cc87eu, 0xbcc7d1f6u, 0xcf0111c3u, 0xa1e8aac7u,
        0x1a908749u, 0xd44fbd9au, 0xd0dadecbu, 0xd50ada38u, 0x0339c32au, 0xc6913667u, 0x8df9317cu, 0xe0b12b4fu,
        0xf79e59b7u, 0x43f5bb3au, 0xf2d519ffu, 0x27d9459cu, 0xbf97222cu, 0x15e6fc2au, 0x0f91fc71u, 0x9b941525u,
        0xfae59361u, 0xceb69cebu, 0xc2a86459u, 0x12baa8d1u, 0xb6c1075eu, 0xe3056a0cu, 0x10d25065u, 0xcb03a442u,
        0xe0ec6e0eu, 0x1698db3bu, 0x4c98a0beu, 0x3278e964u, 0x9f1f9532u, 0xe0d392dfu, 0xd3a0342bu, 0x8971f21eu,
        0x1b0a7441u, 0x4ba3348cu, 0xc5be7120u, 0xc37632d8u, 0xdf359f8du, 0x9b992f2eu, 0xe60b6f47u, 0x0fe3f11du,
        0xe54cda54u, 0x1edad891u, 0xce6279cfu, 0xcd3e7e6fu, 0x1618b166u, 0xfd2c1d05u, 0x848fd2c5u, 0xf6fb2299u,
        0xf523f357u, 0xa6327623u, 0x93a83531u, 0x56cccd02u, 0xacf08162u, 0x5a75ebb5u, 0x6e163697u, 0x88d273ccu,
        0xde966292u, 0x81b949d0u, 0x4c50901bu, 0x71c65614u, 0xe6c6c7bdu, 0x327a140au, 0x45e1d006u, 0xc3f27b9au,
        0xc9aa53fdu, 0x62a80f00u, 0xbb25bfe2u, 0x35bdd2f6u, 0x71126905u, 0xb2040222u, 0xb6cbcf7cu, 0xcd769c2bu,
        0x53113ec0u, 0x1640e3d3u, 0x38abbd60u, 0x2547adf0u, 0xba38209cu, 0xf746ce76u, 0x77afa1c5u, 0x20756060u,
        0x85cbfe4eu, 0x8ae88dd8u, 0x7aaaf9b0u, 0x4cf9aa7eu, 0x1948c25cu, 0x02fb8a8cu, 0x01c36ae4u, 0xd6ebe1f9u,
        0x90d4f869u, 0xa65cdea0u, 0x3f09252du, 0xc208e69fu, 0xb74e6132u, 0xce77e25bu, 0x578fdfe3u, 0x3ac372e6u,
    },
}};

std::string bcrypt_b64_encode(const std::uint8_t* data, std::size_t len) {
  std::string out;
  out.reserve((len * 4 + 2) / 3);
  std::size_t i = 0;
  while (i < len) {
    std::uint32_t c1 = data[i++];
    out.push_back(kBcryptBase64Alphabet[(c1 >> 2) & 0x3Fu]);
    c1 = (c1 & 0x03u) << 4;
    if (i >= len) {
      out.push_back(kBcryptBase64Alphabet[c1 & 0x3Fu]);
      break;
    }
    std::uint32_t c2 = data[i++];
    c1 |= (c2 >> 4) & 0x0Fu;
    out.push_back(kBcryptBase64Alphabet[c1 & 0x3Fu]);
    c1 = (c2 & 0x0Fu) << 2;
    if (i >= len) {
      out.push_back(kBcryptBase64Alphabet[c1 & 0x3Fu]);
      break;
    }
    c2 = data[i++];
    c1 |= (c2 >> 6) & 0x03u;
    out.push_back(kBcryptBase64Alphabet[c1 & 0x3Fu]);
    out.push_back(kBcryptBase64Alphabet[c2 & 0x3Fu]);
  }
  return out;
}

int bcrypt_b64_decode_char(char ch) noexcept {
  const std::size_t pos = kBcryptBase64Alphabet.find(ch);
  return pos == std::string_view::npos ? -1 : static_cast<int>(pos);
}

bool bcrypt_b64_decode(std::string_view encoded,
                       std::uint8_t* out,
                       std::size_t out_len) noexcept {
  std::size_t i = 0;
  std::size_t o = 0;
  const std::size_t n = encoded.size();
  while (o < out_len && i < n) {
    if (i + 1 >= n) {
      return false;
    }
    const int c1 = bcrypt_b64_decode_char(encoded[i++]);
    const int c2 = bcrypt_b64_decode_char(encoded[i++]);
    if (c1 < 0 || c2 < 0) {
      return false;
    }
    out[o++] = static_cast<std::uint8_t>(((c1 << 2) | ((c2 & 0x30) >> 4)) & 0xFF);
    if (o >= out_len || i >= n) {
      break;
    }
    const int c3 = bcrypt_b64_decode_char(encoded[i++]);
    if (c3 < 0) {
      return false;
    }
    out[o++] = static_cast<std::uint8_t>((((c2 & 0x0F) << 4) | ((c3 & 0x3C) >> 2)) & 0xFF);
    if (o >= out_len || i >= n) {
      break;
    }
    const int c4 = bcrypt_b64_decode_char(encoded[i++]);
    if (c4 < 0) {
      return false;
    }
    out[o++] = static_cast<std::uint8_t>((((c3 & 0x03) << 6) | c4) & 0xFF);
  }
  return o == out_len;
}

struct BlowfishState {
  std::array<std::uint32_t, 18> p;
  std::array<std::array<std::uint32_t, 256>, 4> s;

  BlowfishState() : p(kBlowfishInitP), s(kBlowfishInitS) {}

  inline std::uint32_t f(std::uint32_t x) const noexcept {
    const std::uint32_t a = s[0][(x >> 24) & 0xFFu];
    const std::uint32_t b = s[1][(x >> 16) & 0xFFu];
    const std::uint32_t c = s[2][(x >> 8) & 0xFFu];
    const std::uint32_t d = s[3][x & 0xFFu];
    return ((a + b) ^ c) + d;
  }

  inline void encipher(std::uint32_t& xl, std::uint32_t& xr) const noexcept {
    xl ^= p[0];
    for (std::size_t i = 1; i < 17; i += 2) {
      xr ^= f(xl) ^ p[i];
      xl ^= f(xr) ^ p[i + 1];
    }
    xr ^= p[17];
    std::swap(xl, xr);
  }

  static inline std::uint32_t stream_to_word(const std::uint8_t* data,
                                             std::size_t len,
                                             std::size_t& off) noexcept {
    std::uint32_t w = 0;
    for (int k = 0; k < 4; ++k) {
      w = (w << 8) | static_cast<std::uint32_t>(data[off]);
      off = (off + 1) % len;
    }
    return w;
  }

  void expand_key(const std::uint8_t* salt,
                  std::size_t salt_len,
                  const std::uint8_t* key,
                  std::size_t key_len) noexcept {
    std::size_t key_off = 0;
    for (std::size_t i = 0; i < 18; ++i) {
      p[i] ^= stream_to_word(key, key_len, key_off);
    }
    std::size_t salt_off = 0;
    std::uint32_t cl = 0;
    std::uint32_t cr = 0;
    for (std::size_t i = 0; i < 18; i += 2) {
      cl ^= stream_to_word(salt, salt_len, salt_off);
      cr ^= stream_to_word(salt, salt_len, salt_off);
      encipher(cl, cr);
      p[i] = cl;
      p[i + 1] = cr;
    }
    for (std::size_t j = 0; j < 4; ++j) {
      for (std::size_t i = 0; i < 256; i += 2) {
        cl ^= stream_to_word(salt, salt_len, salt_off);
        cr ^= stream_to_word(salt, salt_len, salt_off);
        encipher(cl, cr);
        s[j][i] = cl;
        s[j][i + 1] = cr;
      }
    }
  }

  void expand_key_no_salt(const std::uint8_t* data,
                          std::size_t data_len) noexcept {
    std::size_t off = 0;
    for (std::size_t i = 0; i < 18; ++i) {
      p[i] ^= stream_to_word(data, data_len, off);
    }
    std::uint32_t cl = 0;
    std::uint32_t cr = 0;
    for (std::size_t i = 0; i < 18; i += 2) {
      encipher(cl, cr);
      p[i] = cl;
      p[i + 1] = cr;
    }
    for (std::size_t j = 0; j < 4; ++j) {
      for (std::size_t i = 0; i < 256; i += 2) {
        encipher(cl, cr);
        s[j][i] = cl;
        s[j][i + 1] = cr;
      }
    }
  }
};

std::string compute_bcrypt_hash(std::string_view key_bytes,
                                const std::array<std::uint8_t, 16>& salt,
                                int rounds,
                                std::string_view version) {
  if (rounds < 4 || rounds > 31) {
    throw std::invalid_argument("Invalid bcrypt rounds (must be between 4 and 31)");
  }

  // OpenBSD $2b$/$2y$/$2a$: усечение до 72 байт + завершающий NUL (если длина < 72,
  // то NUL участвует в циклическом ключе; при длине == 72 задействованы все 72 байта P).
  std::array<std::uint8_t, 73> key_buf{};
  const std::size_t copy_len = std::min<std::size_t>(key_bytes.size(), 72);
  if (copy_len > 0) {
    std::memcpy(key_buf.data(), key_bytes.data(), copy_len);
  }
  key_buf[copy_len] = 0u;
  const std::size_t key_len = copy_len + 1;

  BlowfishState state;
  state.expand_key(salt.data(), salt.size(), key_buf.data(), key_len);

  const std::uint64_t iterations = std::uint64_t{1} << rounds;
  for (std::uint64_t r = 0; r < iterations; ++r) {
    state.expand_key_no_salt(key_buf.data(), key_len);
    state.expand_key_no_salt(salt.data(), salt.size());
  }

  // Магическая строка OpenBSD bcrypt: "OrpheanBeholderScryDoubt" (24 байта).
  std::array<std::uint32_t, 6> ctext = {
      0x4f727068u, 0x65616e42u, 0x65686f6cu,
      0x64657253u, 0x63727944u, 0x6f756274u,
  };
  for (int i = 0; i < 64; ++i) {
    for (std::size_t j = 0; j < 6; j += 2) {
      state.encipher(ctext[j], ctext[j + 1]);
    }
  }

  std::array<std::uint8_t, 24> digest{};
  for (std::size_t j = 0; j < 6; ++j) {
    digest[j * 4 + 0] = static_cast<std::uint8_t>((ctext[j] >> 24) & 0xFFu);
    digest[j * 4 + 1] = static_cast<std::uint8_t>((ctext[j] >> 16) & 0xFFu);
    digest[j * 4 + 2] = static_cast<std::uint8_t>((ctext[j] >> 8) & 0xFFu);
    digest[j * 4 + 3] = static_cast<std::uint8_t>(ctext[j] & 0xFFu);
  }

  // Очищаем чувствительный буфер ключа в памяти.
  OPENSSL_cleanse(key_buf.data(), key_buf.size());

  std::string result;
  result.reserve(60);
  result.push_back('$');
  result.append(version);
  result.push_back('$');
  if (rounds < 10) {
    result.push_back('0');
  }
  result.append(std::to_string(rounds));
  result.push_back('$');
  result.append(bcrypt_b64_encode(salt.data(), salt.size()));
  // В стандарте OpenBSD кодируются ровно 23 байта из 24 (31 символ Base64).
  result.append(bcrypt_b64_encode(digest.data(), 23));
  return result;
}

std::string prepare_password_bytes(std::string_view password,
                                   std::string_view pepper) {
  std::string normalized = normalize_password_nfkc(password);
  normalized.append(pepper);
  return normalized;
}

// Таблица IEEE 802.3 CRC32 (полином 0xEDB88320).
const std::array<std::uint32_t, 256>& crc32_table() noexcept {
  static const std::array<std::uint32_t, 256> kTable = []() {
    std::array<std::uint32_t, 256> t{};
    for (std::uint32_t i = 0; i < 256; ++i) {
      std::uint32_t c = i;
      for (int k = 0; k < 8; ++k) {
        c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
      }
      t[i] = c;
    }
    return t;
  }();
  return kTable;
}

// Разбивает строку по разделителю на части (до max_parts).
std::vector<std::string_view> split_sv(std::string_view s,
                                       char delim,
                                       std::size_t max_splits = 0) {
  std::vector<std::string_view> parts;
  std::size_t start = 0;
  std::size_t splits = 0;
  while (start <= s.size()) {
    if (max_splits > 0 && splits >= max_splits) {
      parts.push_back(s.substr(start));
      break;
    }
    const std::size_t pos = s.find(delim, start);
    if (pos == std::string_view::npos) {
      parts.push_back(s.substr(start));
      break;
    }
    parts.push_back(s.substr(start, pos - start));
    start = pos + 1;
    ++splits;
  }
  return parts;
}

// Общая проверка CRC32 для токенов Synapse формата `<prefix>_<localpart>_<rand>_<crc>`.
bool verify_synapse_user_token_format(std::string_view token,
                                      std::string_view expected_prefix) noexcept {
  const auto parts = split_sv(token, '_', 4);
  if (parts.size() != 4) {
    return false;
  }
  if (parts[0] != expected_prefix || parts[1].empty() || parts[2].empty() ||
      parts[3].empty()) {
    return false;
  }
  const std::string base = std::string(parts[0]) + "_" + std::string(parts[1]) +
                           "_" + std::string(parts[2]);
  const std::string expected_crc =
      pcp::util::base62_encode(crc32_ieee(base), 6);
  return parts[3] == expected_crc;
}

}  // namespace

// ============================================================================
// AuthRatelimitStoreAdapter и вспомогательные функции
// ============================================================================

AuthRatelimitStoreAdapter::AuthRatelimitStoreAdapter(
    std::shared_ptr<pcp::storage::main::DataStore> store) noexcept
    : store_(std::move(store)) {}

std::optional<pcp::api::RatelimitAppServiceInfo>
AuthRatelimitStoreAdapter::get_app_service_by_id(const std::string& as_id) {
  if (!store_ || !store_->appservice) {
    return std::nullopt;
  }
  const auto as = store_->appservice->get_app_service_by_id(as_id);
  if (!as.has_value()) {
    return std::nullopt;
  }
  return pcp::api::RatelimitAppServiceInfo{as->id, as->rate_limited};
}

std::optional<pcp::api::RatelimitAppServiceInfo>
AuthRatelimitStoreAdapter::get_app_service_by_user_id(
    const std::string& user_id) {
  if (!store_ || !store_->appservice) {
    return std::nullopt;
  }
  const auto as = store_->appservice->get_app_service_by_user_id(user_id);
  if (!as.has_value()) {
    return std::nullopt;
  }
  return pcp::api::RatelimitAppServiceInfo{as->id, as->rate_limited};
}

std::optional<pcp::api::UserRatelimitOverride>
AuthRatelimitStoreAdapter::get_ratelimit_for_user(const std::string& user_id) {
  if (!store_ || !store_->room) {
    return std::nullopt;
  }
  const auto ov = store_->room->get_ratelimit_for_user(user_id);
  if (!ov.has_value()) {
    return std::nullopt;
  }
  pcp::api::UserRatelimitOverride out;
  if (ov->messages_per_second.has_value()) {
    out.messages_per_second = static_cast<double>(*ov->messages_per_second);
  }
  out.burst_count = ov->burst_count;
  return out;
}

pcp::api::RatelimitRequester make_auth_ratelimit_requester(
    const pcp::types::Requester& requester) {
  pcp::api::RatelimitRequester out;
  out.user_id = requester.user_id;
  out.authenticated_entity = requester.authenticated_entity.empty()
                                 ? requester.user_id
                                 : requester.authenticated_entity;
  out.app_service_id = requester.app_service_id;
  return out;
}

std::uint32_t crc32_ieee(std::string_view data) noexcept {
  const auto& table = crc32_table();
  std::uint32_t crc = 0xFFFFFFFFu;
  for (const unsigned char ch : data) {
    crc = table[(crc ^ ch) & 0xFFu] ^ (crc >> 8);
  }
  return crc ^ 0xFFFFFFFFu;
}

pcp::Json convert_client_dict_legacy_fields_to_identifier(
    const pcp::Json& submission) {
  if (!submission.is_object()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Invalid login submission",
        pcp::api::ErrorCode::BAD_JSON);
  }

  if (submission.contains("identifier") && !submission["identifier"].is_null()) {
    const auto& id = submission["identifier"];
    if (!id.is_object()) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Invalid identifier",
          pcp::api::ErrorCode::INVALID_PARAM);
    }
    if (!id.contains("type") || !id["type"].is_string()) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Identifier missing 'type' key",
          pcp::api::ErrorCode::MISSING_PARAM);
    }
    return id;
  }

  // Устаревшее поле `user` -> `m.id.user`.
  if (submission.contains("user") && submission["user"].is_string()) {
    return pcp::Json{
        {"type", "m.id.user"},
        {"user", submission["user"].get<std::string>()},
    };
  }

  // Устаревшие поля `medium` + `address` -> `m.id.thirdparty`.
  if (submission.contains("medium") && submission.contains("address") &&
      submission["medium"].is_string() && submission["address"].is_string()) {
    return pcp::Json{
        {"type", "m.id.thirdparty"},
        {"medium", submission["medium"].get<std::string>()},
        {"address", submission["address"].get<std::string>()},
    };
  }

  throw pcp::api::SynapseError(
      pcp::api::HttpStatus::BAD_REQUEST,
      "Missing login identifier",
      pcp::api::ErrorCode::MISSING_PARAM);
}

pcp::Json login_id_phone_to_thirdparty(const pcp::Json& identifier) {
  if (!identifier.is_object()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Invalid phone identifier",
        pcp::api::ErrorCode::INVALID_PARAM);
  }
  if (!identifier.contains("country") || !identifier["country"].is_string() ||
      !identifier.contains("phone") || !identifier["phone"].is_string()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Invalid phone identifier",
        pcp::api::ErrorCode::INVALID_PARAM);
  }
  const std::string country = identifier["country"].get<std::string>();
  const std::string phone = identifier["phone"].get<std::string>();
  std::string msisdn;
  try {
    msisdn = pcp::util::phone_number_to_msisdn(country, phone);
  } catch (const std::invalid_argument&) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Unable to parse phone number",
        pcp::api::ErrorCode::INVALID_PARAM);
  }
  return pcp::Json{
      {"type", "m.id.thirdparty"},
      {"medium", "msisdn"},
      {"address", std::move(msisdn)},
  };
}

// ============================================================================
// Хеширование и проверка паролей (NFKC, bcrypt, OpenSSL PBKDF2 и scrypt)
// ============================================================================

std::string normalize_password_nfkc(std::string_view password) {
  std::vector<std::uint32_t> codepoints;
  codepoints.reserve(password.size());

  std::string out;
  out.reserve(password.size());

  std::size_t pos = 0;
  while (pos < password.size()) {
    const std::size_t prev_pos = pos;
    std::uint32_t cp = 0;
    decode_utf8_next(password, pos, cp);
    if (cp == 0xFFFFFFFFu) {
      // Сначала сбрасываем накопленные кодовые точки, затем копируем сырой байт.
      for (const std::uint32_t pending : codepoints) {
        append_utf8_cp(out, pending);
      }
      codepoints.clear();
      out.push_back(password[prev_pos]);
      continue;
    }

    // Совместимая декомпозиция NFKC (fullwidth ASCII, пробелы, лигатуры, дроби и т.п.).
    if (cp >= 0xFF01u && cp <= 0xFF5Eu) {
      cp = cp - 0xFEE0u;
      codepoints.push_back(cp);
    } else if (cp == 0x00A0u || cp == 0x1680u || cp == 0x202Fu ||
               cp == 0x205Fu || cp == 0x3000u ||
               (cp >= 0x2000u && cp <= 0x200Au)) {
      codepoints.push_back(0x0020u);
    } else if (cp == 0xFB00u) {
      codepoints.push_back('f');
      codepoints.push_back('f');
    } else if (cp == 0xFB01u) {
      codepoints.push_back('f');
      codepoints.push_back('i');
    } else if (cp == 0xFB02u) {
      codepoints.push_back('f');
      codepoints.push_back('l');
    } else if (cp == 0xFB03u) {
      codepoints.push_back('f');
      codepoints.push_back('f');
      codepoints.push_back('i');
    } else if (cp == 0xFB04u) {
      codepoints.push_back('f');
      codepoints.push_back('f');
      codepoints.push_back('l');
    } else if (cp == 0x00B2u) {
      codepoints.push_back('2');
    } else if (cp == 0x00B3u) {
      codepoints.push_back('3');
    } else if (cp == 0x00B9u) {
      codepoints.push_back('1');
    } else if (cp == 0x00B5u) {
      // MICRO SIGN -> GREEK SMALL LETTER MU (NFKC).
      codepoints.push_back(0x03BCu);
    } else if (cp == 0x212Bu) {
      // ANGSTROM SIGN -> LATIN CAPITAL LETTER A WITH RING ABOVE (NFKC).
      codepoints.push_back(0x00C5u);
    } else if (cp == 0x2126u) {
      // OHM SIGN -> GREEK CAPITAL LETTER OMEGA (NFKC).
      codepoints.push_back(0x03A9u);
    } else if (cp == 0x212Au) {
      // KELVIN SIGN -> LATIN CAPITAL LETTER K (NFKC).
      codepoints.push_back('K');
    } else {
      // Каноническая композиция NFC для комбинирующих диакритических знаков.
      if (!codepoints.empty() && cp >= 0x0300u && cp <= 0x036Fu) {
        if (const auto composed = try_compose_pair(codepoints.back(), cp);
            composed.has_value()) {
          codepoints.back() = *composed;
          continue;
        }
      }
      codepoints.push_back(cp);
    }
  }

  for (const std::uint32_t cp : codepoints) {
    append_utf8_cp(out, cp);
  }
  return out;
}

std::string hash_password_bcrypt(std::string_view password,
                                 std::string_view pepper,
                                 int rounds) {
  std::string bytes_to_hash = prepare_password_bytes(password, pepper);
  if (bytes_to_hash.size() > 72) {
    auth_logger()->debug(
        "Password + pepper is too long; truncating to 72 bytes for bcrypt. "
        "This is expected behaviour and will not affect a user's ability to log in. "
        "72 bytes is sufficient entropy for a password.");
    bytes_to_hash.resize(72);
  }

  std::array<std::uint8_t, 16> salt{};
  if (RAND_bytes(salt.data(), static_cast<int>(salt.size())) != 1) {
    throw std::runtime_error("OpenSSL RAND_bytes failed while generating bcrypt salt");
  }

  std::string hashed = compute_bcrypt_hash(bytes_to_hash, salt, rounds, "2b");
  OPENSSL_cleanse(bytes_to_hash.data(), bytes_to_hash.size());
  return hashed;
}

std::string hash_password_pbkdf2(std::string_view password,
                                 std::string_view pepper,
                                 int iterations,
                                 bool use_sha512) {
  if (iterations <= 0) {
    throw std::invalid_argument("PBKDF2 iterations must be positive");
  }
  std::string bytes_to_hash = prepare_password_bytes(password, pepper);

  std::array<std::uint8_t, 16> salt{};
  if (RAND_bytes(salt.data(), static_cast<int>(salt.size())) != 1) {
    OPENSSL_cleanse(bytes_to_hash.data(), bytes_to_hash.size());
    throw std::runtime_error("OpenSSL RAND_bytes failed while generating PBKDF2 salt");
  }

  const EVP_MD* md = use_sha512 ? EVP_sha512() : EVP_sha256();
  const std::size_t dk_len = use_sha512 ? 64 : 32;
  std::vector<std::uint8_t> dk(dk_len);

  const int rc = PKCS5_PBKDF2_HMAC(
      bytes_to_hash.data(),
      static_cast<int>(bytes_to_hash.size()),
      salt.data(),
      static_cast<int>(salt.size()),
      iterations,
      md,
      static_cast<int>(dk.size()),
      dk.data());
  OPENSSL_cleanse(bytes_to_hash.data(), bytes_to_hash.size());
  if (rc != 1) {
    throw std::runtime_error("OpenSSL PKCS5_PBKDF2_HMAC failed");
  }

  std::string result = use_sha512 ? "$pbkdf2-sha512$" : "$pbkdf2-sha256$";
  result.append(std::to_string(iterations));
  result.push_back('$');
  result.append(pcp::util::b64encode_unpadded(salt.data(), salt.size()));
  result.push_back('$');
  result.append(pcp::util::b64encode_unpadded(dk));
  OPENSSL_cleanse(dk.data(), dk.size());
  return result;
}

std::string hash_password_scrypt(std::string_view password,
                                 std::string_view pepper,
                                 int log2_n,
                                 int r,
                                 int p) {
  if (log2_n < 1 || log2_n > 20 || r < 1 || p < 1) {
    throw std::invalid_argument("Invalid scrypt parameters");
  }
  std::string bytes_to_hash = prepare_password_bytes(password, pepper);

  std::array<std::uint8_t, 16> salt{};
  if (RAND_bytes(salt.data(), static_cast<int>(salt.size())) != 1) {
    OPENSSL_cleanse(bytes_to_hash.data(), bytes_to_hash.size());
    throw std::runtime_error("OpenSSL RAND_bytes failed while generating scrypt salt");
  }

  const std::uint64_t n_param = std::uint64_t{1} << log2_n;
  std::array<std::uint8_t, 32> dk{};
  // Максимальный лимит памяти OpenSSL scrypt: 128 МиБ (достаточно для ln <= 16, r = 8).
  constexpr std::uint64_t kMaxMemBytes = 128ULL * 1024ULL * 1024ULL;
  const int rc = EVP_PBE_scrypt(
      bytes_to_hash.data(),
      bytes_to_hash.size(),
      salt.data(),
      salt.size(),
      n_param,
      static_cast<std::uint64_t>(r),
      static_cast<std::uint64_t>(p),
      kMaxMemBytes,
      dk.data(),
      dk.size());
  OPENSSL_cleanse(bytes_to_hash.data(), bytes_to_hash.size());
  if (rc != 1) {
    throw std::runtime_error("OpenSSL EVP_PBE_scrypt failed");
  }

  std::string result = "$scrypt$ln=" + std::to_string(log2_n) +
                       ",r=" + std::to_string(r) +
                       ",p=" + std::to_string(p) + "$";
  result.append(pcp::util::b64encode_unpadded(salt.data(), salt.size()));
  result.push_back('$');
  result.append(pcp::util::b64encode_unpadded(dk.data(), dk.size()));
  OPENSSL_cleanse(dk.data(), dk.size());
  return result;
}

bool verify_password_hash(std::string_view password,
                          std::string_view stored_hash,
                          std::string_view pepper) {
  if (stored_hash.empty()) {
    return false;
  }

  std::string bytes_to_hash = prepare_password_bytes(password, pepper);

  // 1. Формат bcrypt ($2a$, $2b$, $2y$), ровно 60 символов.
  if (stored_hash.size() == 60 && stored_hash[0] == '$' &&
      stored_hash[3] == '$' && stored_hash[6] == '$') {
    const std::string_view version = stored_hash.substr(1, 2);
    if (version == "2a" || version == "2b" || version == "2y") {
      const auto rounds_opt = parse_int64_strict(stored_hash.substr(4, 2));
      if (!rounds_opt.has_value() || *rounds_opt < 4 || *rounds_opt > 31) {
        OPENSSL_cleanse(bytes_to_hash.data(), bytes_to_hash.size());
        return false;
      }
      std::array<std::uint8_t, 16> salt{};
      if (!bcrypt_b64_decode(stored_hash.substr(7, 22), salt.data(), salt.size())) {
        OPENSSL_cleanse(bytes_to_hash.data(), bytes_to_hash.size());
        return false;
      }
      if (bytes_to_hash.size() > 72) {
        auth_logger()->debug(
            "Password + pepper is too long; truncating to 72 bytes for bcrypt. "
            "This is expected behaviour and will not affect a user's ability to log in. "
            "72 bytes is sufficient entropy for a password.");
        bytes_to_hash.resize(72);
      }
      const std::string computed = compute_bcrypt_hash(
          bytes_to_hash, salt, static_cast<int>(*rounds_opt), version);
      OPENSSL_cleanse(bytes_to_hash.data(), bytes_to_hash.size());
      if (computed.size() != stored_hash.size()) {
        return false;
      }
      return CRYPTO_memcmp(computed.data(), stored_hash.data(), stored_hash.size()) == 0;
    }
  }

  // 2. Формат PBKDF2 ($pbkdf2-sha256$<iter>$<salt_b64>$<hash_b64> или $pbkdf2-sha512$...).
  if (stored_hash.starts_with("$pbkdf2-sha256$") ||
      stored_hash.starts_with("$pbkdf2-sha512$")) {
    const bool use_sha512 = stored_hash.starts_with("$pbkdf2-sha512$");
    const auto parts = split_sv(stored_hash, '$');
    // parts = ["", "pbkdf2-sha256", "<iter>", "<salt_b64>", "<hash_b64>"]
    if (parts.size() != 5) {
      OPENSSL_cleanse(bytes_to_hash.data(), bytes_to_hash.size());
      return false;
    }
    const auto iter_opt = parse_int64_strict(parts[2]);
    if (!iter_opt.has_value() || *iter_opt <= 0 ||
        *iter_opt > std::numeric_limits<int>::max()) {
      OPENSSL_cleanse(bytes_to_hash.data(), bytes_to_hash.size());
      return false;
    }
    try {
      const auto salt = pcp::util::b64decode_unpadded(parts[3]);
      const auto expected = pcp::util::b64decode_unpadded(parts[4]);
      if (expected.empty()) {
        OPENSSL_cleanse(bytes_to_hash.data(), bytes_to_hash.size());
        return false;
      }
      std::vector<std::uint8_t> derived(expected.size());
      const EVP_MD* md = use_sha512 ? EVP_sha512() : EVP_sha256();
      const int rc = PKCS5_PBKDF2_HMAC(
          bytes_to_hash.data(),
          static_cast<int>(bytes_to_hash.size()),
          salt.data(),
          static_cast<int>(salt.size()),
          static_cast<int>(*iter_opt),
          md,
          static_cast<int>(derived.size()),
          derived.data());
      OPENSSL_cleanse(bytes_to_hash.data(), bytes_to_hash.size());
      if (rc != 1) {
        return false;
      }
      const bool ok =
          CRYPTO_memcmp(derived.data(), expected.data(), expected.size()) == 0;
      OPENSSL_cleanse(derived.data(), derived.size());
      return ok;
    } catch (const std::exception&) {
      OPENSSL_cleanse(bytes_to_hash.data(), bytes_to_hash.size());
      return false;
    }
  }

  // 3. Формат scrypt ($scrypt$ln=<log2_n>,r=<r>,p=<p>$<salt_b64>$<hash_b64>).
  if (stored_hash.starts_with("$scrypt$")) {
    const auto parts = split_sv(stored_hash, '$');
    if (parts.size() != 5) {
      OPENSSL_cleanse(bytes_to_hash.data(), bytes_to_hash.size());
      return false;
    }
    std::optional<std::int64_t> log2_n;
    std::optional<std::int64_t> r_param;
    std::optional<std::int64_t> p_param;
    for (const auto kv : split_sv(parts[2], ',')) {
      const std::size_t eq = kv.find('=');
      if (eq == std::string_view::npos) {
        OPENSSL_cleanse(bytes_to_hash.data(), bytes_to_hash.size());
        return false;
      }
      const std::string_view k = kv.substr(0, eq);
      const std::string_view v = kv.substr(eq + 1);
      if (k == "ln") {
        log2_n = parse_int64_strict(v);
      } else if (k == "r") {
        r_param = parse_int64_strict(v);
      } else if (k == "p") {
        p_param = parse_int64_strict(v);
      }
    }
    if (!log2_n.has_value() || !r_param.has_value() || !p_param.has_value() ||
        *log2_n < 1 || *log2_n > 20 || *r_param < 1 || *p_param < 1) {
      OPENSSL_cleanse(bytes_to_hash.data(), bytes_to_hash.size());
      return false;
    }
    try {
      const auto salt = pcp::util::b64decode_unpadded(parts[3]);
      const auto expected = pcp::util::b64decode_unpadded(parts[4]);
      if (expected.empty()) {
        OPENSSL_cleanse(bytes_to_hash.data(), bytes_to_hash.size());
        return false;
      }
      std::vector<std::uint8_t> derived(expected.size());
      const std::uint64_t n_val = std::uint64_t{1} << (*log2_n);
      constexpr std::uint64_t kMaxMemBytes = 256ULL * 1024ULL * 1024ULL;
      const int rc = EVP_PBE_scrypt(
          bytes_to_hash.data(),
          bytes_to_hash.size(),
          salt.data(),
          salt.size(),
          n_val,
          static_cast<std::uint64_t>(*r_param),
          static_cast<std::uint64_t>(*p_param),
          kMaxMemBytes,
          derived.data(),
          derived.size());
      OPENSSL_cleanse(bytes_to_hash.data(), bytes_to_hash.size());
      if (rc != 1) {
        return false;
      }
      const bool ok =
          CRYPTO_memcmp(derived.data(), expected.data(), expected.size()) == 0;
      OPENSSL_cleanse(derived.data(), derived.size());
      return ok;
    } catch (const std::exception&) {
      OPENSSL_cleanse(bytes_to_hash.data(), bytes_to_hash.size());
      return false;
    }
  }

  OPENSSL_cleanse(bytes_to_hash.data(), bytes_to_hash.size());
  return false;
}

// ============================================================================
// Метрика и вспомогательные структуры
// ============================================================================

pcp::metrics::Counter& invalid_login_token_counter() {
  static pcp::metrics::Counter counter(
      "synapse_handlers_auth_invalid_login_token",
      "Number of failed attempts to consume a login token",
      pcp::metrics::LabelNames{"reason",
                               std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::Json SsoIdentityProviderInfo::to_json() const {
  pcp::Json obj = {
      {"id", idp_id},
      {"name", idp_name},
  };
  if (idp_icon.has_value()) {
    obj["icon"] = *idp_icon;
  }
  if (idp_brand.has_value()) {
    obj["brand"] = *idp_brand;
  }
  return obj;
}

// ============================================================================
// PasswordAuthProvider
// ============================================================================

void PasswordAuthProvider::register_password_auth_provider_callbacks(
    PasswordAuthProviderCallbacks callbacks) {
  std::lock_guard<std::mutex> lock(mutex_);

  if (callbacks.check_3pid_auth) {
    check_3pid_auth_callbacks_.push_back(std::move(callbacks.check_3pid_auth));
  }
  if (callbacks.on_logged_out) {
    on_logged_out_callbacks_.push_back(std::move(callbacks.on_logged_out));
  }
  if (callbacks.get_username_for_registration) {
    get_username_callbacks_.push_back(
        std::move(callbacks.get_username_for_registration));
  }
  if (callbacks.get_displayname_for_registration) {
    get_displayname_callbacks_.push_back(
        std::move(callbacks.get_displayname_for_registration));
  }
  if (callbacks.is_3pid_allowed) {
    is_3pid_allowed_callbacks_.push_back(std::move(callbacks.is_3pid_allowed));
  }

  for (auto& [login_type, entry] : callbacks.auth_checkers) {
    auto& [fields, cb] = entry;
    if (!cb) {
      continue;
    }
    auto it = auth_checkers_.find(login_type);
    if (it != auth_checkers_.end() && !it->second.empty()) {
      const auto& existing_fields = it->second.front().required_fields;
      if (existing_fields != fields) {
        throw std::runtime_error(
            "A module tried to register support for login type: " + login_type +
            " with conflicting parameters compared to an already registered module");
      }
    }
    auth_checkers_[login_type].push_back(
        RegisteredChecker{std::move(fields), std::move(cb)});
  }
}

void PasswordAuthProvider::load_single_legacy_password_auth_provider(
    std::shared_ptr<LegacyPasswordAuthProviderInterface> provider) {
  if (!provider) {
    return;
  }

  PasswordAuthProviderCallbacks cbs;
  const auto supported = provider->get_supported_login_types();
  for (const auto& [login_type, fields] : supported) {
    cbs.auth_checkers.emplace(
        login_type,
        std::make_pair(
            fields,
            [provider](const std::string& username,
                       const std::string& lt,
                       const pcp::Json& login_dict)
                -> std::optional<AuthCheckResult> {
              // Сначала пробуем современный check_auth, затем check_password для m.login.password.
              if (auto res = provider->check_auth(username, lt, login_dict);
                  res.has_value()) {
                return res;
              }
              if (lt == pcp::api::LoginType::PASSWORD &&
                  login_dict.is_object() &&
                  login_dict.contains("password") &&
                  login_dict["password"].is_string()) {
                return provider->check_password(
                    username, login_dict["password"].get<std::string>());
              }
              return std::nullopt;
            }));
  }

  cbs.check_3pid_auth =
      [provider](const std::string& medium,
                 const std::string& address,
                 const std::string& password) -> std::optional<AuthCheckResult> {
    return provider->check_3pid_auth(medium, address, password);
  };

  cbs.on_logged_out =
      [provider](const std::string& user_id,
                 const std::optional<std::string>& device_id,
                 const std::string& access_token) {
        provider->on_logged_out(user_id, device_id, access_token);
      };

  cbs.get_username_for_registration =
      [provider](const pcp::Json& threepid_creds,
                 const pcp::Json& medium_address_dict)
      -> std::optional<std::string> {
    return provider->get_username_for_registration(
        threepid_creds, medium_address_dict);
  };

  cbs.get_displayname_for_registration =
      [provider](const pcp::Json& threepid_creds,
                 const pcp::Json& medium_address_dict)
      -> std::optional<std::string> {
    return provider->get_displayname_for_registration(
        threepid_creds, medium_address_dict);
  };

  cbs.is_3pid_allowed =
      [provider](const std::string& medium,
                 const std::string& address,
                 bool registration) -> bool {
    const auto allowed =
        provider->is_3pid_allowed(medium, address, registration);
    return allowed.value_or(true);
  };

  register_password_auth_provider_callbacks(std::move(cbs));
}

void PasswordAuthProvider::load_legacy_password_auth_providers(
    const std::vector<std::shared_ptr<LegacyPasswordAuthProviderInterface>>&
        providers) {
  for (const auto& provider : providers) {
    load_single_legacy_password_auth_provider(provider);
  }
}

std::map<std::string, std::set<std::string>>
PasswordAuthProvider::get_supported_login_types() const {
  std::lock_guard<std::mutex> lock(mutex_);
  std::map<std::string, std::set<std::string>> out;
  for (const auto& [login_type, checkers] : auth_checkers_) {
    if (!checkers.empty()) {
      out.emplace(login_type, checkers.front().required_fields);
    }
  }
  return out;
}

std::optional<AuthCheckResult> PasswordAuthProvider::check_auth(
    const std::string& username,
    const std::string& login_type,
    const pcp::Json& login_dict) const {
  std::vector<PasswordAuthCheckCallback> callbacks;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = auth_checkers_.find(login_type);
    if (it == auth_checkers_.end()) {
      return std::nullopt;
    }
    callbacks.reserve(it->second.size());
    for (const auto& entry : it->second) {
      callbacks.push_back(entry.callback);
    }
  }

  for (const auto& cb : callbacks) {
    try {
      auto res = cb(username, login_type, login_dict);
      if (res.has_value() && !res->first.empty()) {
        return res;
      }
    } catch (const pcp::api::SynapseError&) {
      throw;
    } catch (const std::exception& e) {
      auth_logger()->warningf("Failed to run password auth provider check_auth: %s",
                              e.what());
    }
  }
  return std::nullopt;
}

std::optional<AuthCheckResult> PasswordAuthProvider::check_3pid_auth(
    const std::string& medium,
    const std::string& address,
    const std::string& password) const {
  std::vector<PasswordAuthCheck3pidCallback> callbacks;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks = check_3pid_auth_callbacks_;
  }
  for (const auto& cb : callbacks) {
    try {
      auto res = cb(medium, address, password);
      if (res.has_value() && !res->first.empty()) {
        return res;
      }
    } catch (const pcp::api::SynapseError&) {
      throw;
    } catch (const std::exception& e) {
      auth_logger()->warningf(
          "Failed to run password auth provider check_3pid_auth: %s", e.what());
    }
  }
  return std::nullopt;
}

void PasswordAuthProvider::on_logged_out(
    const std::string& user_id,
    const std::optional<std::string>& device_id,
    const std::string& access_token) const {
  std::vector<PasswordAuthOnLoggedOutCallback> callbacks;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks = on_logged_out_callbacks_;
  }
  for (const auto& cb : callbacks) {
    try {
      cb(user_id, device_id, access_token);
    } catch (const std::exception& e) {
      auth_logger()->warningf(
          "Failed to run password auth provider on_logged_out: %s", e.what());
    }
  }
}

std::optional<std::string> PasswordAuthProvider::get_username_for_registration(
    const pcp::Json& threepid_creds,
    const pcp::Json& medium_address_dict) const {
  std::vector<PasswordAuthGetUsernameCallback> callbacks;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks = get_username_callbacks_;
  }
  for (const auto& cb : callbacks) {
    try {
      auto res = cb(threepid_creds, medium_address_dict);
      if (res.has_value()) {
        return res;
      }
    } catch (const pcp::api::SynapseError&) {
      throw;
    } catch (const std::exception& e) {
      auth_logger()->errorf(
          "Module raised an exception in get_username_for_registration: %s",
          e.what());
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::INTERNAL_SERVER_ERROR, "Internal Server Error");
    }
  }
  return std::nullopt;
}

std::optional<std::string>
PasswordAuthProvider::get_displayname_for_registration(
    const pcp::Json& threepid_creds,
    const pcp::Json& medium_address_dict) const {
  std::vector<PasswordAuthGetDisplaynameCallback> callbacks;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks = get_displayname_callbacks_;
  }
  for (const auto& cb : callbacks) {
    try {
      auto res = cb(threepid_creds, medium_address_dict);
      if (res.has_value()) {
        return res;
      }
    } catch (const pcp::api::SynapseError&) {
      throw;
    } catch (const std::exception& e) {
      auth_logger()->errorf(
          "Module raised an exception in get_displayname_for_registration: %s",
          e.what());
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::INTERNAL_SERVER_ERROR, "Internal Server Error");
    }
  }
  return std::nullopt;
}

bool PasswordAuthProvider::is_3pid_allowed(const std::string& medium,
                                           const std::string& address,
                                           bool registration) const {
  std::vector<PasswordAuthIs3pidAllowedCallback> callbacks;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks = is_3pid_allowed_callbacks_;
  }
  for (const auto& cb : callbacks) {
    try {
      if (!cb(medium, address, registration)) {
        return false;
      }
    } catch (const pcp::api::SynapseError&) {
      throw;
    } catch (const std::exception& e) {
      auth_logger()->errorf(
          "Module raised an exception in is_3pid_allowed: %s", e.what());
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::INTERNAL_SERVER_ERROR, "Internal Server Error");
    }
  }
  return true;
}

bool PasswordAuthProvider::has_auth_checkers() const {
  std::lock_guard<std::mutex> lock(mutex_);
  for (const auto& [_, checkers] : auth_checkers_) {
    if (!checkers.empty()) {
      return true;
    }
  }
  return false;
}

bool PasswordAuthProvider::has_3pid_checkers() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return !check_3pid_auth_callbacks_.empty();
}

// ============================================================================
// MacaroonAuthHandler
// ============================================================================

MacaroonAuthHandler::MacaroonAuthHandler(
    const pcp::config::HomeServerConfig& config,
    pcp::util::Clock& clock,
    std::shared_ptr<pcp::storage::main::DataStore> store,
    std::shared_ptr<pcp::util::MacaroonGenerator> macaroon_gen)
    : config_(&config),
      clock_(&clock),
      store_(std::move(store)),
      macaroon_gen_(std::move(macaroon_gen)) {
  if (!macaroon_gen_) {
    macaroon_gen_ = std::make_shared<pcp::util::MacaroonGenerator>(
        clock, config.server.server_name, config.key.macaroon_secret_key);
  }
}

std::string MacaroonAuthHandler::generate_access_token(
    const std::string& user_id,
    const std::vector<std::string>& extra_caveats,
    std::optional<std::int64_t> duration_in_ms) const {
  return macaroon_gen_->generate_access_token(
      user_id, extra_caveats, duration_in_ms);
}

std::string MacaroonAuthHandler::verify_access_token(std::string_view token,
                                                     bool allow_guest) const {
  return macaroon_gen_->verify_access_token(token, allow_guest);
}

pcp::util::VerifiedAccessToken MacaroonAuthHandler::verify_access_token_details(
    std::string_view token, bool allow_guest) const {
  return macaroon_gen_->verify_access_token_details(token, allow_guest);
}

std::string MacaroonAuthHandler::generate_guest_access_token(
    const std::string& user_id) const {
  return macaroon_gen_->generate_guest_access_token(user_id);
}

std::string MacaroonAuthHandler::verify_guest_token(const std::string& token) {
  try {
    return macaroon_gen_->verify_guest_token(token);
  } catch (const pcp::util::MacaroonException& e) {
    throw pcp::api::MacaroonError(e.what());
  }
}

std::string MacaroonAuthHandler::generate_short_term_login_token(
    const std::string& user_id,
    std::int64_t duration_in_ms,
    const std::optional<std::string>& auth_provider_id,
    const std::optional<std::string>& auth_provider_session_id) const {
  return macaroon_gen_->generate_short_term_login_token(
      user_id, duration_in_ms, auth_provider_id, auth_provider_session_id);
}

ValidatedLoginToken MacaroonAuthHandler::validate_short_term_login_token(
    std::string_view login_token) const {
  ValidatedLoginToken result;
  try {
    const auto macaroon = pcp::util::Macaroon::deserialize(login_token);
    result.user_id = macaroon_gen_->verify_short_term_login_token(login_token);

    // Извлекаем опциональные caveats auth_provider_id и auth_provider_session_id.
    for (const auto& caveat : macaroon.first_party_caveats()) {
      constexpr std::string_view kAuthProviderPrefix = "auth_provider_id = ";
      constexpr std::string_view kSessionPrefix = "auth_provider_session_id = ";
      if (caveat.caveat_id.starts_with(kAuthProviderPrefix)) {
        result.auth_provider_id =
            caveat.caveat_id.substr(kAuthProviderPrefix.size());
      } else if (caveat.caveat_id.starts_with(kSessionPrefix)) {
        result.auth_provider_session_id =
            caveat.caveat_id.substr(kSessionPrefix.size());
      }
    }
  } catch (const pcp::util::MacaroonException& e) {
    auth_logger()->warningf("Invalid short-term login token macaroon: %s",
                            e.what());
    throw pcp::api::AuthError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Invalid login token",
        pcp::api::ErrorCode::FORBIDDEN);
  }

  // Проверяем, что пользователь существует и не деактивирован/не заблокирован.
  if (store_ && store_->registration) {
    const auto user_info = store_->registration->get_user_by_id(result.user_id);
    if (!user_info.has_value()) {
      throw pcp::api::AuthError(
          pcp::api::HttpStatus::FORBIDDEN,
          "Invalid login token",
          pcp::api::ErrorCode::FORBIDDEN);
    }
    if (user_info->is_deactivated) {
      throw pcp::api::UserDeactivatedError();
    }
    if (user_info->locked) {
      throw pcp::api::AuthError(
          pcp::api::HttpStatus::FORBIDDEN,
          "This account has been locked",
          pcp::api::ErrorCode::USER_LOCKED);
    }
  }

  return result;
}

std::string MacaroonAuthHandler::generate_delete_pusher_token(
    const std::string& user_id,
    const std::string& app_id,
    const std::string& pushkey) const {
  return macaroon_gen_->generate_delete_pusher_token(user_id, app_id, pushkey);
}

std::string MacaroonAuthHandler::verify_delete_pusher_token(
    std::string_view token,
    const std::string& app_id,
    const std::string& pushkey) const {
  return macaroon_gen_->verify_delete_pusher_token(token, app_id, pushkey);
}

std::string MacaroonAuthHandler::generate_registration_token(
    const std::string& user_id,
    std::optional<std::int64_t> duration_in_ms,
    const std::vector<std::string>& extra_caveats) const {
  return macaroon_gen_->generate_registration_token(
      user_id, duration_in_ms, extra_caveats);
}

std::string MacaroonAuthHandler::verify_registration_token(
    std::string_view token) const {
  return macaroon_gen_->verify_registration_token(token);
}

std::string MacaroonAuthHandler::generate_oidc_session_token(
    const std::string& state,
    const pcp::util::OidcSessionData& session_data,
    std::int64_t duration_in_ms) const {
  return macaroon_gen_->generate_oidc_session_token(
      state, session_data, duration_in_ms);
}

pcp::util::OidcSessionData MacaroonAuthHandler::verify_oidc_session_token(
    std::string_view session, const std::string& state) const {
  return macaroon_gen_->verify_oidc_session_token(session, state);
}

// ============================================================================
// AuthHandler — конструктор, деструктор и фоновые задачи
// ============================================================================

AuthHandler::AuthHandler(AuthHandlerDependencies deps)
    : config_(deps.config),
      clock_(deps.clock),
      store_(std::move(deps.store)),
      auth_(deps.auth),
      auth_blocking_(std::move(deps.auth_blocking)),
      macaroon_auth_handler_(std::move(deps.macaroon_auth_handler)),
      pusher_pool_(std::move(deps.pusher_pool)),
      spam_checker_(std::move(deps.spam_checker)),
      third_party_rules_(std::move(deps.third_party_rules)),
      ratelimit_callbacks_(std::move(deps.ratelimit_callbacks)),
      password_auth_provider_(std::move(deps.password_auth_provider)),
      hooks_(std::move(deps.hooks)),
      hs_(deps.hs),
      refresh_token_lock_("refresh_token", clock_),
      alive_flag_(std::make_shared<std::atomic<bool>>(true)) {
  if (!config_ || !clock_ || !store_) {
    throw std::invalid_argument(
        "AuthHandler requires non-null config, clock, and store");
  }

  if (!password_auth_provider_) {
    password_auth_provider_ = std::make_shared<PasswordAuthProvider>();
  }

  if (!macaroon_auth_handler_) {
    macaroon_auth_handler_ =
        std::make_shared<MacaroonAuthHandler>(*config_, *clock_, store_);
  }

  ratelimit_store_adapter_ = std::make_unique<AuthRatelimitStoreAdapter>(store_);

  pcp::api::RatelimitModuleCallbacks* rl_callbacks_ptr =
      ratelimit_callbacks_.get();

  address_ratelimiter_ = std::make_unique<pcp::api::Ratelimiter>(
      ratelimit_store_adapter_.get(),
      *clock_,
      config_->ratelimiting.rc_login_address,
      rl_callbacks_ptr);

  account_ratelimiter_ = std::make_unique<pcp::api::Ratelimiter>(
      ratelimit_store_adapter_.get(),
      *clock_,
      config_->ratelimiting.rc_login_account,
      rl_callbacks_ptr);

  failed_attempts_ratelimiter_ = std::make_unique<pcp::api::Ratelimiter>(
      ratelimit_store_adapter_.get(),
      *clock_,
      config_->ratelimiting.rc_login_failed_attempts,
      rl_callbacks_ptr);

  // Периодическая очистка просроченных UIAA-сессий (каждые 5 минут на основном воркере).
  if (config_->worker.run_background_tasks && !clock_->is_shutdown()) {
    const auto alive = alive_flag_;
    const std::string server_name = config_->server.server_name;
    expire_sessions_loop_ = clock_->looping_call(
        [this, alive, server_name]() {
          if (!alive->load(std::memory_order_acquire)) {
            return;
          }
          pcp::metrics::run_as_background_process(
              "expire_old_sessions", server_name, [this]() {
                this->expire_old_sessions();
              });
        },
        300.0);

    expire_sso_attrs_loop_ = clock_->looping_call(
        [this, alive, server_name]() {
          if (!alive->load(std::memory_order_acquire)) {
            return;
          }
          pcp::metrics::run_as_background_process(
              "expire_sso_extra_attributes", server_name, [this]() {
                this->expire_sso_extra_attributes();
              });
        },
        120.0);
  }
}

AuthHandler::~AuthHandler() { shutdown(); }

void AuthHandler::shutdown() {
  if (alive_flag_) {
    alive_flag_->store(false, std::memory_order_release);
  }
  if (expire_sessions_loop_) {
    expire_sessions_loop_->stop();
    expire_sessions_loop_.reset();
  }
  if (expire_sso_attrs_loop_) {
    expire_sso_attrs_loop_->stop();
    expire_sso_attrs_loop_.reset();
  }
}

void AuthHandler::register_checker(
    std::shared_ptr<UserInteractiveAuthChecker> checker) {
  if (!checker) {
    return;
  }
  std::lock_guard<std::mutex> lock(checkers_mutex_);
  checkers_[std::string(checker->auth_type())] = std::move(checker);
}

std::set<std::string> AuthHandler::get_enabled_auth_types() const {
  std::lock_guard<std::mutex> lock(checkers_mutex_);
  std::set<std::string> enabled;
  for (const auto& [auth_type, checker] : checkers_) {
    if (checker && checker->is_enabled()) {
      enabled.insert(auth_type);
    }
  }
  return enabled;
}

// ============================================================================
// Внутренние хелперы принадлежности локальному серверу
// ============================================================================

bool AuthHandler::is_mine_id(std::string_view user_id) const noexcept {
  if (hooks_.is_mine_id) {
    return hooks_.is_mine_id(user_id);
  }
  const std::size_t colon = user_id.find(':');
  if (colon == std::string_view::npos) {
    return false;
  }
  return is_mine_server_name(user_id.substr(colon + 1));
}

bool AuthHandler::is_mine_server_name(
    std::string_view server_name) const noexcept {
  if (hooks_.is_mine_server_name) {
    return hooks_.is_mine_server_name(server_name);
  }
  return server_name == config_->server.server_name;
}

// ============================================================================
// Интерактивная аутентификация пользователя (UIAA)
// ============================================================================

std::vector<std::vector<std::string>> AuthHandler::get_available_ui_auth_types(
    const std::string& user_id) const {
  std::set<std::string> ui_auth_types;

  // 1. Локальный пароль (если включён для реаутентификации и у пользователя задан password_hash).
  if (config_->auth.password_localdb_enabled &&
      config_->auth.password_enabled_for_reauth) {
    const auto lookup = find_user_id_and_pwd_hash(user_id);
    if (lookup.has_value() && lookup->second.has_value() &&
        !lookup->second->empty()) {
      ui_auth_types.insert(std::string(pcp::api::LoginType::PASSWORD));
    }
  }

  // 2. Сторонние провайдеры парольной аутентификации.
  if (password_auth_provider_) {
    for (const auto& [login_type, _] :
         password_auth_provider_->get_supported_login_types()) {
      if (login_type == pcp::api::LoginType::PASSWORD &&
          !config_->auth.password_enabled_for_reauth) {
        continue;
      }
      ui_auth_types.insert(login_type);
    }
  }

  // 3. SSO, если пользователь имеет хотя бы один привязанный IdP.
  if (hooks_.get_sso_identity_providers_for_user) {
    const auto idps = hooks_.get_sso_identity_providers_for_user(user_id);
    if (!idps.empty()) {
      ui_auth_types.insert(std::string(pcp::api::LoginType::SSO));
    }
  } else if (store_ && store_->registration) {
    const auto external_ids =
        store_->registration->get_external_ids_by_user(user_id);
    if (!external_ids.empty()) {
      ui_auth_types.insert(std::string(pcp::api::LoginType::SSO));
    }
  }

  std::vector<std::vector<std::string>> flows;
  flows.reserve(ui_auth_types.size());
  for (const auto& t : ui_auth_types) {
    flows.push_back(std::vector<std::string>{t});
  }
  return flows;
}

std::pair<std::map<std::string, pcp::Json>, pcp::Json>
AuthHandler::validate_user_via_ui_auth(
    const pcp::types::Requester& requester,
    const pcp::http::SynapseRequest& request,
    const pcp::Json& request_body,
    const std::string& description,
    bool can_skip_ui_auth,
    bool check_user_matches) {
  if (config_->mas.enabled) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
        "UIA shouldn't be used when auth is delegated");
  }

  if (!requester.access_token_id.has_value()) {
    throw std::invalid_argument(
        "Cannot validate a user without an access token");
  }

  pcp::Json clientdict =
      request_body.is_object() ? request_body : pcp::Json::object();
  pcp::Json authdict = pcp::Json::object();
  if (clientdict.contains("auth")) {
    if (!clientdict["auth"].is_null()) {
      authdict = clientdict["auth"];
    }
    clientdict.erase("auth");
  }

  // Проверка пропуска UIAA при активном ui_auth_session_timeout.
  if (can_skip_ui_auth && config_->auth.ui_auth_session_timeout > 0) {
    const std::int64_t last_validated =
        store_->registration->get_access_token_last_validated(
            *requester.access_token_id);
    if (clock_->time_msec() - last_validated <
        config_->auth.ui_auth_session_timeout) {
      return {std::map<std::string, pcp::Json>{}, std::move(clientdict)};
    }
  }

  const std::string& requester_user_id = requester.user_id;
  const auto rl_req = make_auth_ratelimit_requester(requester);

  // Проверяем лимит неудачных попыток UIAA без его обновления.
  failed_attempts_ratelimiter_->ratelimit(
      rl_req, std::nullopt, std::nullopt, std::nullopt, false);

  const auto flows = get_available_ui_auth_types(requester_user_id);

  const std::map<std::string, pcp::Json> new_session_data = {
      {std::string(UIAuthSessionDataConstants::REQUEST_USER_ID),
       requester_user_id},
  };

  const std::string client_ip = request.get_client_ip();
  const std::optional<std::string> client_ip_opt =
      client_ip.empty() ? std::nullopt : std::optional<std::string>(client_ip);
  const std::string ua = request.get_user_agent();
  const std::optional<std::string> ua_opt =
      ua.empty() ? std::nullopt : std::optional<std::string>(ua);

  std::map<std::string, pcp::Json> completed;
  pcp::Json resolved_clientdict;
  std::string session_id;
  try {
    std::tie(completed, resolved_clientdict, session_id) = check_ui_auth(
        flows,
        client_ip_opt,
        authdict,
        clientdict,
        request.raw_uri,
        request.method,
        description,
        ua_opt,
        new_session_data);
  } catch (const pcp::api::LoginError&) {
    // Фиксируем неудачную попытку (can_do_action не выбрасывает LimitExceededError).
    (void)failed_attempts_ratelimiter_->can_do_action(rl_req);
    throw;
  }

  if (check_user_matches) {
    std::optional<std::string> validated_user_id;
    for (const auto& flow : flows) {
      for (const auto& stage : flow) {
        auto it = completed.find(stage);
        if (it != completed.end() && it->second.is_string()) {
          validated_user_id = it->second.get<std::string>();
          break;
        }
      }
      if (validated_user_id.has_value()) {
        break;
      }
    }

    if (!validated_user_id.has_value()) {
      throw std::runtime_error(
          "check_ui_auth succeeded but no validated user_id was recorded");
    }
    if (*validated_user_id != requester_user_id) {
      throw pcp::api::AuthError(
          pcp::api::HttpStatus::FORBIDDEN, "Invalid auth");
    }
  }

  // Отмечаем время последней успешной проверки UIAA для данного access_token.
  store_->registration->update_access_token_last_validated(
      *requester.access_token_id);

  return {std::move(completed), std::move(resolved_clientdict)};
}

std::string AuthHandler::get_session_from_authdict(
    const pcp::Json& authdict,
    const pcp::Json& clientdict,
    const std::string& uri,
    const std::string& method,
    const std::string& description) {
  if (authdict.is_object() && authdict.contains("session") &&
      authdict["session"].is_string() &&
      !authdict["session"].get<std::string>().empty()) {
    return authdict["session"].get<std::string>();
  }
  return get_session_id(clientdict, uri, method, description);
}

pcp::Json AuthHandler::build_ui_auth_params(
    const std::vector<std::vector<std::string>>& flows,
    const std::string& session_id) const {
  pcp::Json params = pcp::Json::object();

  for (const auto& flow : flows) {
    for (const auto& stage : flow) {
      if (params.contains(stage)) {
        continue;
      }
      if (stage == pcp::api::LoginType::RECAPTCHA) {
        pcp::Json recaptcha_params = pcp::Json::object();
        if (config_->captcha.recaptcha_public_key.has_value()) {
          recaptcha_params["public_key"] = *config_->captcha.recaptcha_public_key;
        } else {
          recaptcha_params["public_key"] = nullptr;
        }
        params[stage] = std::move(recaptcha_params);
      } else if (stage == pcp::api::LoginType::TERMS) {
        const std::string version =
            config_->consent.user_consent_version.value_or("");
        params[stage] = pcp::Json{
            {"policies",
             {{"privacy_policy",
               {{"version", version},
                {"en",
                 {{"name", config_->consent.user_consent_policy_name},
                  {"url", config_->server.public_baseurl +
                              "_matrix/consent?v=" + version}}}}}}}};
      } else if (stage == pcp::api::LoginType::SSO &&
                 config_->experimental.msc4450_enabled) {
        // MSC4450: передача доступных IdP для пользователя в параметрах UIAA.
        std::vector<SsoIdentityProviderInfo> idps;
        const pcp::Json req_user = get_session_data(
            session_id,
            std::string(UIAuthSessionDataConstants::REQUEST_USER_ID),
            nullptr);
        if (req_user.is_string() && hooks_.get_sso_identity_providers_for_user) {
          idps = hooks_.get_sso_identity_providers_for_user(
              req_user.get<std::string>());
        } else if (hooks_.get_sso_identity_providers) {
          idps = hooks_.get_sso_identity_providers();
        }
        if (!idps.empty()) {
          pcp::Json idp_arr = pcp::Json::array();
          for (const auto& idp : idps) {
            idp_arr.push_back(idp.to_json());
          }
          params[stage] = pcp::Json{
              {"org.matrix.msc4450.identity_providers", std::move(idp_arr)},
          };
        }
      }
    }
  }

  pcp::Json flows_arr = pcp::Json::array();
  for (const auto& flow : flows) {
    flows_arr.push_back(pcp::Json{{"stages", flow}});
  }

  return pcp::Json{
      {"session", session_id},
      {"flows", std::move(flows_arr)},
      {"params", std::move(params)},
  };
}

bool AuthHandler::is_any_flow_completed(
    const std::vector<std::vector<std::string>>& flows,
    const std::map<std::string, pcp::Json>& completed_stages) {
  for (const auto& flow : flows) {
    bool all_done = true;
    for (const auto& stage : flow) {
      if (completed_stages.find(stage) == completed_stages.end()) {
        all_done = false;
        break;
      }
    }
    if (all_done) {
      return true;
    }
  }
  return false;
}

std::optional<pcp::Json> AuthHandler::check_auth_dict(
    const pcp::Json& authdict,
    const std::optional<std::string>& clientip,
    const std::string& session_id) {
  if (!authdict.is_object() || !authdict.contains("type") ||
      !authdict["type"].is_string()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Missing 'type' in auth dict",
        pcp::api::ErrorCode::MISSING_PARAM);
  }

  const std::string login_type = authdict["type"].get<std::string>();
  std::shared_ptr<UserInteractiveAuthChecker> checker;
  {
    std::lock_guard<std::mutex> lock(checkers_mutex_);
    auto it = checkers_.find(login_type);
    if (it != checkers_.end()) {
      checker = it->second;
    }
  }

  if (checker) {
    // Гарантируем наличие session в authdict для проверщиков (например, SSO/registration_token).
    if (!authdict.contains("session") || !authdict["session"].is_string()) {
      pcp::Json enriched = authdict;
      enriched["session"] = session_id;
      return checker->check_auth(enriched, clientip);
    }
    return checker->check_auth(authdict, clientip);
  }

  // Резервный переход на v1-вход (например, m.login.password и кастомные провайдеры).
  auto [canonical_user_id, _] = validate_login(authdict, false, true, clientip);
  return pcp::Json(std::move(canonical_user_id));
}

std::tuple<std::map<std::string, pcp::Json>, pcp::Json, std::string>
AuthHandler::check_ui_auth(
    const std::vector<std::vector<std::string>>& flows,
    const std::optional<std::string>& clientip,
    const pcp::Json& authdict,
    const pcp::Json& clientdict_in,
    const std::string& uri,
    const std::string& method,
    const std::string& description,
    const std::optional<std::string>& user_agent,
    const std::map<std::string, pcp::Json>& append_session_data) {
  pcp::Json clientdict =
      clientdict_in.is_object() ? clientdict_in : pcp::Json::object();
  // Поле `auth` не должно сохраняться внутри clientdict.
  clientdict.erase("auth");

  std::optional<std::string> sid;
  if (authdict.is_object() && authdict.contains("session") &&
      authdict["session"].is_string() &&
      !authdict["session"].get<std::string>().empty()) {
    sid = authdict["session"].get<std::string>();
  }

  pcp::storage::main::UIAuthSessionData session;
  if (!sid.has_value()) {
    session = store_->ui_auth->create_ui_auth_session(
        clientdict, uri, method, description);
    for (const auto& [k, v] : append_session_data) {
      set_session_data(session.session_id, k, v);
    }
  } else {
    try {
      session = store_->ui_auth->get_ui_auth_session(*sid);
    } catch (const pcp::api::StoreError&) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Unknown session ID: " + *sid);
    }

    if (clientdict.empty()) {
      clientdict = session.clientdict;
    }

    // Проверяем неизменность URI и HTTP-метода в рамках сессии UIAA.
    if (session.uri != uri || session.method != method) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::FORBIDDEN,
          "Requested operation has changed during the UI authentication session.");
    }

    if (session.clientdict != clientdict) {
      auth_logger()->warning(
          "Requested operation has changed during the UI authentication session. "
          "A future version of Synapse will remove this capability.");
    }

    store_->ui_auth->set_ui_auth_clientdict(*sid, clientdict);

    for (const auto& [k, v] : append_session_data) {
      set_session_data(session.session_id, k, v);
    }
  }

  // Фиксируем User-Agent и IP-адрес клиента в таблице сессии (для спам-чекеров регистрации).
  store_->ui_auth->add_user_agent_ip_to_ui_auth_session(
      session.session_id, user_agent.value_or(""), clientip.value_or(""));

  if (!authdict.is_object() || authdict.empty()) {
    throw pcp::api::InteractiveAuthIncompleteError(
        session.session_id, build_ui_auth_params(flows, session.session_id));
  }

  // Проверяем текущий представленный этап UIAA.
  pcp::Json errordict = pcp::Json::object();
  if (authdict.contains("type") && authdict["type"].is_string()) {
    const std::string login_type = authdict["type"].get<std::string>();
    try {
      const auto stage_result =
          check_auth_dict(authdict, clientip, session.session_id);
      if (stage_result.has_value() && !stage_result->is_null() &&
          !(stage_result->is_boolean() && !stage_result->get<bool>())) {
        store_->ui_auth->mark_ui_auth_stage_complete(
            session.session_id, login_type, *stage_result);
      }
    } catch (const pcp::api::LoginError& e) {
      // Этап провален — возвращаем ошибку внутри 401-ответа UIAA, чтобы клиент мог повторить.
      errordict = e.error_dict(
          pcp::api::ErrorFormatOptions{config_->experimental.msc3848_enabled});
    }
  }

  auto creds = store_->ui_auth->get_completed_ui_auth_stages(session.session_id);
  if (is_any_flow_completed(flows, creds)) {
    std::string keys_log;
    for (auto it = clientdict.begin(); it != clientdict.end(); ++it) {
      if (!keys_log.empty()) {
        keys_log += ", ";
      }
      keys_log += it.key();
    }
    auth_logger()->infof(
        "Auth completed for session %s. Client dict has keys: [%s]",
        session.session_id.c_str(),
        keys_log.c_str());
    return {std::move(creds), std::move(clientdict), session.session_id};
  }

  pcp::Json ret = build_ui_auth_params(flows, session.session_id);
  pcp::Json completed_arr = pcp::Json::array();
  for (const auto& [stage_name, _] : creds) {
    completed_arr.push_back(stage_name);
  }
  ret["completed"] = std::move(completed_arr);
  if (errordict.is_object()) {
    for (auto it = errordict.begin(); it != errordict.end(); ++it) {
      ret[it.key()] = it.value();
    }
  }
  throw pcp::api::InteractiveAuthIncompleteError(session.session_id,
                                                 std::move(ret));
}

void AuthHandler::add_oob_auth(const std::string& session_id,
                               const std::string& auth_type,
                               const pcp::Json& result) {
  if (session_id.empty()) {
    throw pcp::api::LoginError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Missing session ID",
        pcp::api::ErrorCode::MISSING_PARAM);
  }
  if (auth_type.empty()) {
    throw pcp::api::LoginError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Unknown UIA stage type",
        pcp::api::ErrorCode::INVALID_PARAM);
  }

  // Проверяем существование сессии UIAA.
  try {
    (void)store_->ui_auth->get_ui_auth_session(session_id);
  } catch (const pcp::api::StoreError&) {
    throw pcp::api::LoginError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Unknown session ID: " + session_id,
        pcp::api::ErrorCode::INVALID_PARAM);
  }

  // Если передан сырой словарь authdict (с полем "type"), прогоняем через проверщик.
  pcp::Json stage_result = result;
  if (result.is_object() && result.contains("type") &&
      result["type"].is_string() && result["type"].get<std::string>() == auth_type) {
    std::shared_ptr<UserInteractiveAuthChecker> checker;
    {
      std::lock_guard<std::mutex> lock(checkers_mutex_);
      auto it = checkers_.find(auth_type);
      if (it != checkers_.end()) {
        checker = it->second;
      }
    }
    if (!checker) {
      throw pcp::api::LoginError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Unknown UIA stage type: " + auth_type,
          pcp::api::ErrorCode::INVALID_PARAM);
    }
    pcp::Json authdict = result;
    if (!authdict.contains("session")) {
      authdict["session"] = session_id;
    }
    const auto checked = checker->check_auth(authdict, std::nullopt);
    if (!checked.has_value() || checked->is_null() ||
        (checked->is_boolean() && !checked->get<bool>())) {
      throw pcp::api::LoginError(
          pcp::api::HttpStatus::FORBIDDEN,
          "Out-of-band authentication failed",
          pcp::api::ErrorCode::FORBIDDEN);
    }
    stage_result = *checked;
  }

  store_->ui_auth->mark_ui_auth_stage_complete(
      session_id, auth_type, stage_result);
}

void AuthHandler::add_fallback_login_session(const std::string& session_id,
                                             const std::string& auth_type,
                                             const pcp::Json& result) {
  add_oob_auth(session_id, auth_type, result);
}

std::string AuthHandler::get_session_id(const pcp::Json& clientdict,
                                        const std::string& uri,
                                        const std::string& method,
                                        const std::string& description) {
  pcp::Json cleaned =
      clientdict.is_object() ? clientdict : pcp::Json::object();
  cleaned.erase("auth");
  const auto session =
      store_->ui_auth->create_ui_auth_session(cleaned, uri, method, description);
  return session.session_id;
}

void AuthHandler::set_session_data(const std::string& session_id,
                                   const std::string& key,
                                   const pcp::Json& value) {
  try {
    store_->ui_auth->set_ui_auth_session_data(session_id, key, value);
  } catch (const pcp::api::StoreError&) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Unknown session ID: " + session_id);
  }
}

pcp::Json AuthHandler::get_session_data(const std::string& session_id,
                                        const std::string& key,
                                        const pcp::Json& default_value) const {
  try {
    return store_->ui_auth->get_ui_auth_session_data(
        session_id, key, default_value);
  } catch (const pcp::api::StoreError&) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Unknown session ID: " + session_id);
  }
}

void AuthHandler::expire_old_sessions() {
  const std::int64_t now_ms = clock_->time_msec();
  const std::int64_t expiration_time = now_ms - SESSION_EXPIRE_MS;
  store_->ui_auth->delete_old_ui_auth_sessions(expiration_time);
}

// ============================================================================
// Обновление и выпуск токенов (access / refresh / login)
// ============================================================================

std::optional<std::int64_t> AuthHandler::compute_access_token_expiry_ms(
    bool refreshable,
    std::optional<std::int64_t> ultimate_session_expiry_ts) const {
  const std::int64_t now_ms = clock_->time_msec();
  std::optional<std::int64_t> valid_until_ms;

  const auto& lifetime =
      refreshable ? config_->registration.refreshable_access_token_lifetime
                  : config_->registration.nonrefreshable_access_token_lifetime;
  if (lifetime.has_value()) {
    valid_until_ms = now_ms + *lifetime;
  }

  if (ultimate_session_expiry_ts.has_value()) {
    if (valid_until_ms.has_value()) {
      valid_until_ms = std::min(*valid_until_ms, *ultimate_session_expiry_ts);
    } else {
      valid_until_ms = *ultimate_session_expiry_ts;
    }
  }

  return valid_until_ms;
}

RefreshTokenResult AuthHandler::refresh_token(
    const std::string& refresh_token_str) {
  // Проверяем формат и контрольную сумму токена до обращения к БД.
  if (!verify_refresh_token(refresh_token_str)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::UNAUTHORIZED,
        "invalid refresh token",
        pcp::api::ErrorCode::UNKNOWN_TOKEN);
  }

  // Сериализуем конкурентные запросы обновления одного и того же токена.
  auto guard = refresh_token_lock_.queue(refresh_token_str);
  (void)guard;

  const auto existing_token =
      store_->registration->lookup_refresh_token(refresh_token_str);
  if (!existing_token.has_value()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::UNAUTHORIZED,
        "refresh token does not exist",
        pcp::api::ErrorCode::UNKNOWN_TOKEN);
  }

  if (existing_token->has_next_access_token_been_used ||
      existing_token->has_next_refresh_token_been_refreshed) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        "refresh token isn't valid anymore",
        pcp::api::ErrorCode::FORBIDDEN);
  }

  const std::int64_t now_ms = clock_->time_msec();

  if (existing_token->expiry_ts.has_value() &&
      *existing_token->expiry_ts < now_ms) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        "The supplied refresh token has expired",
        pcp::api::ErrorCode::FORBIDDEN);
  }

  if (existing_token->ultimate_session_expiry_ts.has_value() &&
      *existing_token->ultimate_session_expiry_ts < now_ms) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        "The session has expired and can no longer be refreshed",
        pcp::api::ErrorCode::FORBIDDEN);
  }

  std::optional<std::int64_t> access_token_valid_until_ms =
      compute_access_token_expiry_ms(
          true, existing_token->ultimate_session_expiry_ts);

  std::optional<std::int64_t> refresh_token_valid_until_ms;
  if (config_->registration.refresh_token_lifetime.has_value()) {
    refresh_token_valid_until_ms =
        now_ms + *config_->registration.refresh_token_lifetime;
  }
  if (existing_token->ultimate_session_expiry_ts.has_value()) {
    if (refresh_token_valid_until_ms.has_value()) {
      refresh_token_valid_until_ms = std::min(
          *refresh_token_valid_until_ms,
          *existing_token->ultimate_session_expiry_ts);
    } else {
      refresh_token_valid_until_ms = *existing_token->ultimate_session_expiry_ts;
    }
  }

  // Генерируем новый refresh_token и привязанный к нему access_token.
  const std::string new_refresh_token = generate_refresh_token(
      pcp::types::UserID::from_string(existing_token->user_id));
  const std::int64_t new_refresh_token_id =
      store_->registration->add_refresh_token_to_user(
          existing_token->user_id,
          new_refresh_token,
          existing_token->device_id,
          refresh_token_valid_until_ms,
          existing_token->ultimate_session_expiry_ts);

  const std::string new_access_token = create_access_token_for_user_id(
      existing_token->user_id,
      existing_token->device_id,
      access_token_valid_until_ms,
      std::nullopt,
      new_refresh_token_id);

  store_->registration->replace_refresh_token(
      existing_token->token_id, new_refresh_token_id);

  return RefreshTokenResult{
      new_access_token,
      new_refresh_token,
      access_token_valid_until_ms,
  };
}

bool AuthHandler::verify_refresh_token(std::string_view token) noexcept {
  return verify_synapse_user_token_format(token, "syr");
}

bool AuthHandler::verify_access_token_format(std::string_view token) noexcept {
  return verify_synapse_user_token_format(token, "syt");
}

bool AuthHandler::verify_login_token_format(std::string_view token) noexcept {
  const auto parts = split_sv(token, '_', 3);
  if (parts.size() != 3) {
    return false;
  }
  if (parts[0] != "syl" || parts[1].empty() || parts[2].empty()) {
    return false;
  }
  const std::string base = std::string(parts[0]) + "_" + std::string(parts[1]);
  const std::string expected_crc =
      pcp::util::base62_encode(crc32_ieee(base), 6);
  return parts[2] == expected_crc;
}

std::string AuthHandler::create_login_token_for_user_id(
    const std::string& user_id,
    std::int64_t duration_ms,
    const std::optional<std::string>& auth_provider_id,
    const std::optional<std::string>& auth_provider_session_id) {
  const std::string login_token = generate_login_token();
  const std::int64_t expiry_ts = clock_->time_msec() + duration_ms;
  store_->registration->add_login_token_to_user(
      user_id,
      login_token,
      expiry_ts,
      auth_provider_id,
      auth_provider_session_id);
  return login_token;
}

ValidatedLoginToken AuthHandler::consume_login_token(const std::string& token) {
  const std::string& server_name = config_->server.server_name;
  try {
    const auto res = store_->registration->consume_login_token(token);
    return ValidatedLoginToken{
        res.user_id,
        res.auth_provider_id,
        res.auth_provider_session_id,
    };
  } catch (const pcp::storage::main::LoginTokenExpired&) {
    invalid_login_token_counter()
        .labels(pcp::metrics::LabelMap{
            {"reason", "expired"},
            {std::string(pcp::metrics::SERVER_NAME_LABEL), server_name},
        })
        .inc();
  } catch (const pcp::storage::main::LoginTokenReused&) {
    invalid_login_token_counter()
        .labels(pcp::metrics::LabelMap{
            {"reason", "reused"},
            {std::string(pcp::metrics::SERVER_NAME_LABEL), server_name},
        })
        .inc();
  } catch (const pcp::api::NotFoundError&) {
    invalid_login_token_counter()
        .labels(pcp::metrics::LabelMap{
            {"reason", "not found"},
            {std::string(pcp::metrics::SERVER_NAME_LABEL), server_name},
        })
        .inc();
  } catch (const pcp::api::StoreError& e) {
    if (e.code == pcp::api::HttpStatus::NOT_FOUND) {
      invalid_login_token_counter()
          .labels(pcp::metrics::LabelMap{
              {"reason", "not found"},
              {std::string(pcp::metrics::SERVER_NAME_LABEL), server_name},
          })
          .inc();
    } else {
      throw;
    }
  }

  throw pcp::api::AuthError(
      pcp::api::HttpStatus::FORBIDDEN,
      "Invalid login token",
      pcp::api::ErrorCode::FORBIDDEN);
}

ValidatedLoginToken AuthHandler::validate_short_term_login_token(
    const std::string& login_token) {
  // Современные токены Synapse (`syl_...`) хранятся в БД и погашаются однократно.
  if (verify_login_token_format(login_token)) {
    auto validated = consume_login_token(login_token);
    check_user_account_login_status(validated.user_id, false);
    return validated;
  }

  // Резервная проверка legacy macaroon-токена входа.
  if (macaroon_auth_handler_) {
    auto validated =
        macaroon_auth_handler_->validate_short_term_login_token(login_token);
    check_user_account_login_status(validated.user_id, false);
    return validated;
  }

  throw pcp::api::AuthError(
      pcp::api::HttpStatus::FORBIDDEN,
      "Invalid login token",
      pcp::api::ErrorCode::FORBIDDEN);
}

std::pair<std::string, std::int64_t>
AuthHandler::create_refresh_token_for_user_id(
    const std::string& user_id,
    const std::optional<std::string>& device_id,
    std::optional<std::int64_t> ultimate_session_expiry_ts) {
  const std::string refresh_token =
      generate_refresh_token(pcp::types::UserID::from_string(user_id));

  const std::int64_t now_ms = clock_->time_msec();
  std::optional<std::int64_t> expiry_ts;
  if (config_->registration.refresh_token_lifetime.has_value()) {
    expiry_ts = now_ms + *config_->registration.refresh_token_lifetime;
  }
  if (ultimate_session_expiry_ts.has_value()) {
    if (expiry_ts.has_value()) {
      expiry_ts = std::min(*expiry_ts, *ultimate_session_expiry_ts);
    } else {
      expiry_ts = *ultimate_session_expiry_ts;
    }
  }

  const std::int64_t token_id = store_->registration->add_refresh_token_to_user(
      user_id, refresh_token, device_id, expiry_ts, ultimate_session_expiry_ts);
  return {refresh_token, token_id};
}

std::string AuthHandler::create_access_token_for_user_id(
    const std::string& user_id,
    const std::optional<std::string>& device_id,
    std::optional<std::int64_t> valid_until_ms,
    const std::optional<std::string>& puppets_user_id,
    std::optional<std::int64_t> refresh_token_id) {
  const std::string access_token =
      generate_access_token(pcp::types::UserID::from_string(user_id));
  (void)store_->registration->add_access_token_to_user(
      user_id,
      access_token,
      device_id,
      valid_until_ms,
      puppets_user_id,
      refresh_token_id);
  return access_token;
}

std::string AuthHandler::get_access_token_for_user_id(
    const std::string& user_id,
    const std::optional<std::string>& device_id,
    std::optional<std::int64_t> valid_until_ms,
    const std::optional<std::string>& puppets_user_id,
    std::optional<std::int64_t> refresh_token_id) {
  return create_access_token_for_user_id(
      user_id, device_id, valid_until_ms, puppets_user_id, refresh_token_id);
}

std::string AuthHandler::generate_login_token() const {
  const std::string rand_str = pcp::util::random_string(LOGIN_TOKEN_LENGTH);
  const std::string base = "syl_" + rand_str;
  const std::string crc = pcp::util::base62_encode(crc32_ieee(base), 6);
  return base + "_" + crc;
}

std::string AuthHandler::generate_access_token(
    const pcp::types::UserID& user_id) const {
  const std::string b64_local = pcp::util::b64encode_unpadded(user_id.localpart);
  const std::string rand_str =
      pcp::util::random_string(ACCESS_TOKEN_RANDOM_LENGTH);
  const std::string base = "syt_" + b64_local + "_" + rand_str;
  const std::string crc = pcp::util::base62_encode(crc32_ieee(base), 6);
  return base + "_" + crc;
}

std::string AuthHandler::generate_refresh_token(
    const pcp::types::UserID& user_id) const {
  const std::string b64_local = pcp::util::b64encode_unpadded(user_id.localpart);
  const std::string rand_str =
      pcp::util::random_string(REFRESH_TOKEN_RANDOM_LENGTH);
  const std::string base = "syr_" + b64_local + "_" + rand_str;
  const std::string crc = pcp::util::base62_encode(crc32_ieee(base), 6);
  return base + "_" + crc;
}

// ============================================================================
// Поиск пользователей, проверка статуса и аутентификация (/login)
// ============================================================================

std::optional<std::string> AuthHandler::check_user_exists(
    const std::string& user_id) const {
  const auto res = find_user_id_and_pwd_hash(user_id);
  if (!res.has_value()) {
    return std::nullopt;
  }
  return res->first;
}

bool AuthHandler::is_user_approved(const std::string& user_id) const {
  if (!config_->experimental.msc3866.enabled) {
    return true;
  }
  return store_->registration->is_user_approved(user_id);
}

std::optional<std::pair<std::string, std::optional<std::string>>>
AuthHandler::find_user_id_and_pwd_hash(const std::string& user_id) const {
  const auto user_infos =
      store_->registration->get_users_by_id_case_insensitive(user_id);
  if (user_infos.empty()) {
    auth_logger()->warningf("Attempted to login as %s but they do not exist",
                            user_id.c_str());
    return std::nullopt;
  }

  // Точное совпадение имеет приоритет.
  if (auto exact = user_infos.find(user_id); exact != user_infos.end()) {
    return std::make_pair(exact->first, exact->second);
  }

  // При единственном регистронезависимом совпадении возвращаем его.
  if (user_infos.size() == 1) {
    const auto& only = *user_infos.begin();
    return std::make_pair(only.first, only.second);
  }

  // Неоднозначное регистронезависимое совпадение — запрещаем вход.
  auth_logger()->warningf(
      "Attempted to login as %s which matches multiple users case-insensitively",
      user_id.c_str());
  return std::nullopt;
}

bool AuthHandler::can_change_password() const noexcept {
  return config_->auth.password_enabled_for_login &&
         config_->auth.password_localdb_enabled;
}

std::map<std::string, std::set<std::string>>
AuthHandler::get_supported_login_types() const {
  std::map<std::string, std::set<std::string>> types;
  if (password_auth_provider_) {
    types = password_auth_provider_->get_supported_login_types();
  }

  const std::string pwd_type(pcp::api::LoginType::PASSWORD);
  if (!config_->auth.password_enabled_for_login) {
    types.erase(pwd_type);
  } else if (config_->auth.password_localdb_enabled &&
             types.find(pwd_type) == types.end()) {
    types.emplace(pwd_type, std::set<std::string>{"password"});
  }

  return types;
}

void AuthHandler::check_user_account_login_status(const std::string& user_id,
                                                  bool is_reauth) const {
  const auto user_info = store_->registration->get_user_by_id(user_id);
  if (!user_info.has_value()) {
    return;
  }

  if (user_info->is_deactivated) {
    throw pcp::api::UserDeactivatedError();
  }

  if (user_info->locked) {
    throw pcp::api::AuthError(
        pcp::api::HttpStatus::FORBIDDEN,
        "This account has been locked",
        pcp::api::ErrorCode::USER_LOCKED);
  }

  if (!is_reauth && config_->experimental.msc3866.enabled &&
      !user_info->approved) {
    throw pcp::api::NotApprovedError(
        "Your account has not been approved yet",
        pcp::api::ApprovalNoticeMedium::NONE);
  }
}

AuthCheckResult AuthHandler::validate_login(
    const pcp::Json& login_submission,
    bool ratelimit,
    bool is_reauth,
    const std::optional<std::string>& client_ip) {
  if (!login_submission.is_object()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Invalid login submission",
        pcp::api::ErrorCode::BAD_JSON);
  }

  if (!login_submission.contains("type") ||
      !login_submission["type"].is_string()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Bad parameter: type",
        pcp::api::ErrorCode::INVALID_PARAM);
  }
  const std::string login_type = login_submission["type"].get<std::string>();

  if (ratelimit && client_ip.has_value() && !client_ip->empty()) {
    address_ratelimiter_->ratelimit(*client_ip);
  }

  // Особый случай входа по краткоживущему токену (m.login.token).
  if (login_type == "m.login.token") {
    if (!login_submission.contains("token") ||
        !login_submission["token"].is_string()) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Missing 'token' parameter",
          pcp::api::ErrorCode::MISSING_PARAM);
    }
    const std::string token = login_submission["token"].get<std::string>();
    const auto validated = validate_short_term_login_token(token);
    LoginCallback cb = [this, token](pcp::Json& login_response) {
      this->sso_login_callback(token, login_response);
    };
    return {validated.user_id, std::move(cb)};
  }

  std::optional<std::string> password;
  if (login_submission.contains("password")) {
    if (login_submission["password"].is_string()) {
      password = login_submission["password"].get<std::string>();
    } else if (login_type == pcp::api::LoginType::PASSWORD) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Bad parameter: password",
          pcp::api::ErrorCode::INVALID_PARAM);
    }
  }

  if (login_type == pcp::api::LoginType::PASSWORD) {
    const bool passwords_allowed =
        is_reauth ? config_->auth.password_enabled_for_reauth
                  : config_->auth.password_enabled_for_login;
    if (!passwords_allowed) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Password login has been disabled.");
    }
    if (!password.has_value()) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Bad parameter: password",
          pcp::api::ErrorCode::INVALID_PARAM);
    }
  }

  // Приводим устаревшие поля (user / medium + address) к стандартному identifier.
  pcp::Json identifier_dict =
      convert_client_dict_legacy_fields_to_identifier(login_submission);

  const std::string id_type = identifier_dict["type"].get<std::string>();
  if (id_type == "m.id.phone") {
    identifier_dict = login_id_phone_to_thirdparty(identifier_dict);
  }

  if (identifier_dict["type"].get<std::string>() == "m.id.thirdparty") {
    if (!identifier_dict.contains("medium") ||
        !identifier_dict["medium"].is_string() ||
        !identifier_dict.contains("address") ||
        !identifier_dict["address"].is_string()) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST, "Invalid thirdparty identifier");
    }
    const std::string medium = identifier_dict["medium"].get<std::string>();
    std::string address = identifier_dict["address"].get<std::string>();

    if (medium == "email") {
      try {
        address = pcp::util::canonicalise_email(address);
      } catch (const std::invalid_argument& e) {
        throw pcp::api::SynapseError(
            pcp::api::HttpStatus::BAD_REQUEST, e.what());
      }
    }

    const std::string threepid_rl_key = "3pid:" + medium + ":" + address;
    if (ratelimit) {
      failed_attempts_ratelimiter_->ratelimit(
          threepid_rl_key, std::nullopt, std::nullopt, false);
    }

    // Проверяем сторонние провайдеры с поддержкой 3PID.
    if (login_type == pcp::api::LoginType::PASSWORD && password.has_value()) {
      auto provider_res =
          check_password_provider_3pid(medium, address, *password);
      if (provider_res.has_value()) {
        check_user_account_login_status(provider_res->first, is_reauth);
        return std::move(*provider_res);
      }
    }

    // Ищем локальную привязку 3PID в базе данных.
    const auto user_id =
        store_->registration->get_user_id_by_threepid(medium, address);
    if (!user_id.has_value()) {
      auth_logger()->warningf("unknown 3pid identifier medium %s, address %s",
                              medium.c_str(),
                              address.c_str());
      if (ratelimit) {
        (void)failed_attempts_ratelimiter_->can_do_action(threepid_rl_key);
      }
      throw pcp::api::LoginError(
          pcp::api::HttpStatus::FORBIDDEN,
          kInvalidUsernameOrPassword,
          pcp::api::ErrorCode::FORBIDDEN);
    }

    identifier_dict = pcp::Json{
        {"type", "m.id.user"},
        {"user", *user_id},
    };
  }

  if (identifier_dict["type"].get<std::string>() != "m.id.user") {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST, "Unknown login identifier type");
  }

  if (!identifier_dict.contains("user") ||
      !identifier_dict["user"].is_string() ||
      identifier_dict["user"].get<std::string>().empty()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "User identifier is missing 'user' key");
  }

  const std::string username = identifier_dict["user"].get<std::string>();
  std::string qualified_user_id;
  if (!username.empty() && username[0] == '@') {
    qualified_user_id = username;
  } else {
    qualified_user_id =
        pcp::types::UserID(username, config_->server.server_name).to_string();
  }

  const std::string rl_user_key = to_lower_ascii(qualified_user_id);
  if (ratelimit) {
    account_ratelimiter_->ratelimit(rl_user_key);
    failed_attempts_ratelimiter_->ratelimit(
        rl_user_key, std::nullopt, std::nullopt, false);
  }

  try {
    bool known_login_type = false;

    // 1. Проверяем модули PasswordAuthProvider, зарегистрировавшие данный login_type.
    const auto provider_supported =
        password_auth_provider_->get_supported_login_types();
    if (auto it = provider_supported.find(login_type);
        it != provider_supported.end()) {
      known_login_type = true;
      std::vector<std::string> missing_fields;
      pcp::Json login_dict = pcp::Json::object();
      for (const auto& field : it->second) {
        if (!login_submission.contains(field)) {
          missing_fields.push_back(field);
        } else {
          login_dict[field] = login_submission[field];
        }
      }
      if (!missing_fields.empty()) {
        std::string fields_str;
        for (std::size_t i = 0; i < missing_fields.size(); ++i) {
          if (i > 0) {
            fields_str += ", ";
          }
          fields_str += missing_fields[i];
        }
        throw pcp::api::SynapseError(
            pcp::api::HttpStatus::BAD_REQUEST,
            "Missing parameters for login type " + login_type + ": [" +
                fields_str + "]");
      }

      if (auto res = password_auth_provider_->check_auth(
              username, login_type, login_dict);
          res.has_value()) {
        check_user_account_login_status(res->first, is_reauth);
        return std::move(*res);
      }
    }

    // 2. Встроенная проверка пароля по локальной БД.
    if (login_type == pcp::api::LoginType::PASSWORD &&
        config_->auth.password_localdb_enabled) {
      known_login_type = true;
      const auto canonical_user_id = check_local_password(
          qualified_user_id, password.value_or(""), false);
      if (canonical_user_id.has_value()) {
        check_user_account_login_status(*canonical_user_id, is_reauth);
        return {*canonical_user_id, LoginCallback{}};
      }
    }

    if (!known_login_type) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Unknown login type " + login_type);
    }

    throw pcp::api::LoginError(
        pcp::api::HttpStatus::FORBIDDEN,
        kInvalidUsernameOrPassword,
        pcp::api::ErrorCode::FORBIDDEN);
  } catch (const pcp::api::LoginError&) {
    if (ratelimit) {
      (void)failed_attempts_ratelimiter_->can_do_action(rl_user_key);
    }
    throw;
  }
}

pcp::Json AuthHandler::complete_login(
    const std::string& user_id,
    const std::optional<std::string>& device_id,
    const std::optional<std::string>& initial_device_display_name,
    bool should_issue_refresh_token,
    const std::optional<std::string>& auth_provider_type,
    const std::optional<std::string>& auth_provider_id,
    const LoginCallback& login_callback,
    const std::vector<std::pair<std::optional<std::string>, std::string>>&
        request_info) {
  // 1. Проверяем блокировку сервера / лимиты MAU (AuthBlocking).
  if (auth_blocking_) {
    auth_blocking_->check_auth_blocking(user_id);
  }

  // 2. Проверяем статус учётной записи (деактивация, блокировка, одобрение MSC3866).
  check_user_account_login_status(user_id, false);

  // 3. Проверяем вход на спам через SpamCheckerModuleApiCallbacks.
  if (spam_checker_) {
    const auto spam_result = spam_checker_->check_login_for_spam(
        user_id,
        device_id,
        initial_device_display_name,
        request_info,
        auth_provider_id);
    if (pcp::module_api::is_spam(spam_result)) {
      const auto& [err_code, extra_fields] =
          std::get<pcp::module_api::SpamErrorPair>(spam_result);
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::FORBIDDEN,
          "Login rejected as spam",
          err_code,
          extra_fields);
    }
  }

  // 4. Регистрируем устройство и выпускаем access_token (и опционально refresh_token).
  DeviceAuthResult device_res;
  if (hooks_.register_device) {
    device_res = hooks_.register_device(
        user_id,
        device_id,
        initial_device_display_name,
        false,
        should_issue_refresh_token,
        auth_provider_id,
        std::nullopt);
  } else {
    // Автономный путь без внешнего RegistrationHandler: создаём устройство и токены напрямую.
    std::string assigned_device_id =
        (device_id.has_value() && !device_id->empty())
            ? *device_id
            : pcp::util::random_string(10);

    (void)store_->devices->store_device(
        user_id,
        assigned_device_id,
        initial_device_display_name,
        auth_provider_id,
        std::nullopt);

    const std::int64_t now_ms = clock_->time_msec();
    std::optional<std::int64_t> ultimate_session_expiry_ts;
    if (config_->registration.session_lifetime.has_value()) {
      ultimate_session_expiry_ts =
          now_ms + *config_->registration.session_lifetime;
    }

    std::optional<std::int64_t> refresh_token_id;
    std::optional<std::string> refresh_token_str;
    if (should_issue_refresh_token) {
      auto [rt, rt_id] = create_refresh_token_for_user_id(
          user_id, assigned_device_id, ultimate_session_expiry_ts);
      refresh_token_str = std::move(rt);
      refresh_token_id = rt_id;
    }

    const auto access_expiry_ms = compute_access_token_expiry_ms(
        should_issue_refresh_token, ultimate_session_expiry_ts);

    const std::string access_token = create_access_token_for_user_id(
        user_id,
        assigned_device_id,
        access_expiry_ms,
        std::nullopt,
        refresh_token_id);

    device_res.device_id = std::move(assigned_device_id);
    device_res.access_token = access_token;
    device_res.access_token_expiration_ms = access_expiry_ms;
    device_res.refresh_token = std::move(refresh_token_str);
  }

  // 5. Уведомляем AccountValidityHandler о входе пользователя.
  if (hooks_.on_user_login_account_validity) {
    hooks_.on_user_login_account_validity(
        user_id, auth_provider_type, auth_provider_id);
  }

  // 6. Обновляем метрику входов.
  if (hooks_.record_login_metric) {
    hooks_.record_login_metric(
        auth_provider_type.value_or(""), auth_provider_id.value_or(""));
  }

  // 7. Формируем JSON-ответ `/login` согласно спецификации Matrix Client-Server API.
  pcp::Json response = {
      {"user_id", user_id},
      {"access_token", device_res.access_token},
      {"home_server", config_->server.server_name},
      {"device_id", device_res.device_id},
  };

  if (device_res.access_token_expiration_ms.has_value()) {
    const std::int64_t expires_in_ms = std::max<std::int64_t>(
        0, *device_res.access_token_expiration_ms - clock_->time_msec());
    response["expires_in_ms"] = expires_in_ms;
  }
  if (device_res.refresh_token.has_value()) {
    response["refresh_token"] = *device_res.refresh_token;
  }

  // 8. Применяем колбэк провайдера / SSO для добавления extra_attributes.
  if (login_callback) {
    login_callback(response);
  }

  return response;
}

std::optional<std::string> AuthHandler::check_local_password(
    const std::string& user_id,
    const std::string& password,
    bool allow_deactivated) {
  const auto lookup = find_user_id_and_pwd_hash(user_id);
  if (!lookup.has_value()) {
    return std::nullopt;
  }
  const auto& [canonical_user_id, password_hash] = *lookup;
  if (!password_hash.has_value() || password_hash->empty()) {
    return std::nullopt;
  }

  if (!allow_deactivated &&
      store_->registration->get_user_deactivated_status(canonical_user_id)) {
    throw pcp::api::UserDeactivatedError();
  }

  if (!validate_hash(password, *password_hash)) {
    auth_logger()->warningf("Failed password login for user %s",
                            canonical_user_id.c_str());
    return std::nullopt;
  }
  return canonical_user_id;
}

std::optional<AuthCheckResult> AuthHandler::check_password_provider_3pid(
    const std::string& medium,
    const std::string& address,
    const std::string& password) {
  if (!password_auth_provider_) {
    return std::nullopt;
  }
  return password_auth_provider_->check_3pid_auth(medium, address, password);
}

// ============================================================================
// Отзыв токенов доступа
// ============================================================================

void AuthHandler::delete_access_token(const std::string& access_token) {
  const auto token =
      store_->registration->get_user_by_access_token(access_token);
  if (!token.has_value()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::UNAUTHORIZED,
        "Unrecognised access token",
        pcp::api::ErrorCode::UNKNOWN_TOKEN);
  }

  store_->registration->delete_access_token(access_token);

  if (password_auth_provider_) {
    password_auth_provider_->on_logged_out(
        token->user_id, token->device_id, access_token);
  }

  if (pusher_pool_) {
    pusher_pool_->remove_pushers_by_access_tokens(
        token->user_id, std::vector<std::int64_t>{token->token_id});
  }
}

void AuthHandler::delete_access_tokens_for_user(
    const std::string& user_id,
    std::optional<std::int64_t> except_token_id,
    const std::optional<std::string>& device_id) {
  const auto tokens_and_devices =
      store_->registration->user_delete_access_tokens(
          user_id, except_token_id, device_id);

  std::vector<std::int64_t> deleted_token_ids;
  deleted_token_ids.reserve(tokens_and_devices.size());

  for (const auto& [token, token_id, dev_id] : tokens_and_devices) {
    if (password_auth_provider_) {
      password_auth_provider_->on_logged_out(user_id, dev_id, token);
    }
    deleted_token_ids.push_back(token_id);
  }

  if (pusher_pool_ && !deleted_token_ids.empty()) {
    pusher_pool_->remove_pushers_by_access_tokens(user_id, deleted_token_ids);
  }
}

void AuthHandler::delete_access_tokens_for_devices(
    const std::string& user_id, const std::vector<std::string>& device_ids) {
  if (device_ids.empty()) {
    return;
  }

  const auto tokens_and_devices =
      store_->registration->user_delete_access_tokens_for_devices(
          user_id, device_ids);

  if (password_auth_provider_) {
    for (const auto& [token, _, dev_id] : tokens_and_devices) {
      password_auth_provider_->on_logged_out(user_id, dev_id, token);
    }
  }
}

// ============================================================================
// Управление сторонними идентификаторами (3PID)
// ============================================================================

void AuthHandler::add_threepid(const std::string& user_id,
                               const std::string& medium,
                               const std::string& address_in,
                               std::int64_t validated_at) {
  if (medium != "email" && medium != "msisdn") {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "'" + medium + "' is not a valid value for 'medium'",
        pcp::api::ErrorCode::INVALID_PARAM);
  }

  std::string address = address_in;
  if (medium == "email") {
    try {
      address = pcp::util::canonicalise_email(address);
    } catch (const std::invalid_argument& e) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST, e.what());
    }
  }

  store_->registration->user_add_threepid(
      user_id, medium, address, validated_at, clock_->time_msec());

  if (third_party_rules_) {
    third_party_rules_->on_add_user_third_party_identifier(
        user_id, medium, address);
    third_party_rules_->on_threepid_bind(user_id, medium, address);
  }
}

void AuthHandler::delete_local_threepid(const std::string& user_id,
                                        const std::string& medium,
                                        const std::string& address_in) {
  std::string address = address_in;
  if (medium == "email") {
    try {
      address = pcp::util::canonicalise_email(address);
    } catch (const std::invalid_argument& e) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST, e.what());
    }
  }

  store_->registration->user_delete_threepid(user_id, medium, address);

  if (third_party_rules_) {
    third_party_rules_->on_remove_user_third_party_identifier(
        user_id, medium, address);
  }

  if (medium == "email" && pusher_pool_) {
    pusher_pool_->remove_pusher("m.email", address, user_id);
  }
}

std::string AuthHandler::delete_threepid(
    const std::string& user_id,
    const std::string& medium,
    const std::string& address_in,
    const std::optional<std::string>& id_server) {
  std::string address = address_in;
  if (medium == "email") {
    try {
      address = pcp::util::canonicalise_email(address);
    } catch (const std::invalid_argument& e) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST, e.what());
    }
  }

  // Пытаемся отвязать 3PID на серверах идентификации, где он был привязан.
  bool unbind_supported = true;
  std::vector<std::string> id_servers;
  if (id_server.has_value() && !id_server->empty()) {
    id_servers.push_back(*id_server);
  } else {
    id_servers = store_->registration->get_id_servers_user_bound(
        user_id, medium, address);
  }

  for (const auto& server : id_servers) {
    bool server_ok = false;
    if (hooks_.unbind_threepid_on_identity_server) {
      try {
        server_ok = hooks_.unbind_threepid_on_identity_server(
            user_id, medium, address, server);
      } catch (const std::exception& e) {
        auth_logger()->warningf(
            "Failed to unbind threepid (%s, %s) from identity server %s: %s",
            medium.c_str(),
            address.c_str(),
            server.c_str(),
            e.what());
        server_ok = false;
      }
    }
    if (!server_ok) {
      unbind_supported = false;
    } else {
      store_->registration->remove_user_bound_threepid(
          user_id, medium, address, server);
    }
  }

  delete_local_threepid(user_id, medium, address);
  return unbind_supported ? "success" : "no-support";
}

// ============================================================================
// Хеширование и проверка паролей с учётом конфигурации
// ============================================================================

std::string AuthHandler::hash(std::string_view password) const {
  return hash_password(password, PasswordHashAlgorithm::Bcrypt);
}

std::string AuthHandler::hash_password(std::string_view password,
                                       PasswordHashAlgorithm algorithm) const {
  const std::string_view pepper = config_->auth.password_pepper;
  switch (algorithm) {
    case PasswordHashAlgorithm::Bcrypt:
      return hash_password_bcrypt(
          password,
          pepper,
          static_cast<int>(config_->registration.bcrypt_rounds));
    case PasswordHashAlgorithm::Pbkdf2Sha256:
      return hash_password_pbkdf2(password, pepper, 600000, false);
    case PasswordHashAlgorithm::Pbkdf2Sha512:
      return hash_password_pbkdf2(password, pepper, 210000, true);
    case PasswordHashAlgorithm::Scrypt:
      return hash_password_scrypt(password, pepper, 15, 8, 1);
  }
  return hash_password_bcrypt(
      password, pepper, static_cast<int>(config_->registration.bcrypt_rounds));
}

bool AuthHandler::validate_hash(std::string_view password,
                                std::string_view stored_hash) const {
  if (stored_hash.empty()) {
    return false;
  }
  return verify_password_hash(
      password, stored_hash, config_->auth.password_pepper);
}

// ============================================================================
// SSO UIAA и завершение SSO-входа
// ============================================================================

bool AuthHandler::is_allowed_sso_redirect_scheme(
    std::string_view url) noexcept {
  // Строгая проверка схемы RFC 3986 §3.1: ^[a-zA-Z][a-zA-Z0-9+.-]*:
  const std::size_t colon = url.find(':');
  if (colon == std::string_view::npos || colon == 0) {
    return false;
  }
  const unsigned char first = static_cast<unsigned char>(url[0]);
  if (!std::isalpha(first)) {
    return false;
  }
  std::string scheme;
  scheme.reserve(colon);
  for (std::size_t i = 0; i < colon; ++i) {
    const unsigned char ch = static_cast<unsigned char>(url[i]);
    if (!std::isalnum(ch) && ch != '+' && ch != '.' && ch != '-') {
      return false;
    }
    scheme.push_back(static_cast<char>(std::tolower(ch)));
  }

  // Разрешаем http, https, частные схемы с точкой (RFC 8252 §8.4) и legacy "element".
  return scheme == "http" || scheme == "https" ||
         scheme.find('.') != std::string::npos || scheme == "element";
}

std::string AuthHandler::add_query_param_to_url(std::string_view url,
                                                std::string_view key,
                                                std::string_view value) {
  std::string_view base = url;
  std::string_view fragment;
  if (const std::size_t hash_pos = base.find('#');
      hash_pos != std::string_view::npos) {
    fragment = base.substr(hash_pos);
    base = base.substr(0, hash_pos);
  }

  std::string_view before_query = base;
  std::string_view query_part;
  if (const std::size_t q_pos = base.find('?');
      q_pos != std::string_view::npos) {
    query_part = base.substr(q_pos + 1);
    before_query = base.substr(0, q_pos);
  }

  std::vector<std::pair<std::string, std::string>> params;
  if (!query_part.empty()) {
    std::size_t start = 0;
    while (start <= query_part.size()) {
      const std::size_t amp = query_part.find('&', start);
      const std::string_view pair_sv =
          (amp == std::string_view::npos)
              ? query_part.substr(start)
              : query_part.substr(start, amp - start);
      if (!pair_sv.empty()) {
        const std::size_t eq = pair_sv.find('=');
        if (eq == std::string_view::npos) {
          params.emplace_back(pcp::http::url_unquote_plus(pair_sv), "");
        } else {
          params.emplace_back(
              pcp::http::url_unquote_plus(pair_sv.substr(0, eq)),
              pcp::http::url_unquote_plus(pair_sv.substr(eq + 1)));
        }
      }
      if (amp == std::string_view::npos) {
        break;
      }
      start = amp + 1;
    }
  }
  params.emplace_back(std::string(key), std::string(value));

  std::string result(before_query);
  result.push_back('?');
  result.append(pcp::api::url_encode_query(params));
  result.append(fragment);
  return result;
}

void AuthHandler::start_sso_ui_auth(pcp::http::SynapseRequest& request,
                                    const std::string& session_id) {
  pcp::storage::main::UIAuthSessionData session;
  try {
    session = store_->ui_auth->get_ui_auth_session(session_id);
  } catch (const pcp::api::StoreError&) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Unknown session ID: " + session_id);
  }

  const pcp::Json user_id_json = get_session_data(
      session_id,
      std::string(UIAuthSessionDataConstants::REQUEST_USER_ID),
      nullptr);
  if (!user_id_json.is_string() || user_id_json.get<std::string>().empty()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST, "User has no SSO identities");
  }
  const std::string user_id_to_verify = user_id_json.get<std::string>();

  std::vector<SsoIdentityProviderInfo> idps;
  if (hooks_.get_sso_identity_providers_for_user) {
    idps = hooks_.get_sso_identity_providers_for_user(user_id_to_verify);
  } else if (hooks_.get_sso_identity_providers) {
    idps = hooks_.get_sso_identity_providers();
  }

  if (idps.empty()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST, "User has no SSO identities");
  }

  // Поддержка MSC4450: опциональный query-параметр `idp_id`.
  const auto preferred_idp_id = request.get_arg("idp_id");
  const SsoIdentityProviderInfo* chosen_idp = nullptr;
  if (preferred_idp_id.has_value() && !preferred_idp_id->empty()) {
    for (const auto& idp : idps) {
      if (idp.idp_id == *preferred_idp_id) {
        chosen_idp = &idp;
        break;
      }
    }
    if (!chosen_idp) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Unknown preferred Identity Provider: '" + *preferred_idp_id + "'",
          pcp::api::ErrorCode::INVALID_PARAM);
    }
  } else {
    chosen_idp = &idps.front();
    if (idps.size() > 1) {
      auth_logger()->warningf(
          "User %s has previously logged in with multiple SSO IdPs; "
          "arbitrarily picking %s",
          user_id_to_verify.c_str(),
          chosen_idp->idp_id.c_str());
    }
  }

  std::string redirect_url =
      config_->server.public_baseurl + "_matrix/client/v3/login/sso/redirect/" +
      pcp::api::url_quote(chosen_idp->idp_id, "");
  redirect_url = add_query_param_to_url(redirect_url, "session", session_id);

  const pcp::Json ctx = {
      {"description", session.description},
      {"redirect_url", redirect_url},
      {"idp", chosen_idp->to_json()},
  };
  const std::string html =
      config_->sso.sso_auth_confirm_template.render(ctx);
  pcp::http::respond_with_html(request, pcp::api::HttpStatus::OK, html);
}

void AuthHandler::complete_sso_login(
    const std::string& registered_user_id,
    const std::string& auth_provider_id,
    pcp::http::SynapseRequest& request,
    const std::string& client_redirect_url,
    const std::optional<pcp::Json>& extra_attributes,
    bool new_user,
    const std::optional<std::string>& auth_provider_session_id) {
  if (!is_allowed_sso_redirect_scheme(client_redirect_url)) {
    auth_logger()->infof("Invalid client redirect URL %s",
                         client_redirect_url.c_str());
    if (hooks_.render_sso_error) {
      hooks_.render_sso_error(
          request,
          "invalid_redirect_url",
          std::string("Invalid redirectUrl parameter"),
          pcp::api::HttpStatus::BAD_REQUEST);
    } else {
      const std::string html = config_->sso.sso_error_template.render(pcp::Json{
          {"error", "invalid_redirect_url"},
          {"error_description", "Invalid redirectUrl parameter"},
      });
      pcp::http::respond_with_html(
          request, pcp::api::HttpStatus::BAD_REQUEST, html);
    }
    return;
  }

  // Деактивированный пользователь получает HTML-страницу ошибки до выпуска токена.
  if (store_->registration->get_user_deactivated_status(registered_user_id)) {
    pcp::http::respond_with_html(
        request,
        pcp::api::HttpStatus::FORBIDDEN,
        config_->sso.sso_account_deactivated_template);
    return;
  }

  pcp::storage::ProfileInfo user_profile_data;
  if (store_->profile) {
    user_profile_data = store_->profile->get_profileinfo(
        pcp::types::UserID::from_string(registered_user_id));
  }

  const std::string login_token = create_login_token_for_user_id(
      registered_user_id,
      DEFAULT_LOGIN_TOKEN_DURATION_MS,
      auth_provider_id,
      auth_provider_session_id);

  // Сохраняем дополнительные атрибуты SSO по user_id и login_token.
  if (extra_attributes.has_value() && extra_attributes->is_object() &&
      !extra_attributes->empty()) {
    std::lock_guard<std::mutex> lock(sso_attrs_mutex_);
    const std::int64_t now_ms = clock_->time_msec();
    sso_login_extra_attributes_[registered_user_id] =
        AuthSsoExtraAttributes{now_ms, *extra_attributes};
    sso_login_extra_attributes_[login_token] =
        AuthSsoExtraAttributes{now_ms, *extra_attributes};
  }

  const std::string redirect_url =
      add_query_param_to_url(client_redirect_url, "loginToken", login_token);

  // Вызываем хуки AccountValidityHandler после входа.
  if (hooks_.on_user_login_account_validity) {
    hooks_.on_user_login_account_validity(
        registered_user_id,
        std::string(pcp::api::LoginType::SSO),
        auth_provider_id);
  }

  // Если клиентский URL в белом списке — перенаправляем немедленно.
  for (const auto& prefix : config_->sso.sso_client_whitelist) {
    if (!prefix.empty() && client_redirect_url.starts_with(prefix)) {
      pcp::http::respond_with_redirect(
          request, redirect_url, pcp::api::HttpStatus::FOUND);
      return;
    }
  }

  // Иначе отображаем страницу подтверждения перенаправления.
  std::string display_url = client_redirect_url;
  try {
    const auto parsed = pcp::http::parse_uri(client_redirect_url);
    if (parsed.scheme == "https") {
      display_url = parsed.userinfo.empty()
                        ? parsed.netloc
                        : (parsed.userinfo + "@" + parsed.netloc);
    } else {
      std::string reconstructed = parsed.scheme + ":";
      if (!parsed.netloc.empty()) {
        reconstructed += "//";
        if (!parsed.userinfo.empty()) {
          reconstructed += parsed.userinfo + "@";
        }
        reconstructed += parsed.netloc;
      }
      reconstructed += parsed.path;
      display_url = std::move(reconstructed);
    }
  } catch (const std::exception&) {
    // При нестандартной схеме удаляем query и fragment вручную.
    const std::size_t cut = client_redirect_url.find_first_of("?#");
    if (cut != std::string::npos) {
      display_url = client_redirect_url.substr(0, cut);
    }
  }

  pcp::Json profile_json = pcp::Json::object();
  if (user_profile_data.display_name.has_value()) {
    profile_json["display_name"] = *user_profile_data.display_name;
  } else {
    profile_json["display_name"] = nullptr;
  }
  if (user_profile_data.avatar_url.has_value()) {
    profile_json["avatar_url"] = *user_profile_data.avatar_url;
  } else {
    profile_json["avatar_url"] = nullptr;
  }

  const std::string html = config_->sso.sso_redirect_confirm_template.render(
      pcp::Json{
          {"display_url", display_url},
          {"redirect_url", redirect_url},
          {"server_name", config_->server.server_name},
          {"new_user", new_user},
          {"user_id", registered_user_id},
          {"user_profile", std::move(profile_json)},
      });
  pcp::http::respond_with_html(request, pcp::api::HttpStatus::OK, html);
}

void AuthHandler::sso_login_callback(const std::string& login_token,
                                     pcp::Json& login_response) {
  expire_sso_extra_attributes();

  std::optional<pcp::Json> extra;
  {
    std::lock_guard<std::mutex> lock(sso_attrs_mutex_);
    if (!login_token.empty()) {
      if (auto it = sso_login_extra_attributes_.find(login_token);
          it != sso_login_extra_attributes_.end()) {
        extra = it->second.extra_attributes;
        sso_login_extra_attributes_.erase(it);
      }
    }
    if (!extra.has_value() && login_response.is_object() &&
        login_response.contains("user_id") &&
        login_response["user_id"].is_string()) {
      const std::string uid = login_response["user_id"].get<std::string>();
      if (auto it = sso_login_extra_attributes_.find(uid);
          it != sso_login_extra_attributes_.end()) {
        extra = it->second.extra_attributes;
      }
    }
  }

  if (extra.has_value() && extra->is_object() && login_response.is_object()) {
    for (auto it = extra->begin(); it != extra->end(); ++it) {
      login_response[it.key()] = it.value();
    }
  }
}

void AuthHandler::expire_sso_extra_attributes() {
  const std::int64_t expire_before =
      clock_->time_msec() - DEFAULT_LOGIN_TOKEN_DURATION_MS;
  std::lock_guard<std::mutex> lock(sso_attrs_mutex_);
  for (auto it = sso_login_extra_attributes_.begin();
       it != sso_login_extra_attributes_.end();) {
    if (it->second.creation_time_ms < expire_before) {
      auth_logger()->debugf("Expiring SSO extra attributes for key %s",
                            it->first.c_str());
      it = sso_login_extra_attributes_.erase(it);
    } else {
      ++it;
    }
  }
}

}  // namespace pcp::handlers
