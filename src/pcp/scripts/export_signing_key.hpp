#pragma once

// Экспорт публичных ключей проверки из файла ключей подписи Synapse
// (перевод synapse/_scripts/export_signing_key.py Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include <cstdint>
#include <iostream>
#include <optional>
#include <ostream>
#include <string>
#include <string_view>
#include <vector>

namespace pcp::crypto {
class VerifyKey;
}  // namespace pcp::crypto

namespace pcp::scripts {

// Выводит публичный ключ в простом формате: "<alg>:<version> <base64>".
void format_plain(const pcp::crypto::VerifyKey& public_key,
                  std::ostream& out = std::cout);

// Выводит публичный ключ в формате для секции old_signing_keys:
// '  "<alg>:<version>": { key: "<base64>", expired_ts: <expiry_ts> }'.
void format_for_config(const pcp::crypto::VerifyKey& public_key,
                       std::int64_t expiry_ts,
                       std::ostream& out = std::cout);

// Разобранные аргументы командной строки export_signing_key.
struct ExportSigningKeyArgs {
  std::vector<std::string> key_files;
  bool for_config = false;
  std::int64_t expiry_ts = 0;
};

// Разбирает аргументы командной строки (без argv[0]).
// При ошибке выбрасывает std::invalid_argument.
[[nodiscard]] ExportSigningKeyArgs parse_export_signing_key_args(
    const std::vector<std::string>& argv_options,
    std::int64_t default_expiry_ts);

// Точка входа скрипта. Возвращает код выхода процесса.
[[nodiscard]] int export_signing_key_main(
    const std::vector<std::string>& argv_options,
    std::ostream& out = std::cout,
    std::ostream& err = std::cerr);

[[nodiscard]] int export_signing_key_main(
    int argc, char* const* argv,
    std::ostream& out = std::cout,
    std::ostream& err = std::cerr);

}  // namespace pcp::scripts
