#pragma once

// Перемещение удалённых медиафайлов между хранилищами
// (перевод synapse/_scripts/move_remote_media_to_new_store.py Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include "pcp/media/media_storage.hpp"

#include <iostream>
#include <istream>
#include <ostream>
#include <string>
#include <string_view>
#include <vector>

namespace pcp::scripts {

// Перемещает один медиафайл и его миниатюры (перевод move_media).
void move_media(const std::string& origin_server,
                const std::string& file_id,
                const pcp::media::MediaFilePaths& src_paths,
                const pcp::media::MediaFilePaths& dest_paths,
                std::ostream& err = std::cerr);

// Создаёт родительский каталог dest_file и перемещает файл/каталог
// (перевод mkdir_and_move).
void mkdir_and_move(const std::string& original_file,
                    const std::string& dest_file,
                    std::ostream& err = std::cerr);

// Обрабатывает поток строк "<origin server>|<file id>" (перевод main).
// Возвращает код выхода процесса.
[[nodiscard]] int move_remote_media_stream(
    const std::string& src_repo,
    const std::string& dest_repo,
    std::istream& in = std::cin,
    std::ostream& err = std::cerr);

// Точка входа скрипта. Возвращает код выхода процесса.
[[nodiscard]] int move_remote_media_to_new_store_main(
    const std::vector<std::string>& argv_options,
    std::istream& in = std::cin,
    std::ostream& out = std::cout,
    std::ostream& err = std::cerr);

[[nodiscard]] int move_remote_media_to_new_store_main(
    int argc, char* const* argv,
    std::istream& in = std::cin,
    std::ostream& out = std::cout,
    std::ostream& err = std::cerr);

}  // namespace pcp::scripts
