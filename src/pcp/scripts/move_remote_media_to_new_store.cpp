#include "pcp/scripts/move_remote_media_to_new_store.hpp"

#include "pcp/logging/logger.hpp"

#include <filesystem>
#include <iostream>
#include <stdexcept>

namespace pcp::scripts {

namespace {

std::shared_ptr<pcp::logging::Logger> move_logger() {
  return pcp::logging::get_logger("move_remote_media_to_new_store");
}

}  // namespace

void mkdir_and_move(const std::string& original_file,
                    const std::string& dest_file,
                    std::ostream& /*err*/) {
  const std::filesystem::path dest_path(dest_file);
  const std::filesystem::path dirname = dest_path.parent_path();
  std::error_code ec;
  if (!dirname.empty() && !std::filesystem::exists(dirname, ec)) {
    move_logger()->debug("mkdir " + dirname.string());
    std::filesystem::create_directories(dirname, ec);
    if (ec) {
      throw std::runtime_error("Failed to create directory '" +
                               dirname.string() + "': " + ec.message());
    }
  }
  move_logger()->debug("mv " + original_file + " " + dest_file);
  std::filesystem::rename(original_file, dest_file, ec);
  if (ec) {
    // Fallback: копирование и удаление (аналог shutil.move через границы ФС).
    std::error_code copy_ec;
    std::filesystem::copy(original_file, dest_file,
                          std::filesystem::copy_options::recursive |
                              std::filesystem::copy_options::overwrite_existing,
                          copy_ec);
    if (copy_ec) {
      throw std::runtime_error("Failed to move '" + original_file + "' to '" +
                               dest_file + "': " + ec.message());
    }
    std::filesystem::remove_all(original_file, copy_ec);
  }
}

void move_media(const std::string& origin_server,
                const std::string& file_id,
                const pcp::media::MediaFilePaths& src_paths,
                const pcp::media::MediaFilePaths& dest_paths,
                std::ostream& err) {
  (void)err;
  move_logger()->info(origin_server + "/" + file_id);

  // Проверяем, что оригинал существует.
  const std::string original_file =
      src_paths.remote_media_filepath(origin_server, file_id);
  std::error_code ec;
  if (!std::filesystem::exists(original_file, ec)) {
    move_logger()->warning("Original for " + origin_server + "/" + file_id +
                           " (" + original_file + ") does not exist");
  } else {
    mkdir_and_move(original_file,
                   dest_paths.remote_media_filepath(origin_server, file_id));
  }

  // Теперь ищем миниатюры.
  const std::string original_thumb_dir =
      src_paths.remote_media_thumbnail_dir(origin_server, file_id);
  if (!std::filesystem::exists(original_thumb_dir, ec)) {
    return;
  }
  mkdir_and_move(
      original_thumb_dir,
      dest_paths.remote_media_thumbnail_dir(origin_server, file_id));
}

int move_remote_media_stream(const std::string& src_repo,
                             const std::string& dest_repo,
                             std::istream& in,
                             std::ostream& err) {
  const pcp::media::MediaFilePaths src_paths(src_repo);
  const pcp::media::MediaFilePaths dest_paths(dest_repo);

  std::string line;
  while (std::getline(in, line)) {
    // Аналог line.strip().
    std::size_t start = 0;
    while (start < line.size() &&
           std::isspace(static_cast<unsigned char>(line[start]))) {
      ++start;
    }
    std::size_t end = line.size();
    while (end > start &&
           std::isspace(static_cast<unsigned char>(line[end - 1]))) {
      --end;
    }
    const std::string trimmed = line.substr(start, end - start);
    if (trimmed.empty()) {
      continue;
    }

    // Разбиваем по '|'.
    std::vector<std::string> parts;
    std::size_t pos = 0;
    while (true) {
      const std::size_t bar = trimmed.find('|', pos);
      if (bar == std::string::npos) {
        parts.push_back(trimmed.substr(pos));
        break;
      }
      parts.push_back(trimmed.substr(pos, bar - pos));
      pos = bar + 1;
    }
    if (parts.size() != 2) {
      err << "Unable to parse input line " << trimmed << "\n";
      return 1;
    }

    move_media(parts[0], parts[1], src_paths, dest_paths, err);
  }
  return 0;
}

int move_remote_media_to_new_store_main(
    const std::vector<std::string>& argv_options,
    std::istream& in,
    std::ostream& out,
    std::ostream& err) {
  (void)out;
  bool verbose = false;
  std::vector<std::string> positional;
  for (const auto& opt : argv_options) {
    if (opt == "-v") {
      verbose = true;
    } else if (!opt.empty() && opt[0] == '-' && opt != "-") {
      err << "move_remote_media_to_new_store: error: unrecognized arguments: "
          << opt << "\n";
      return 2;
    } else {
      positional.push_back(opt);
    }
  }
  if (positional.size() != 2) {
    err << "usage: move_remote_media_to_new_store [-h] [-v] src_repo dest_repo\n"
        << "move_remote_media_to_new_store: error: expected src_repo and "
           "dest_repo\n";
    return 2;
  }
  (void)verbose;
  try {
    return move_remote_media_stream(positional[0], positional[1], in, err);
  } catch (const std::exception& e) {
    err << "Error moving media: " << e.what() << "\n";
    return 1;
  }
}

int move_remote_media_to_new_store_main(int argc, char* const* argv,
                                        std::istream& in,
                                        std::ostream& out,
                                        std::ostream& err) {
  std::vector<std::string> options;
  for (int i = 1; i < argc; ++i) {
    options.emplace_back(argv[i]);
  }
  return move_remote_media_to_new_store_main(options, in, out, err);
}

}  // namespace pcp::scripts
