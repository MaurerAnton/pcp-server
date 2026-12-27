#include "pcp/scripts/generate_workers_map.hpp"

#include "pcp/api/urls.hpp"
#include "pcp/config/base.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/federation/federation_server.hpp"
#include "pcp/http/server.hpp"
#include "pcp/rest/admin/ops.hpp"
#include "pcp/rest/client/auth_account.hpp"
#include "pcp/rest/client/e2ee_devices.hpp"
#include "pcp/rest/client/profile_push_misc.hpp"
#include "pcp/rest/client/room_extras.hpp"
#include "pcp/rest/client/state_ephemeral.hpp"
#include "pcp/rest/client/sync.hpp"
#include "pcp/rest/key/v2/key_resources.hpp"
#include "pcp/rest/synapse_extra.hpp"
#include "pcp/server.hpp"

#include <fstream>
#include <iostream>
#include <map>
#include <regex>
#include <set>
#include <sstream>
#include <stdexcept>

namespace pcp::scripts {

namespace {

// Регулярное выражение для именованных групп Python `(?P<name>...)`.
const std::regex& group_pattern() {
  static const std::regex re(R"(\(\?P<[^>]+?>(.+?)\))");
  return re;
}

// Обёртка HomeServer для перечисления эндпоинтов с подменённым worker_app
// (перевод MockHomeserver в generate_workers_map.py).
class EnumerationHomeserver final : public pcp::HomeServer {
 public:
  EnumerationHomeserver(std::shared_ptr<pcp::config::HomeServerConfig> config,
                        std::optional<std::string> worker_app)
      : pcp::HomeServer(std::move(config)) {
    // Устанавливаем worker_app в конфигурации для фильтрации воркер-зависимых
    // сервлетов.
    auto cfg = get_config_shared();
    (void)cfg;
    if (mutable_config_ != nullptr) {
      mutable_config_->worker.worker_app = std::move(worker_app);
    }
  }

  void set_mutable_config(
      std::shared_ptr<pcp::config::HomeServerConfig> cfg) {
    mutable_config_ = std::move(cfg);
  }

 private:
  std::shared_ptr<pcp::config::HomeServerConfig> mutable_config_;
};

// Перечисляющий HttpServer: собирает регистрации путей без реальной
// маршрутизации (перевод EnumerationResource).
class EnumerationResource final : public pcp::http::JsonResource {
 public:
  explicit EnumerationResource(bool is_worker) : is_worker_(is_worker) {}

  void register_paths(
      std::string_view method,
      const std::vector<pcp::http::CompiledRoutePattern>& path_patterns,
      pcp::http::ServletCallback /*callback*/,
      std::string servlet_classname,
      bool /*cancellable*/ = false) override {
    if (is_worker_) {
      // В C++-сервлетах нет атрибута WORKERS_DENIED_METHODS; методы,
      // запрещённые на воркерах, отфильтровываются по имени класса/метода.
      static const std::set<std::string> denied_methods = {
          "POST", "PUT", "DELETE"};
      if (denied_methods.contains(std::string(method)) &&
          (servlet_classname.find("Admin") != std::string::npos ||
           servlet_classname.find("Register") != std::string::npos)) {
        return;
      }
    }

    for (const auto& pat : path_patterns) {
      registrations_[EndpointKey{std::string(method), pat.pattern_str}] =
          EndpointDescription{servlet_classname, std::nullopt};
    }
  }

  [[nodiscard]] const EndpointMap& registrations() const noexcept {
    return registrations_;
  }

 private:
  bool is_worker_ = false;
  EndpointMap registrations_;
};

// Регистрирует все клиентские и федеративные сервлеты в перечисляющем ресурсе.
void register_all_for_enumeration(pcp::HomeServer& hs,
                                  EnumerationResource& enumerator) {
  using namespace pcp::rest;

  client::register_auth_account_servlets(hs, enumerator);
  client::register_sync_servlets(hs, enumerator);
  client::register_room_servlets(hs, enumerator);
  client::register_deprecated_room_servlets(hs, enumerator);
  client::register_e2ee_devices_servlets(hs, enumerator);
  client::register_profile_push_misc_servlets(hs, enumerator);
  client::register_e2ee_misc_servlets(hs, enumerator);
  client::register_state_ephemeral_servlets(hs, enumerator);
  client::register_sync_ephemeral_servlets(hs, enumerator);
  admin::register_servlets_for_client_rest_resource(hs, enumerator);
  admin::register_admin_servlets(hs, enumerator);
  register_extra_servlets(hs, enumerator);

  // Федеративные сервлеты (все группы).
  pcp::federation::FederationServletContext ctx;
  ctx.config = &hs.get_config();
  ctx.clock = &hs.get_clock();
  ctx.server_name = hs.get_hostname();
  ctx.federation_server = hs.get_federation_server().get();
  ctx.store = nullptr;
  ctx.room_list_handler = nullptr;
  ctx.room_summary_handler = nullptr;
  ctx.account_handler = nullptr;
  ctx.media_repository = nullptr;

  auto auth = hs.get_federation_authenticator();
  auto& rl = *hs.get_federation_ratelimiter();
  (void)pcp::federation::register_servlets(ctx, enumerator, *auth, rl,
                                           std::nullopt);

  // Ключевой сервер.
  pcp::rest::key::v2::register_servlets(hs, enumerator);
}

}  // namespace

EndpointMap get_registered_paths_for_default(
    std::optional<std::string> worker_app,
    pcp::config::HomeServerConfig& base_config) {
  base_config.worker.worker_app = std::move(worker_app);
  const bool is_worker = base_config.worker.worker_app.has_value();

  // Создаём временный HomeServer с тем же экземпляром конфигурации.
  auto config_ptr = std::shared_ptr<pcp::config::HomeServerConfig>(
      &base_config, [](pcp::config::HomeServerConfig*) {});
  auto hs = std::make_shared<pcp::HomeServer>(config_ptr);
  hs->setup();

  EnumerationResource enumerator(is_worker);
  register_all_for_enumeration(*hs, enumerator);
  return enumerator.registrations();
}

EndpointMap elide_http_methods_if_unconflicting(
    const EndpointMap& registrations,
    const EndpointMap& all_possible_registrations) {
  std::map<std::string, std::set<std::string>> all_methods_by_path;
  for (const auto& [key, desc] : all_possible_registrations) {
    (void)desc;
    all_methods_by_path[key.second].insert(key.first);
  }

  std::map<std::string, std::set<std::string>> reg_methods_by_path;
  for (const auto& [key, desc] : registrations) {
    (void)desc;
    reg_methods_by_path[key.second].insert(key.first);
  }

  EndpointMap output;
  for (const auto& [path, handleable_methods] : reg_methods_by_path) {
    const auto all_it = all_methods_by_path.find(path);
    if (all_it != all_methods_by_path.end() &&
        handleable_methods == all_it->second) {
      const std::string& any_method = *handleable_methods.begin();
      const auto reg_it = registrations.find(EndpointKey{any_method, path});
      if (reg_it != registrations.end()) {
        output[EndpointKey{"*", path}] = reg_it->second;
      }
    } else {
      for (const auto& method : handleable_methods) {
        const auto reg_it = registrations.find(EndpointKey{method, path});
        if (reg_it != registrations.end()) {
          output[EndpointKey{method, path}] = reg_it->second;
        }
      }
    }
  }
  return output;
}

EndpointMap simplify_path_regexes(const EndpointMap& registrations) {
  EndpointMap result;
  for (const auto& [key, desc] : registrations) {
    const std::string simplified =
        std::regex_replace(key.second, group_pattern(), ".*");
    result[EndpointKey{key.first, simplified}] = desc;
  }
  return result;
}

void print_category(std::optional<std::string> category_name,
                    const EndpointMap& elided_worker_paths,
                    std::ostream& out) {
  if (category_name.has_value() && !category_name->empty()) {
    out << "# " << *category_name << "\n";
  } else {
    out << "# (Uncategorised requests)\n";
  }

  const EndpointMap simplified = simplify_path_regexes(elided_worker_paths);

  std::vector<std::string> star_paths;
  for (const auto& [key, desc] : simplified) {
    (void)desc;
    if (key.first == "*") {
      star_paths.push_back(key.second);
    }
  }
  std::sort(star_paths.begin(), star_paths.end());
  for (const auto& ln : star_paths) {
    out << ln << "\n";
  }
  out << "\n";

  std::vector<std::string> method_paths;
  for (const auto& [key, desc] : simplified) {
    (void)desc;
    if (key.first != "*") {
      std::ostringstream oss;
      oss << std::left << std::setw(6) << key.first << " " << key.second;
      method_paths.push_back(oss.str());
    }
  }
  std::sort(method_paths.begin(), method_paths.end());
  for (const auto& ln : method_paths) {
    out << ln << "\n";
  }
  out << "\n";
}

int generate_workers_map_main(const std::vector<std::string>& argv_options,
                              std::ostream& out,
                              std::ostream& err) {
  bool verbose = false;
  std::optional<std::string> config_path;

  for (std::size_t i = 0; i < argv_options.size(); ++i) {
    const std::string& opt = argv_options[i];
    if (opt == "-v") {
      verbose = true;
    } else if (opt == "--config-path") {
      if (i + 1 >= argv_options.size()) {
        err << "argument --config-path: expected one argument\n";
        return 2;
      }
      config_path = argv_options[++i];
    } else if (opt.rfind("--config-path=", 0) == 0) {
      config_path = opt.substr(14);
    } else {
      err << "generate_workers_map: error: unrecognized arguments: " << opt
          << "\n";
      return 2;
    }
  }
  (void)verbose;

  if (!config_path.has_value()) {
    err << "generate_workers_map: error: the following arguments are required: "
           "--config-path\n";
    return 2;
  }

  pcp::config::HomeServerConfig config;
  try {
    const YAML::Node hs_config = pcp::config::read_yaml_file(*config_path);
    config.parse_config_dict(hs_config, "", "");
  } catch (const std::exception& e) {
    err << "Error loading config: " << e.what() << "\n";
    return 1;
  }

  EndpointMap master_paths;
  EndpointMap worker_paths;
  try {
    master_paths = get_registered_paths_for_default(std::nullopt, config);
    worker_paths = get_registered_paths_for_default(
        "synapse.app.generic_worker", config);
  } catch (const std::exception& e) {
    err << "Error enumerating endpoints: " << e.what() << "\n";
    return 1;
  }

  EndpointMap all_paths = master_paths;
  for (const auto& [key, desc] : worker_paths) {
    all_paths[key] = desc;
  }

  const EndpointMap elided_worker_paths =
      elide_http_methods_if_unconflicting(worker_paths, all_paths);

  std::map<std::optional<std::string>, EndpointMap> categories;
  for (const auto& [key, desc] : elided_worker_paths) {
    categories[desc.category][key] = desc;
  }

  for (const auto& [category, contents] : categories) {
    print_category(category, contents, out);
  }
  return 0;
}

int generate_workers_map_main(int argc, char* const* argv,
                              std::ostream& out,
                              std::ostream& err) {
  std::vector<std::string> options;
  for (int i = 1; i < argc; ++i) {
    options.emplace_back(argv[i]);
  }
  return generate_workers_map_main(options, out, err);
}

}  // namespace pcp::scripts
