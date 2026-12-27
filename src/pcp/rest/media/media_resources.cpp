// Реализация REST-сервлетов медиа-репозитория Matrix Synapse (/_matrix/media/*
// и аутентифицированных эндпоинтов MSC3916 /_matrix/client/v1/media/*).
// Полный перевод synapse/rest/media/* и synapse/rest/client/media.py (v1.167.1).

#include "pcp/rest/media/media_resources.hpp"

#include "pcp/api/errors.hpp"
#include "pcp/config/base.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/media/media_repository.hpp"
#include "pcp/media/media_storage.hpp"
#include "pcp/media/thumbnailer.hpp"
#include "pcp/server.hpp"
#include "pcp/storage/databases/main/appservice_ips_lock.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/stringutils.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <sstream>
#include <stdexcept>
#include <utility>
#include <variant>

namespace pcp::rest::media {

namespace {

std::shared_ptr<pcp::logging::Logger> media_rest_logger() {
  return pcp::logging::get_logger("synapse.rest.media");
}

// Удаляет ведущие и завершающие пробельные ASCII-символы.
std::string trim_ascii(std::string_view input) {
  std::size_t start = 0;
  while (start < input.size() &&
         std::isspace(static_cast<unsigned char>(input[start]))) {
    ++start;
  }
  std::size_t end = input.size();
  while (end > start &&
         std::isspace(static_cast<unsigned char>(input[end - 1]))) {
    --end;
  }
  return std::string(input.substr(start, end - start));
}

// Извлекает именованный захват пути из request.path_captures.
std::string get_path_capture(const pcp::http::SynapseRequest& request,
                             const std::string& key) {
  const auto it = request.path_captures.find(key);
  if (it == request.path_captures.end()) {
    return "";
  }
  return it->second;
}

// Преобразует AuthRequester в pcp::types::Requester для фиксации в логах запроса.
pcp::types::Requester to_types_requester(const pcp::api::AuthRequester& auth_req) {
  pcp::types::StrCollection scopes(auth_req.scope.begin(), auth_req.scope.end());
  return pcp::types::create_requester(
      auth_req.user_id,
      auth_req.access_token_id,
      auth_req.is_guest,
      scopes,
      auth_req.shadow_banned,
      auth_req.device_id,
      auth_req.app_service_id,
      auth_req.effective_authenticated_entity());
}

// Выполняет аутентификацию клиентского запроса и записывает requester в SynapseRequest.
pcp::api::AuthRequester authenticate_media_request(
    pcp::api::BaseAuth* auth,
    pcp::http::SynapseRequest& request,
    bool allow_guest = false) {
  if (auth == nullptr) {
    throw pcp::api::MissingClientTokenError(
        "Authentication provider is not configured");
  }
  auto auth_http_req = request.to_auth_http_request();
  auto requester = auth->get_user_by_req(auth_http_req, allow_guest);
  if (std::holds_alternative<std::monostate>(request.get_requester())) {
    request.set_requester(to_types_requester(requester));
  }
  return requester;
}

// Проверяет корректность имени удалённого/локального сервера в пути медиа-запроса.
void validate_media_server_name(std::string_view server_name) {
  try {
    (void)pcp::util::parse_and_validate_server_name(server_name);
  } catch (const std::invalid_argument&) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Invalid server name",
        pcp::api::Codes::INVALID_PARAM);
  }
}

// Проверяет, запрещено ли скачивание медиа с указанного сервера.
bool is_server_blocked_for_media_downloads(
    const pcp::config::HomeServerConfig& config,
    std::string_view server_name) {
  const auto& blocked = config.media.prevent_media_downloads_from;
  return std::find(blocked.begin(), blocked.end(), server_name) != blocked.end();
}

// Устанавливает стандартные заголовки безопасности и CORS/CORP для скачивания медиа.
void set_download_security_headers(pcp::http::SynapseRequest& request) {
  pcp::http::set_cors_headers(request);
  pcp::http::set_corp_headers(request);
  request.set_response_header("Content-Security-Policy",
                              std::string(MEDIA_DOWNLOAD_CSP_HEADER));
  request.set_response_header("X-Content-Security-Policy", "sandbox;");
  request.set_response_header("Referrer-Policy", "no-referrer");
}

// Выполняет общую логику скачивания локального или удалённого медиафайла
// (используется DownloadResource и AuthenticatedDownloadResource).
pcp::http::ServletResult handle_download_request(
    pcp::media::MediaRepository& media_repo,
    pcp::http::SynapseRequest& request,
    bool allow_authenticated,
    bool use_federation_endpoint,
    bool bypass_quarantine) {
  const std::string server_name = get_path_capture(request, "server_name");
  const std::string media_id = get_path_capture(request, "media_id");
  std::optional<std::string> file_name;
  if (const std::string raw_name = get_path_capture(request, "file_name");
      !raw_name.empty()) {
    file_name = raw_name;
  }

  validate_media_server_name(server_name);
  set_download_security_headers(request);

  std::int64_t max_timeout_ms = pcp::http::parse_integer_or(
      request, "timeout_ms", pcp::media::DEFAULT_MAX_TIMEOUT_MS);
  max_timeout_ms =
      std::min(max_timeout_ms, pcp::media::MAXIMUM_ALLOWED_MAX_TIMEOUT_MS);

  if (media_repo.is_mine_server_name(server_name)) {
    media_repo.get_local_media(
        request,
        media_id,
        file_name,
        max_timeout_ms,
        allow_authenticated,
        /*federation=*/false,
        bypass_quarantine);
  } else {
    const bool allow_remote =
        pcp::http::parse_boolean_or(request, "allow_remote", true);
    if (!allow_remote) {
      media_rest_logger()->infof(
          "Rejecting request for remote media %s/%s due to allow_remote",
          server_name.c_str(),
          media_id.c_str());
      pcp::media::respond_404(request);
      return std::nullopt;
    }

    if (is_server_blocked_for_media_downloads(media_repo.config(), server_name)) {
      media_rest_logger()->infof(
          "Not downloading media from %s/%s because domain is in prevent_media_downloads_from",
          server_name.c_str(),
          media_id.c_str());
      pcp::media::respond_404(request);
      return std::nullopt;
    }

    media_repo.get_remote_media(
        request,
        server_name,
        media_id,
        file_name,
        max_timeout_ms,
        request.get_client_ip(),
        use_federation_endpoint,
        allow_authenticated,
        bypass_quarantine);
  }

  return std::nullopt;
}

// Выполняет общую логику генерации/отдачи миниатюры
// (используется ThumbnailResource и AuthenticatedThumbnailResource).
pcp::http::ServletResult handle_thumbnail_request(
    pcp::media::MediaRepository& media_repo,
    pcp::http::SynapseRequest& request,
    bool allow_authenticated,
    bool use_federation) {
  const std::string server_name = get_path_capture(request, "server_name");
  const std::string media_id = get_path_capture(request, "media_id");

  validate_media_server_name(server_name);

  pcp::http::set_cors_headers(request);
  pcp::http::set_corp_headers(request);

  const std::int64_t width = pcp::http::parse_integer_required(request, "width");
  const std::int64_t height = pcp::http::parse_integer_required(request, "height");
  const std::string method =
      pcp::http::parse_string_or(request, "method", "scale");
  const bool animated = pcp::http::parse_boolean_or(request, "animated", false);
  const std::string m_type = animated
                                 ? std::string(pcp::media::ANIMATED_THUMBNAIL_TYPE)
                                 : std::string("image/png");

  std::int64_t max_timeout_ms = pcp::http::parse_integer_or(
      request, "timeout_ms", pcp::media::DEFAULT_MAX_TIMEOUT_MS);
  max_timeout_ms =
      std::min(max_timeout_ms, pcp::media::MAXIMUM_ALLOWED_MAX_TIMEOUT_MS);

  if (!media_repo.is_mine_server_name(server_name)) {
    const bool allow_remote =
        pcp::http::parse_boolean_or(request, "allow_remote", true);
    if (!allow_remote) {
      media_rest_logger()->infof(
          "Rejecting request for remote thumbnail %s/%s due to allow_remote",
          server_name.c_str(),
          media_id.c_str());
      pcp::media::respond_404(request);
      return std::nullopt;
    }

    if (is_server_blocked_for_media_downloads(media_repo.config(), server_name)) {
      media_rest_logger()->infof(
          "Not downloading thumbnail from %s/%s because domain is in prevent_media_downloads_from",
          server_name.c_str(),
          media_id.c_str());
      pcp::media::respond_404(request);
      return std::nullopt;
    }
  }

  media_repo.get_thumbnail(
      request,
      server_name,
      media_id,
      width,
      height,
      method,
      m_type,
      max_timeout_ms,
      request.get_client_ip(),
      use_federation,
      allow_authenticated,
      animated);
  return std::nullopt;
}

// Выполняет общую логику предпросмотра URL (PreviewUrlResource и AuthenticatedPreviewUrlResource).
pcp::http::ServletResult handle_preview_url_request(
    pcp::media::MediaRepository& media_repo,
    pcp::api::BaseAuth* auth,
    pcp::http::SynapseRequest& request) {
  const auto requester = authenticate_media_request(auth, request, /*allow_guest=*/false);
  auto* previewer = media_repo.url_previewer();
  if (previewer == nullptr) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        "URL Previews are disabled",
        pcp::api::Codes::FORBIDDEN);
  }

  const std::string url =
      pcp::http::parse_string_required(request, "url", std::nullopt, "utf-8");
  const std::int64_t ts =
      pcp::http::parse_integer_or(request, "ts", media_repo.clock().time_msec());
  const auto user = pcp::types::UserID::from_string(requester.user_id);

  const std::string og_json = previewer->preview(url, user, ts);
  pcp::http::respond_with_json_bytes(
      request, pcp::api::HttpStatus::OK, og_json, /*send_cors=*/true);
  return std::nullopt;
}

// Выполняет общую логику конфигурации медиа-репозитория (MediaConfigResource и
// AuthenticatedMediaConfigResource).
pcp::http::ServletResult handle_media_config_request(
    pcp::media::MediaRepository& media_repo,
    pcp::api::BaseAuth* auth,
    const pcp::Json& default_limits_dict,
    pcp::http::SynapseRequest& request) {
  const auto requester = authenticate_media_request(auth, request, /*allow_guest=*/false);
  std::optional<pcp::Json> user_specific;
  if (const auto callbacks = media_repo.module_callbacks()) {
    user_specific = callbacks->get_media_config_for_user(requester.user_id);
  }
  const pcp::Json& response =
      (user_specific.has_value() && !user_specific->empty())
          ? *user_specific
          : default_limits_dict;
  pcp::http::respond_with_json(
      request, pcp::api::HttpStatus::OK, response, /*send_cors=*/true);
  return std::nullopt;
}

}  // namespace

// ============================================================================
// BaseUploadServlet
// ============================================================================

BaseUploadServlet::BaseUploadServlet(pcp::HomeServer& hs)
    : hs_(&hs),
      media_repo_(hs.get_media_repository()),
      auth_(hs.get_auth()) {}

pcp::api::AuthRequester BaseUploadServlet::authenticate_user(
    pcp::http::SynapseRequest& request,
    bool allow_guest) const {
  return authenticate_media_request(auth_.get(), request, allow_guest);
}

BaseUploadServlet::UploadMetadata BaseUploadServlet::get_file_metadata(
    const pcp::http::SynapseRequest& request,
    const std::string& user_id) const {
  const auto raw_content_length = request.get_header("Content-Length");
  if (!raw_content_length.has_value()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Request must specify a Content-Length");
  }

  std::int64_t content_length = 0;
  const std::string trimmed_cl = trim_ascii(*raw_content_length);
  const auto [ptr, ec] = std::from_chars(
      trimmed_cl.data(), trimmed_cl.data() + trimmed_cl.size(), content_length);
  if (ec != std::errc{} || ptr != trimmed_cl.data() + trimmed_cl.size() ||
      content_length < 0) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Content-Length value is invalid");
  }

  if (content_length > media_repo_->max_upload_size()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::PAYLOAD_TOO_LARGE,
        "Upload request body is too large",
        pcp::api::Codes::TOO_LARGE);
  }

  if (const auto callbacks = media_repo_->module_callbacks();
      callbacks &&
      !callbacks->is_user_allowed_to_upload_media_of_size(user_id, content_length)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::PAYLOAD_TOO_LARGE,
        "Upload request body is too large",
        pcp::api::Codes::TOO_LARGE);
  }

  std::optional<std::string> upload_name;
  const auto raw_filename = pcp::http::parse_bytes(request, "filename");
  if (raw_filename.has_value() && !raw_filename->empty()) {
    std::string candidate(
        reinterpret_cast<const char*>(raw_filename->data()),
        raw_filename->size());
    if (!pcp::util::is_valid_utf8(candidate)) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Invalid UTF-8 filename parameter");
    }
    upload_name = std::move(candidate);
  }

  const std::string media_type =
      request.get_header("Content-Type").value_or("application/octet-stream");

  return UploadMetadata{content_length, std::move(upload_name), media_type};
}

// ============================================================================
// UploadServlet
// ============================================================================

UploadServlet::UploadServlet(pcp::HomeServer& hs) : BaseUploadServlet(hs) {
  PATTERN = {
      pcp::http::CompiledRoutePattern("^/_matrix/media/(r0|v3|v1)/upload$"),
  };
}

pcp::http::ServletResult UploadServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const auto requester = authenticate_user(request, /*allow_guest=*/false);
  const auto user = pcp::types::UserID::from_string(requester.user_id);
  const auto meta = get_file_metadata(request, requester.user_id);

  std::string body_str(
      reinterpret_cast<const char*>(request.body.data()),
      request.body.size());
  std::istringstream content_stream(body_str, std::ios::binary);

  std::string content_uri;
  try {
    content_uri = media_repo_->create_or_update_content(
        meta.media_type,
        meta.upload_name,
        content_stream,
        meta.content_length,
        user);
  } catch (const pcp::media::SpamMediaException&) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST, "Bad content");
  }

  media_rest_logger()->infof("Uploaded content with URI '%s'", content_uri.c_str());
  pcp::http::respond_with_json(
      request,
      pcp::api::HttpStatus::OK,
      pcp::Json{{"content_uri", content_uri}},
      /*send_cors=*/true);
  return std::nullopt;
}

// ============================================================================
// AsyncUploadServlet
// ============================================================================

AsyncUploadServlet::AsyncUploadServlet(pcp::HomeServer& hs)
    : BaseUploadServlet(hs) {
  PATTERN = {
      pcp::http::CompiledRoutePattern(
          "^/_matrix/media/v3/upload/(?P<server_name>[^/]*)/(?P<media_id>[^/]*)$"),
      pcp::http::CompiledRoutePattern(
          "^/_matrix/media/unstable/fi\\.mau\\.msc2246/upload/"
          "(?P<server_name>[^/]*)/(?P<media_id>[^/]*)$"),
  };
}

pcp::http::ServletResult AsyncUploadServlet::on_PUT(
    pcp::http::SynapseRequest& request) {
  const auto requester = authenticate_user(request, /*allow_guest=*/false);
  const auto user = pcp::types::UserID::from_string(requester.user_id);

  const std::string server_name = get_path_capture(request, "server_name");
  const std::string media_id = get_path_capture(request, "media_id");

  if (!media_repo_->is_mine_server_name(server_name)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::NOT_FOUND,
        "Non-local server name specified",
        pcp::api::Codes::NOT_FOUND);
  }

  pcp::storage::main::ScopedLock scoped_lock;
  if (auto lock_store = media_repo_->lock_store()) {
    auto lock = lock_store->try_acquire_lock(
        std::string(UPLOAD_MEDIA_LOCK_NAME), media_id);
    if (!lock) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::CONFLICT,
          "Media ID cannot be overwritten",
          pcp::api::Codes::CANNOT_OVERWRITE_MEDIA);
    }
    scoped_lock = pcp::storage::main::ScopedLock(std::move(lock));
  }

  media_repo_->verify_can_upload(media_id, user);
  const auto meta = get_file_metadata(request, requester.user_id);

  std::string body_str(
      reinterpret_cast<const char*>(request.body.data()),
      request.body.size());
  std::istringstream content_stream(body_str, std::ios::binary);

  try {
    (void)media_repo_->create_or_update_content(
        meta.media_type,
        meta.upload_name,
        content_stream,
        meta.content_length,
        user,
        media_id);
  } catch (const pcp::media::SpamMediaException&) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST, "Bad content");
  }

  media_rest_logger()->infof(
      "Uploaded content for media ID '%s'", media_id.c_str());
  pcp::http::respond_with_json(
      request,
      pcp::api::HttpStatus::OK,
      pcp::Json::object(),
      /*send_cors=*/true);
  return std::nullopt;
}

// ============================================================================
// CreateResource
// ============================================================================

CreateResource::CreateResource(pcp::HomeServer& hs)
    : hs_(&hs),
      media_repo_(hs.get_media_repository()),
      auth_(hs.get_auth()),
      create_media_rate_limiter_(std::make_unique<pcp::api::Ratelimiter>(
          media_repo_->ratelimit_store(),
          hs.get_clock(),
          hs.get_config().ratelimiting.rc_media_create)) {
  PATTERN = {
      pcp::http::CompiledRoutePattern("^/_matrix/media/v1/create$"),
      pcp::http::CompiledRoutePattern(
          "^/_matrix/media/unstable/fi\\.mau\\.msc2246/create$"),
  };
}

pcp::http::ServletResult CreateResource::on_POST(
    pcp::http::SynapseRequest& request) {
  const auto requester =
      authenticate_media_request(auth_.get(), request, /*allow_guest=*/false);
  const auto user = pcp::types::UserID::from_string(requester.user_id);

  const pcp::api::RatelimitRequester rl_req{
      requester.user_id,
      requester.effective_authenticated_entity(),
      requester.app_service_id,
  };
  create_media_rate_limiter_->ratelimit(rl_req);

  bool check_pending_limit = true;
  if (requester.app_service_id.has_value() &&
      media_repo_->ratelimit_store() != nullptr) {
    const auto as = media_repo_->ratelimit_store()->get_app_service_by_id(
        *requester.app_service_id);
    if (as.has_value() && !as->is_rate_limited()) {
      check_pending_limit = false;
    }
  }

  if (check_pending_limit) {
    const auto [reached_limit, first_expiration_ts] =
        media_repo_->reached_pending_media_limit(user);
    if (reached_limit) {
      throw pcp::api::LimitExceededError(
          "max_pending_media_uploads",
          pcp::api::HttpStatus::TOO_MANY_REQUESTS,
          first_expiration_ts - hs_->get_clock().time_msec());
    }
  }

  const auto [content_uri, unused_expires_at] = media_repo_->create_media_id(user);
  media_rest_logger()->infof(
      "Created Media URI '%s' that if unused will expire at %lld",
      content_uri.c_str(),
      static_cast<long long>(unused_expires_at));

  pcp::http::respond_with_json(
      request,
      pcp::api::HttpStatus::OK,
      pcp::Json{
          {"content_uri", content_uri},
          {"unused_expires_at", unused_expires_at},
      },
      /*send_cors=*/true);
  return std::nullopt;
}

// ============================================================================
// DownloadResource и AuthenticatedDownloadResource
// ============================================================================

DownloadResource::DownloadResource(pcp::HomeServer& hs)
    : hs_(&hs), media_repo_(hs.get_media_repository()) {
  PATTERN = {
      pcp::http::CompiledRoutePattern(
          "^/_matrix/media/(r0|v3|v1)/download/(?P<server_name>[^/]*)/"
          "(?P<media_id>[^/]*)(/(?P<file_name>[^/]*))?$"),
  };
}

pcp::http::ServletResult DownloadResource::on_GET(
    pcp::http::SynapseRequest& request) {
  return handle_download_request(
      *media_repo_,
      request,
      /*allow_authenticated=*/false,
      /*use_federation_endpoint=*/false,
      /*bypass_quarantine=*/false);
}

AuthenticatedDownloadResource::AuthenticatedDownloadResource(pcp::HomeServer& hs)
    : hs_(&hs),
      media_repo_(hs.get_media_repository()),
      auth_(hs.get_auth()) {
  PATTERN = {
      pcp::http::CompiledRoutePattern(
          "^/_matrix/client/v1/media/download/(?P<server_name>[^/]*)/"
          "(?P<media_id>[^/]*)(/(?P<file_name>[^/]*))?$"),
  };
}

pcp::http::ServletResult AuthenticatedDownloadResource::on_GET(
    pcp::http::SynapseRequest& request) {
  const auto requester =
      authenticate_media_request(auth_.get(), request, /*allow_guest=*/true);

  const bool bypass_quarantine = pcp::http::parse_boolean_or(
      request, "admin_unsafely_bypass_quarantine", false);
  if (bypass_quarantine && !auth_->is_server_admin(requester)) {
    throw pcp::api::AuthError(
        pcp::api::HttpStatus::FORBIDDEN,
        "You are not a server admin");
  }

  return handle_download_request(
      *media_repo_,
      request,
      /*allow_authenticated=*/true,
      /*use_federation_endpoint=*/true,
      bypass_quarantine);
}

// ============================================================================
// ThumbnailResource и AuthenticatedThumbnailResource
// ============================================================================

ThumbnailResource::ThumbnailResource(pcp::HomeServer& hs)
    : hs_(&hs), media_repo_(hs.get_media_repository()) {
  PATTERN = {
      pcp::http::CompiledRoutePattern(
          "^/_matrix/media/(r0|v3|v1)/thumbnail/(?P<server_name>[^/]*)/"
          "(?P<media_id>[^/]*)$"),
  };
}

pcp::http::ServletResult ThumbnailResource::on_GET(
    pcp::http::SynapseRequest& request) {
  return handle_thumbnail_request(
      *media_repo_,
      request,
      /*allow_authenticated=*/false,
      /*use_federation=*/false);
}

AuthenticatedThumbnailResource::AuthenticatedThumbnailResource(
    pcp::HomeServer& hs)
    : hs_(&hs),
      media_repo_(hs.get_media_repository()),
      auth_(hs.get_auth()) {
  PATTERN = {
      pcp::http::CompiledRoutePattern(
          "^/_matrix/client/v1/media/thumbnail/(?P<server_name>[^/]*)/"
          "(?P<media_id>[^/]*)$"),
  };
}

pcp::http::ServletResult AuthenticatedThumbnailResource::on_GET(
    pcp::http::SynapseRequest& request) {
  (void)authenticate_media_request(auth_.get(), request, /*allow_guest=*/true);

  return handle_thumbnail_request(
      *media_repo_,
      request,
      /*allow_authenticated=*/true,
      /*use_federation=*/true);
}

// ============================================================================
// PreviewUrlResource и AuthenticatedPreviewUrlResource
// ============================================================================

PreviewUrlResource::PreviewUrlResource(pcp::HomeServer& hs)
    : hs_(&hs),
      media_repo_(hs.get_media_repository()),
      auth_(hs.get_auth()) {
  PATTERN = {
      pcp::http::CompiledRoutePattern("^/_matrix/media/(r0|v3|v1)/preview_url$"),
  };
}

pcp::http::ServletResult PreviewUrlResource::on_GET(
    pcp::http::SynapseRequest& request) {
  return handle_preview_url_request(*media_repo_, auth_.get(), request);
}

AuthenticatedPreviewUrlResource::AuthenticatedPreviewUrlResource(
    pcp::HomeServer& hs)
    : hs_(&hs),
      media_repo_(hs.get_media_repository()),
      auth_(hs.get_auth()) {
  PATTERN = {
      pcp::http::CompiledRoutePattern("^/_matrix/client/v1/media/preview_url$"),
  };
}

pcp::http::ServletResult AuthenticatedPreviewUrlResource::on_GET(
    pcp::http::SynapseRequest& request) {
  return handle_preview_url_request(*media_repo_, auth_.get(), request);
}

// ============================================================================
// MediaConfigResource и AuthenticatedMediaConfigResource
// ============================================================================

MediaConfigResource::MediaConfigResource(pcp::HomeServer& hs)
    : hs_(&hs),
      media_repo_(hs.get_media_repository()),
      auth_(hs.get_auth()),
      limits_dict_(pcp::Json{{"m.upload.size", media_repo_->max_upload_size()}}) {
  PATTERN = {
      pcp::http::CompiledRoutePattern("^/_matrix/media/(r0|v3|v1)/config$"),
  };
}

pcp::http::ServletResult MediaConfigResource::on_GET(
    pcp::http::SynapseRequest& request) {
  return handle_media_config_request(
      *media_repo_, auth_.get(), limits_dict_, request);
}

AuthenticatedMediaConfigResource::AuthenticatedMediaConfigResource(
    pcp::HomeServer& hs)
    : hs_(&hs),
      media_repo_(hs.get_media_repository()),
      auth_(hs.get_auth()),
      limits_dict_(pcp::Json{{"m.upload.size", media_repo_->max_upload_size()}}) {
  PATTERN = {
      pcp::http::CompiledRoutePattern("^/_matrix/client/v1/media/config$"),
  };
}

pcp::http::ServletResult AuthenticatedMediaConfigResource::on_GET(
    pcp::http::SynapseRequest& request) {
  return handle_media_config_request(
      *media_repo_, auth_.get(), limits_dict_, request);
}

// ============================================================================
// MediaRepositoryResource
// ============================================================================

MediaRepositoryResource::MediaRepositoryResource(pcp::HomeServer& hs)
    : pcp::http::JsonResource(
          &hs.get_clock(), &hs.get_config(), /*canonical_json=*/false),
      media_repo_(hs.get_media_repository()) {
  if (!hs.get_config().media.can_load_media_repo) {
    throw pcp::config::ConfigError(
        "Synapse is not configured to use a media repo.");
  }
  register_servlets(hs, static_cast<pcp::http::HttpServer&>(*this));
}

// ============================================================================
// Регистрация сервлетов
// ============================================================================

void register_authenticated_media_servlets(
    pcp::HomeServer& hs,
    pcp::http::HttpServer& http_server) {
  if (!hs.get_config().media.enable_authenticated_media) {
    return;
  }
  std::make_shared<AuthenticatedDownloadResource>(hs)->register_servlet(
      http_server);
  std::make_shared<AuthenticatedThumbnailResource>(hs)->register_servlet(
      http_server);
  std::make_shared<AuthenticatedPreviewUrlResource>(hs)->register_servlet(
      http_server);
  std::make_shared<AuthenticatedMediaConfigResource>(hs)->register_servlet(
      http_server);
}

void register_servlets(pcp::HomeServer& hs, pcp::http::HttpServer& http_server) {
  std::make_shared<CreateResource>(hs)->register_servlet(http_server);
  std::make_shared<UploadServlet>(hs)->register_servlet(http_server);
  std::make_shared<AsyncUploadServlet>(hs)->register_servlet(http_server);
  std::make_shared<DownloadResource>(hs)->register_servlet(http_server);
  std::make_shared<ThumbnailResource>(hs)->register_servlet(http_server);
  std::make_shared<PreviewUrlResource>(hs)->register_servlet(http_server);
  std::make_shared<MediaConfigResource>(hs)->register_servlet(http_server);

  register_authenticated_media_servlets(hs, http_server);
}

void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server) {
  register_servlets(hs, static_cast<pcp::http::HttpServer&>(http_server));
}

}  // namespace pcp::rest::media
