#pragma once

// REST-сервлеты медиа-репозитория Matrix Synapse (/_matrix/media/* и
// аутентифицированные эндпоинты MSC3916 /_matrix/client/v1/media/*).
//
// Полный перевод на C++23 модулей Matrix Synapse v1.167.1:
// - synapse/rest/media/upload_resource.py
// - synapse/rest/media/create_resource.py
// - synapse/rest/media/download_resource.py
// - synapse/rest/media/thumbnail_resource.py
// - synapse/rest/media/preview_url_resource.py
// - synapse/rest/media/config_resource.py
// - synapse/rest/media/media_repository_resource.py
// - synapse/rest/client/media.py (MSC3916 authenticated media)

#include "pcp/pch.hpp"

#include "pcp/api/auth.hpp"
#include "pcp/api/ratelimiting.hpp"
#include "pcp/http/server.hpp"
#include "pcp/http/servlet.hpp"
#include "pcp/http/site.hpp"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace pcp {
class HomeServer;
}  // namespace pcp

namespace pcp::media {
class MediaRepository;
}  // namespace pcp::media

namespace pcp::rest::media {

// ============================================================================
// Константы заголовков безопасности и блокировок медиа
// ============================================================================

// Заголовок Content-Security-Policy для скачивания медиа (synapse/rest/media/download_resource.py).
inline constexpr std::string_view MEDIA_DOWNLOAD_CSP_HEADER =
    "sandbox;"
    " default-src 'none';"
    " script-src 'none';"
    " plugin-types application/pdf;"
    " style-src 'unsafe-inline';"
    " media-src 'self';"
    " object-src 'self';";

// Имя распределённой блокировки для асинхронной загрузки медиа (MSC2246).
inline constexpr std::string_view UPLOAD_MEDIA_LOCK_NAME = "upload_media";

// ============================================================================
// Базовый сервлет загрузки медиа (synapse/rest/media/upload_resource.py)
// ============================================================================

class BaseUploadServlet : public pcp::http::RestServlet {
 public:
  explicit BaseUploadServlet(pcp::HomeServer& hs);

 protected:
  struct UploadMetadata {
    std::int64_t content_length = 0;
    std::optional<std::string> upload_name;
    std::string media_type;
  };

  // Аутентифицирует клиентский запрос и записывает инициатора в SynapseRequest.
  [[nodiscard]] pcp::api::AuthRequester authenticate_user(
      pcp::http::SynapseRequest& request,
      bool allow_guest = false) const;

  // Разбирает и проверяет Content-Length, параметр filename (UTF-8) и Content-Type.
  [[nodiscard]] UploadMetadata get_file_metadata(
      const pcp::http::SynapseRequest& request,
      const std::string& user_id) const;

  pcp::HomeServer* hs_ = nullptr;
  std::shared_ptr<pcp::media::MediaRepository> media_repo_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// ============================================================================
// UploadServlet — POST /_matrix/media/(r0|v3|v1)/upload
// ============================================================================

class UploadServlet final : public BaseUploadServlet {
 public:
  explicit UploadServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "UploadServlet";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;
};

// ============================================================================
// AsyncUploadServlet — PUT /_matrix/media/v3/upload/{serverName}/{mediaId}
// ============================================================================

class AsyncUploadServlet final : public BaseUploadServlet {
 public:
  explicit AsyncUploadServlet(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "AsyncUploadServlet";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"PUT"};
  }

  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;
};

// ============================================================================
// CreateResource — POST /_matrix/media/v1/create (MSC2246)
// ============================================================================

class CreateResource final : public pcp::http::RestServlet {
 public:
  explicit CreateResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "CreateResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer* hs_ = nullptr;
  std::shared_ptr<pcp::media::MediaRepository> media_repo_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::unique_ptr<pcp::api::Ratelimiter> create_media_rate_limiter_;
};

// ============================================================================
// DownloadResource — GET /_matrix/media/(r0|v3|v1)/download/{server}/{mediaId}[/{fileName}]
// ============================================================================

class DownloadResource final : public pcp::http::RestServlet {
 public:
  explicit DownloadResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "DownloadResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer* hs_ = nullptr;
  std::shared_ptr<pcp::media::MediaRepository> media_repo_;
};

// ============================================================================
// AuthenticatedDownloadResource — GET /_matrix/client/v1/media/download/{server}/{mediaId}[/{fileName}]
// ============================================================================

class AuthenticatedDownloadResource final : public pcp::http::RestServlet {
 public:
  explicit AuthenticatedDownloadResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "AuthenticatedDownloadResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer* hs_ = nullptr;
  std::shared_ptr<pcp::media::MediaRepository> media_repo_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// ============================================================================
// ThumbnailResource — GET /_matrix/media/(r0|v3|v1)/thumbnail/{server}/{mediaId}
// ============================================================================

class ThumbnailResource final : public pcp::http::RestServlet {
 public:
  explicit ThumbnailResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "ThumbnailResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer* hs_ = nullptr;
  std::shared_ptr<pcp::media::MediaRepository> media_repo_;
};

// ============================================================================
// AuthenticatedThumbnailResource — GET /_matrix/client/v1/media/thumbnail/{server}/{mediaId}
// ============================================================================

class AuthenticatedThumbnailResource final : public pcp::http::RestServlet {
 public:
  explicit AuthenticatedThumbnailResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "AuthenticatedThumbnailResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer* hs_ = nullptr;
  std::shared_ptr<pcp::media::MediaRepository> media_repo_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// ============================================================================
// PreviewUrlResource — GET /_matrix/media/(r0|v3|v1)/preview_url
// ============================================================================

class PreviewUrlResource final : public pcp::http::RestServlet {
 public:
  explicit PreviewUrlResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "PreviewUrlResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer* hs_ = nullptr;
  std::shared_ptr<pcp::media::MediaRepository> media_repo_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// ============================================================================
// AuthenticatedPreviewUrlResource — GET /_matrix/client/v1/media/preview_url
// ============================================================================

class AuthenticatedPreviewUrlResource final : public pcp::http::RestServlet {
 public:
  explicit AuthenticatedPreviewUrlResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "AuthenticatedPreviewUrlResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer* hs_ = nullptr;
  std::shared_ptr<pcp::media::MediaRepository> media_repo_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
};

// ============================================================================
// MediaConfigResource — GET /_matrix/media/(r0|v3|v1)/config
// ============================================================================

class MediaConfigResource final : public pcp::http::RestServlet {
 public:
  explicit MediaConfigResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "MediaConfigResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer* hs_ = nullptr;
  std::shared_ptr<pcp::media::MediaRepository> media_repo_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  pcp::Json limits_dict_;
};

// ============================================================================
// AuthenticatedMediaConfigResource — GET /_matrix/client/v1/media/config
// ============================================================================

class AuthenticatedMediaConfigResource final : public pcp::http::RestServlet {
 public:
  explicit AuthenticatedMediaConfigResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "AuthenticatedMediaConfigResource";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer* hs_ = nullptr;
  std::shared_ptr<pcp::media::MediaRepository> media_repo_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  pcp::Json limits_dict_;
};

// ============================================================================
// MediaRepositoryResource — корневой ресурс медиа-репозитория
// (перевод synapse/rest/media/media_repository_resource.py)
// ============================================================================

class MediaRepositoryResource final : public pcp::http::JsonResource {
 public:
  explicit MediaRepositoryResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string resource_name() const override {
    return "MediaRepositoryResource";
  }

  [[nodiscard]] std::shared_ptr<pcp::media::MediaRepository>
  media_repository() const noexcept {
    return media_repo_;
  }

 private:
  std::shared_ptr<pcp::media::MediaRepository> media_repo_;
};

// ============================================================================
// Функции регистрации сервлетов медиа-репозитория
// ============================================================================

// Регистрирует только аутентифицированные клиентские медиа-сервлеты (MSC3916:
// /_matrix/client/v1/media/{download,thumbnail,preview_url,config}).
void register_authenticated_media_servlets(pcp::HomeServer& hs,
                                           pcp::http::HttpServer& http_server);

// Регистрирует все медиа-сервлеты (/_matrix/media/* и при включённой опции
// enable_authenticated_media — /_matrix/client/v1/media/*).
void register_servlets(pcp::HomeServer& hs, pcp::http::HttpServer& http_server);
void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server);

}  // namespace pcp::rest::media
