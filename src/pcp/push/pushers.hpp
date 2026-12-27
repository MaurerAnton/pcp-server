#pragma once

// Подсистема доставки push-уведомлений Matrix Synapse:
// базовый класс Pusher, HttpPusher (протокол Sygnal Push Gateway v1 с backoff),
// EmailPusher (троттлинг и пакетная отправка дайджестов), Mailer (рендеринг
// HTML/text шаблонов, санитизация HTML и SMTP/STARTTLS/TLS клиент OpenSSL 3),
// PusherFactory и PusherPool
// (перевод synapse/push/__init__.py, synapse/push/pusher.py,
// synapse/push/pusherpool.py, synapse/push/httppusher.py,
// synapse/push/emailpusher.py, synapse/push/mailer.py и
// synapse/handlers/send_email.py Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/config/push_email.hpp"
#include "pcp/config/workers.hpp"
#include "pcp/events/event.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/push/base_rules.hpp"
#include "pcp/push/evaluator.hpp"
#include "pcp/types/state.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/macaroons.hpp"
#include "pcp/util/runtime_helpers.hpp"

#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace pcp::push {

// ============================================================================
// Исключения, конфигурации и структуры push-действий
// (synapse/push/__init__.py и synapse/storage/databases/main/event_push_actions.py)
// ============================================================================

// Ошибка конфигурации или создания pusher (PusherConfigException).
class PusherConfigException : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// Конфигурация одного pusher (перевод PusherConfig из synapse/push/__init__.py).
struct PusherConfig {
  std::optional<std::int64_t> id;
  std::string user_name;

  std::string profile_tag;
  std::string kind;
  std::string app_id;
  std::string app_display_name;
  std::string device_display_name;
  std::string pushkey;
  std::int64_t ts = 0;
  std::optional<std::string> lang;
  std::optional<pcp::Json> data;
  std::int64_t last_stream_ordering = 0;
  std::optional<std::int64_t> last_success;
  std::optional<std::int64_t> failing_since;
  bool enabled = true;
  std::optional<std::string> device_id;
  // Устаревшее поле, сохраняемое ради совместимости с фоновой миграцией device_id.
  std::optional<std::int64_t> access_token;

  // Сериализация сведений о pusher для Client-Server API (GET /pushers).
  [[nodiscard]] pcp::Json as_dict() const;
  [[nodiscard]] pcp::Json to_json() const { return as_dict(); }

  [[nodiscard]] bool operator==(const PusherConfig&) const = default;
};

void to_json(pcp::Json& j, const PusherConfig& cfg);

// Параметры ограничения частоты отправки email-уведомлений для комнаты (ThrottleParams).
struct ThrottleParams {
  std::int64_t last_sent_ts = 0;
  std::int64_t throttle_ms = 0;

  [[nodiscard]] bool operator==(const ThrottleParams&) const = default;
};

// Элемент очереди push-уведомлений для HTTP-шлюза (HttpPushAction).
struct HttpPushAction {
  std::string event_id;
  std::string room_id;
  std::int64_t stream_ordering = 0;
  std::vector<pcp::Json> actions;

  [[nodiscard]] bool operator==(const HttpPushAction&) const = default;
};

// Элемент очереди push-уведомлений для email (EmailPushAction).
struct EmailPushAction : public HttpPushAction {
  std::optional<std::int64_t> received_ts;

  [[nodiscard]] bool operator==(const EmailPushAction&) const = default;
};

// Расширенное push-действие для эндпоинта /notifications (UserPushAction).
struct UserPushAction : public EmailPushAction {
  std::int64_t topological_ordering = 0;
  bool highlight = false;
  std::string profile_tag;

  [[nodiscard]] bool operator==(const UserPushAction&) const = default;
};

// Счётчики уведомлений на (пользователь, комната, ветка) (NotifCounts).
struct NotifCounts {
  std::int64_t notify_count = 0;
  std::int64_t unread_count = 0;
  std::int64_t highlight_count = 0;

  [[nodiscard]] bool operator==(const NotifCounts&) const = default;
};

// Счётчики уведомлений комнаты: основная лента + ветки (RoomNotifCounts).
struct RoomNotifCounts {
  NotifCounts main_timeline;
  std::map<std::string, NotifCounts> threads;

  [[nodiscard]] bool operator==(const RoomNotifCounts&) const = default;
};

// Результат выборки контекстных событий вокруг заданного события (get_events_around).
struct EventsAroundResult {
  std::vector<pcp::events::EventPtr> events_before;
  std::vector<pcp::events::EventPtr> events_after;
};

// ============================================================================
// Абстрактные интерфейсы хранилища, HTTP-клиента и фонового исполнителя
// ============================================================================

// Объединённый интерфейс хранилища для HttpPusher, EmailPusher, Mailer и PusherPool.
class PusherStore : public PushToolsStore {
 public:
  ~PusherStore() override = default;

  [[nodiscard]] virtual std::int64_t get_room_max_stream_ordering() = 0;

  [[nodiscard]] virtual std::vector<HttpPushAction>
  get_unread_push_actions_for_user_in_range_for_http(
      std::string_view user_id,
      std::int64_t min_stream_ordering,
      std::int64_t max_stream_ordering) = 0;

  [[nodiscard]] virtual std::vector<EmailPushAction>
  get_unread_push_actions_for_user_in_range_for_email(
      std::string_view user_id,
      std::int64_t min_stream_ordering,
      std::int64_t max_stream_ordering) = 0;

  // Возвращает true, если pusher всё ещё существует в БД, иначе false (был удалён).
  [[nodiscard]] virtual bool update_pusher_last_stream_ordering_and_success(
      std::string_view app_id,
      std::string_view pushkey,
      std::string_view user_id,
      std::int64_t last_stream_ordering,
      std::int64_t last_success_ms) = 0;

  virtual void update_pusher_last_stream_ordering(
      std::string_view app_id,
      std::string_view pushkey,
      std::string_view user_id,
      std::int64_t last_stream_ordering) = 0;

  virtual void update_pusher_failing_since(
      std::string_view app_id,
      std::string_view pushkey,
      std::string_view user_id,
      std::optional<std::int64_t> failing_since) = 0;

  [[nodiscard]] virtual std::map<std::string, ThrottleParams>
  get_throttle_params_by_room(std::int64_t pusher_id) = 0;

  virtual void set_throttle_params(
      std::int64_t pusher_id,
      std::string_view room_id,
      const ThrottleParams& params) = 0;

  [[nodiscard]] virtual std::optional<std::int64_t>
  get_time_of_last_push_action_before(std::int64_t stream_ordering) = 0;

  [[nodiscard]] virtual std::optional<std::string> get_user_id_by_threepid(
      std::string_view medium, std::string_view address) = 0;

  virtual void add_pusher(const PusherConfig& config) = 0;

  [[nodiscard]] virtual std::vector<PusherConfig>
  get_pushers_by_app_id_and_pushkey(
      std::string_view app_id, std::string_view pushkey) = 0;

  [[nodiscard]] virtual std::vector<PusherConfig> get_pushers_by_user_id(
      std::string_view user_id) = 0;

  [[nodiscard]] virtual std::vector<PusherConfig> get_enabled_pushers() = 0;

  [[nodiscard]] virtual std::vector<std::string> get_push_action_users_in_range(
      std::int64_t min_stream_ordering, std::int64_t max_stream_ordering) = 0;

  [[nodiscard]] virtual bool get_if_maybe_push_in_range_for_user(
      std::string_view user_id, std::int64_t min_stream_ordering) = 0;

  virtual void delete_pusher_by_app_id_pushkey_user_id(
      std::string_view app_id,
      std::string_view pushkey,
      std::string_view user_id) = 0;

  virtual void delete_all_pushers_for_user(std::string_view user_id) = 0;

  // Методы, используемые Mailer для формирования email-дайджестов.
  [[nodiscard]] virtual std::optional<std::string> get_profile_displayname(
      const pcp::types::UserID& user_id) = 0;

  [[nodiscard]] virtual pcp::types::StateMap<std::string> get_current_state_ids(
      std::string_view room_id) = 0;

  [[nodiscard]] virtual pcp::types::StateMap<pcp::events::EventPtr>
  get_state_for_event(
      std::string_view event_id,
      const pcp::types::StateFilter& state_filter) = 0;

  [[nodiscard]] virtual EventsAroundResult get_events_around(
      std::string_view room_id,
      std::string_view event_id,
      std::size_t before_limit,
      std::size_t after_limit) = 0;

  [[nodiscard]] virtual std::vector<pcp::events::EventPtr>
  filter_events_for_client(
      std::string_view user_id,
      const std::vector<pcp::events::EventPtr>& events) = 0;

  // Проверка истечения срока действия учётной записи (account_validity).
  [[nodiscard]] virtual bool is_user_expired(std::string_view /*user_id*/) {
    return false;
  }
};

// Интерфейс HTTP-клиента для отправки JSON-запросов на Push Gateway (Sygnal).
class PushHttpClient {
 public:
  virtual ~PushHttpClient() = default;

  // Отправляет HTTP(S) POST с JSON-телом и возвращает разобранный JSON-ответ.
  // Выбрасывает pcp::api::HttpResponseException при статусе != 2xx либо std::runtime_error
  // при сетевой ошибке / блокировке IP.
  [[nodiscard]] virtual pcp::Json post_json_get_json(
      const std::string& url, const pcp::Json& body) = 0;
};

// Продакшен-реализация HTTP/HTTPS-клиента push-шлюза на POSIX-сокетах и OpenSSL 3 TLS
// с проверкой ip_range_blocklist / ip_range_allowlist.
class BlocklistedHttpPushClient final : public PushHttpClient {
 public:
  BlocklistedHttpPushClient(
      pcp::util::IpSet ip_blocklist = pcp::util::IpSet::default_private_networks(),
      pcp::util::IpSet ip_allowlist = {},
      int timeout_sec = 30,
      bool use_insecure_ssl_for_testing = false,
      std::string user_agent = "PCP-Server/1.167.1");

  [[nodiscard]] pcp::Json post_json_get_json(
      const std::string& url, const pcp::Json& body) override;

 private:
  pcp::util::IpSet ip_blocklist_;
  pcp::util::IpSet ip_allowlist_;
  int timeout_sec_ = 30;
  bool use_insecure_ssl_for_testing_ = false;
  std::string user_agent_;
  pcp::util::GaiResolver resolver_;
};

// Колбэк запуска фоновой задачи (по умолчанию оборачивается в run_as_background_process).
using BackgroundTaskRunner =
    std::function<void(const std::string& desc, std::function<void()> task)>;

// Колбэк удаления отклонённого pushkey (связывает HttpPusher с PusherPool).
using RemovePusherCallback = std::function<void(
    const std::string& app_id,
    const std::string& pushkey,
    const std::string& user_id)>;

// ============================================================================
// SMTP-клиент OpenSSL 3 и SendEmailHandler (перевод synapse/handlers/send_email.py)
// ============================================================================

struct SmtpConfig {
  std::string host = "localhost";
  int port = 25;
  std::optional<std::string> username;
  std::optional<std::string> password;
  bool require_auth = false;
  bool require_tls = false;
  bool enable_tls = true;
  bool force_tls = false;
  std::optional<std::string> tlsname;
  int timeout_sec = 30;
  bool use_insecure_ssl_for_testing = false;
  std::string ehlo_domain = "localhost";
};

// Реальный ESMTP-клиент (EHLO/HELO, STARTTLS, Implicit TLS, AUTH PLAIN/LOGIN, DATA dot-stuffing).
class SmtpClient {
 public:
  static void sendmail(
      const SmtpConfig& config,
      std::string_view from_addr,
      std::string_view to_addr,
      std::string_view msg_bytes);
};

// Тип функции отправки сырого RFC 5322 сообщения (подменяется в модульных тестах).
using SendMailFunc = std::function<void(
    const SmtpConfig& config,
    std::string_view from_addr,
    std::string_view to_addr,
    std::string_view msg_bytes)>;

// Формирователь и отправитель MIME multipart/alternative писем (synapse/handlers/send_email.py).
class SendEmailHandler {
 public:
  explicit SendEmailHandler(
      const pcp::config::EmailConfig& email_config,
      std::string server_name = "localhost",
      SendMailFunc sendmail_fn = {});

  explicit SendEmailHandler(
      const pcp::config::HomeServerConfig& config,
      SendMailFunc sendmail_fn = {});

  // Формирует RFC 5322 MIME-сообщение (text/plain + text/html) и отправляет его через SMTP.
  // Выбрасывает std::runtime_error("Invalid 'to' address") при невалидном получателе.
  void send_email(
      const std::string& email_address,
      const std::string& subject,
      const std::string& app_name,
      const std::string& html,
      const std::string& text,
      const std::map<std::string, std::string>& additional_headers = {});

  // Формирует готовые байты RFC 5322 MIME multipart/alternative письма (удобно для тестов).
  [[nodiscard]] std::string build_mime_message(
      const std::string& from_header,
      const std::string& to_header,
      const std::string& subject,
      const std::string& html,
      const std::string& text,
      const std::map<std::string, std::string>& additional_headers = {}) const;

  void set_sendmail_func(SendMailFunc fn) { sendmail_ = std::move(fn); }

 private:
  std::string from_template_;
  SmtpConfig smtp_config_;
  std::string server_name_;
  SendMailFunc sendmail_;
};

// ============================================================================
// Санитизация HTML, вспомогательные функции и Mailer (перевод synapse/push/mailer.py)
// ============================================================================

inline constexpr std::size_t MAILER_CONTEXT_BEFORE = 1;
inline constexpr std::size_t MAILER_CONTEXT_AFTER = 1;

// Разрешённые HTML-теги и атрибуты в email-уведомлениях (ALLOWED_TAGS / ALLOWED_ATTRS).
[[nodiscard]] const std::unordered_set<std::string>& mailer_allowed_tags();
[[nodiscard]] const std::unordered_map<std::string, std::unordered_set<std::string>>&
mailer_allowed_attrs();

// Счётчик отправленных писем Prometheus (`synapse_emails_sent_total`).
[[nodiscard]] pcp::metrics::Counter& emails_sent_counter();

// Очищает произвольный HTML до разрешённого набора тегов/атрибутов и оборачивает
// голые URL в ссылки (перевод safe_markup из synapse/push/mailer.py).
[[nodiscard]] std::string safe_markup(std::string_view raw_html);

// Экранирует все HTML-теги и оборачивает голые URL в ссылки (перевод safe_text).
[[nodiscard]] std::string safe_text(std::string_view raw_text);

// Подстановка именованных параметров Python-формата `%(key)s` и экранированного `%%`.
[[nodiscard]] std::string format_percent_template(
    std::string_view fmt,
    const std::map<std::string, std::string>& vars);

// Удаляет дубликаты из последовательности с сохранением порядка первого появления.
template <typename T>
[[nodiscard]] std::vector<T> deduped_ordered_list(const std::vector<T>& items) {
  std::vector<T> ret;
  ret.reserve(items.size());
  std::unordered_set<T> seen;
  for (const auto& item : items) {
    if (seen.insert(item).second) {
      ret.push_back(item);
    }
  }
  return ret;
}

// Сумма кодовых точек Unicode строки (аналог string_ordinal_total из mailer.py).
[[nodiscard]] std::int64_t string_ordinal_total(std::string_view s) noexcept;

// Конфигурация Mailer.
struct MailerConfig {
  std::string server_name;
  std::string public_baseurl;
  std::optional<std::string> email_riot_base_url;
  pcp::config::EmailSubjectConfig email_subjects;

  [[nodiscard]] static MailerConfig from_homeserver_config(
      const pcp::config::HomeServerConfig& config);
};

// Построитель и отправитель писем уведомлений, регистрации, сброса пароля и 3PID.
class Mailer {
 public:
  Mailer(
      MailerConfig config,
      std::string app_name,
      std::optional<pcp::config::LoadedTemplate> template_html,
      std::optional<pcp::config::LoadedTemplate> template_text,
      std::shared_ptr<PusherStore> store,
      std::shared_ptr<SendEmailHandler> send_email_handler,
      std::shared_ptr<pcp::util::MacaroonGenerator> macaroon_gen = nullptr);

  Mailer(
      const pcp::config::HomeServerConfig& config,
      std::string app_name,
      std::optional<pcp::config::LoadedTemplate> template_html,
      std::optional<pcp::config::LoadedTemplate> template_text,
      std::shared_ptr<PusherStore> store,
      std::shared_ptr<SendEmailHandler> send_email_handler,
      std::shared_ptr<pcp::util::MacaroonGenerator> macaroon_gen = nullptr);

  void send_password_reset_mail(
      const std::string& email_address,
      const std::string& token,
      const std::string& client_secret,
      const std::string& sid);

  void send_registration_mail(
      const std::string& email_address,
      const std::string& token,
      const std::string& client_secret,
      const std::string& sid);

  void send_already_in_use_mail(const std::string& email_address);

  void send_add_threepid_mail(
      const std::string& email_address,
      const std::string& token,
      const std::string& client_secret,
      const std::string& sid);

  void send_notification_mail(
      const std::string& app_id,
      const std::string& user_id,
      const std::string& email_address,
      const std::vector<EmailPushAction>& push_actions,
      EmailReason reason);

  void send_email(
      const std::string& email_address,
      const std::string& subject,
      const TemplateVars& extra_template_vars,
      const std::optional<std::string>& unsubscribe_link = std::nullopt);

  [[nodiscard]] const std::string& app_name() const noexcept { return app_name_; }

  // Доступно для прямого тестирования генерации ссылок и заголовков.
  [[nodiscard]] std::string make_room_link(std::string_view room_id) const;
  [[nodiscard]] std::string make_notif_link(const EmailPushAction& notif) const;
  [[nodiscard]] std::string make_unsubscribe_link(
      const std::string& user_id,
      const std::string& app_id,
      const std::string& email_address) const;

 private:
  [[nodiscard]] RoomVars get_room_vars(
      const std::string& room_id,
      const std::string& user_id,
      const std::vector<EmailPushAction>& notifs,
      const std::map<std::string, pcp::events::EventPtr>& notif_events,
      const pcp::types::StateMap<std::string>& room_state_ids);

  [[nodiscard]] std::optional<std::string> get_room_avatar(
      const pcp::types::StateMap<std::string>& room_state_ids);

  [[nodiscard]] NotifVars get_notif_vars(
      const EmailPushAction& notif,
      const std::string& user_id,
      const pcp::events::EventPtr& notif_event,
      const pcp::types::StateMap<std::string>& room_state_ids);

  [[nodiscard]] std::optional<MessageVars> get_message_vars(
      const EmailPushAction& notif,
      const pcp::events::EventBase& event,
      const pcp::types::StateMap<std::string>& room_state_ids);

  static void add_text_message_vars(
      MessageVars& messagevars, const pcp::events::EventBase& event);
  static void add_image_message_vars(
      MessageVars& messagevars, const pcp::events::EventBase& event);

  [[nodiscard]] std::string make_summary_text_single_room(
      const std::string& room_id,
      const std::vector<EmailPushAction>& notifs,
      const pcp::types::StateMap<std::string>& room_state_ids,
      const std::map<std::string, pcp::events::EventPtr>& notif_events,
      const std::string& user_id);

  [[nodiscard]] std::string make_summary_text(
      const std::map<std::string, std::vector<EmailPushAction>>& notifs_by_room,
      const std::map<std::string, pcp::types::StateMap<std::string>>& state_by_room,
      const std::map<std::string, pcp::events::EventPtr>& notif_events,
      const EmailReason& reason);

  [[nodiscard]] std::string make_summary_text_from_member_events(
      const std::string& room_id,
      const std::vector<EmailPushAction>& notifs,
      const pcp::types::StateMap<std::string>& room_state_ids,
      const std::map<std::string, pcp::events::EventPtr>& notif_events);

  [[nodiscard]] std::string render_html(const pcp::Json& context) const;
  [[nodiscard]] std::string render_text(const pcp::Json& context) const;

  MailerConfig config_;
  std::string app_name_;
  std::optional<pcp::config::LoadedTemplate> template_html_;
  std::optional<pcp::config::LoadedTemplate> template_text_;
  std::shared_ptr<PusherStore> store_;
  std::shared_ptr<SendEmailHandler> send_email_handler_;
  std::shared_ptr<pcp::util::MacaroonGenerator> macaroon_gen_;
};

// ============================================================================
// Базовый класс Pusher (перевод synapse/push/__init__.py)
// ============================================================================

class Pusher : public std::enable_shared_from_this<Pusher> {
 public:
  Pusher(
      std::shared_ptr<PusherStore> store,
      pcp::util::Clock& clock,
      const PusherConfig& pusher_config);
  virtual ~Pusher() = default;

  Pusher(const Pusher&) = delete;
  Pusher& operator=(const Pusher&) = delete;

  // Уведомляет pusher о новом токене потока комнаты (игнорирует vector clock).
  void on_new_notifications(const pcp::types::RoomStreamToken& max_token);

  virtual void on_new_receipts() = 0;
  virtual void on_started(bool have_notifs) = 0;
  virtual void on_stop() = 0;

  // Имя типа pusher для метки `kind` в Prometheus (`"HttpPusher"`, `"EmailPusher"`).
  [[nodiscard]] virtual std::string_view pusher_kind_name() const noexcept = 0;

  [[nodiscard]] std::optional<std::int64_t> pusher_id() const noexcept {
    return pusher_id_;
  }
  [[nodiscard]] const std::string& user_id() const noexcept { return user_id_; }
  [[nodiscard]] const std::string& app_id() const noexcept { return app_id_; }
  [[nodiscard]] const std::string& pushkey() const noexcept { return pushkey_; }
  [[nodiscard]] std::int64_t last_stream_ordering() const noexcept {
    return last_stream_ordering_.load(std::memory_order_acquire);
  }
  [[nodiscard]] std::int64_t max_stream_ordering() const noexcept {
    return max_stream_ordering_.load(std::memory_order_acquire);
  }

 protected:
  virtual void start_processing() = 0;

  std::shared_ptr<PusherStore> store_;
  pcp::util::Clock* clock_ = nullptr;

  std::optional<std::int64_t> pusher_id_;
  std::string user_id_;
  std::string app_id_;
  std::string pushkey_;

  std::atomic<std::int64_t> last_stream_ordering_{0};
  std::atomic<std::int64_t> max_stream_ordering_{0};
};

// ============================================================================
// HttpPusher (перевод synapse/push/httppusher.py)
// ============================================================================

// Счётчики Prometheus для HttpPusher.
[[nodiscard]] pcp::metrics::Counter& http_push_processed_counter();
[[nodiscard]] pcp::metrics::Counter& http_push_failed_counter();
[[nodiscard]] pcp::metrics::Counter& http_badges_processed_counter();
[[nodiscard]] pcp::metrics::Counter& http_badges_failed_counter();

// Преобразует список push-действий в словарь tweaks для Push Gateway
// (отсутствующее `value` трактуется как `true`, согласно спецификации Matrix).
[[nodiscard]] pcp::Json tweaks_for_actions(const std::vector<pcp::Json>& actions);

// Параметры HttpPusher из конфигурации сервера.
struct HttpPusherOptions {
  std::string server_name;
  bool push_include_content = true;
  bool push_group_unread_count_by_room = true;
  std::optional<std::int64_t> push_jitter_delay_ms;
  bool msc4076_enabled = false;

  [[nodiscard]] static HttpPusherOptions from_homeserver_config(
      const pcp::config::HomeServerConfig& config);
};

// Pusher доставки уведомлений по протоколу Matrix Push Gateway v1 (Sygnal)
// с экспоненциальным backoff (1s..3600s), отказом после 24ч и удалением rejected pushkey.
class HttpPusher final : public Pusher {
 public:
  static constexpr std::int64_t INITIAL_BACKOFF_SEC = 1;
  static constexpr std::int64_t MAX_BACKOFF_SEC = 60 * 60;
  static constexpr std::int64_t GIVE_UP_AFTER_MS = 24LL * 60 * 60 * 1000;

  HttpPusher(
      HttpPusherOptions options,
      const PusherConfig& pusher_config,
      std::shared_ptr<PusherStore> store,
      pcp::util::Clock& clock,
      std::shared_ptr<PushHttpClient> http_client,
      RemovePusherCallback remove_pusher_cb = {},
      BackgroundTaskRunner bg_runner = {});

  ~HttpPusher() override;

  void on_started(bool should_check_for_notifs) override;
  void on_new_receipts() override;
  void on_stop() override;
  void on_timer();

  [[nodiscard]] std::string_view pusher_kind_name() const noexcept override {
    return "HttpPusher";
  }

  // Отправляет JSON-уведомление на Push Gateway; возвращает std::nullopt при ошибке сети/HTTP
  // либо список отклонённых pushkeys (пустой вектор при полном успехе).
  [[nodiscard]] std::optional<std::vector<std::string>> dispatch_push(
      pcp::Json content,
      const pcp::Json& tweaks = pcp::Json::object(),
      const pcp::Json& default_payload = pcp::Json::object());

  // Формирует payload из события (обычный или `event_id_only`) и отправляет на Push Gateway.
  [[nodiscard]] std::optional<std::vector<std::string>> dispatch_push_event(
      const pcp::events::EventBase& event,
      pcp::Json tweaks,
      std::int64_t badge);

  // Непосредственно запускает цикл обработки (удобно для синхронного тестирования).
  void process();

  [[nodiscard]] const std::string& url() const noexcept { return url_; }
  [[nodiscard]] const std::string& name() const noexcept { return name_; }
  [[nodiscard]] bool disable_badge_count() const noexcept {
    return disable_badge_count_;
  }
  [[nodiscard]] std::int64_t backoff_delay() const noexcept;
  [[nodiscard]] std::optional<std::int64_t> failing_since() const noexcept;

 protected:
  void start_processing() override;

 private:
  void update_badge();
  void send_badge(std::int64_t badge);
  void unsafe_process();
  [[nodiscard]] bool process_one(const HttpPushAction& push_action);

  HttpPusherOptions options_;
  std::string app_display_name_;
  std::string device_display_name_;
  std::optional<std::string> device_id_;
  std::int64_t pushkey_ts_ = 0;
  pcp::Json data_ = pcp::Json::object();
  pcp::Json data_minus_url_ = pcp::Json::object();
  std::string url_;
  std::string name_;
  bool disable_badge_count_ = false;

  std::shared_ptr<PushHttpClient> http_client_;
  RemovePusherCallback remove_pusher_cb_;
  BackgroundTaskRunner bg_runner_;

  mutable std::mutex state_mutex_;
  std::int64_t backoff_delay_ = INITIAL_BACKOFF_SEC;
  std::optional<std::int64_t> failing_since_;
  std::shared_ptr<pcp::util::DelayedCall> timed_call_;
  bool is_processing_ = false;
  std::optional<std::int64_t> badge_count_last_call_;
};

// ============================================================================
// EmailPusher (перевод synapse/push/emailpusher.py)
// ============================================================================

inline constexpr std::int64_t THROTTLE_MAX_MS = 24LL * 60 * 60 * 1000;
inline constexpr std::int64_t THROTTLE_MULTIPLIER = 144;
inline constexpr std::int64_t THROTTLE_RESET_AFTER_MS = 12LL * 60 * 60 * 1000;
inline constexpr bool INCLUDE_ALL_UNREAD_NOTIFS = false;

// Pusher пакетной отправки email-уведомлений с задержкой и покамнатным троттлингом.
class EmailPusher final : public Pusher {
 public:
  EmailPusher(
      std::string server_name,
      std::int64_t delay_before_mail_ms,
      const PusherConfig& pusher_config,
      std::shared_ptr<PusherStore> store,
      pcp::util::Clock& clock,
      std::shared_ptr<Mailer> mailer,
      BackgroundTaskRunner bg_runner = {});

  ~EmailPusher() override;

  void on_started(bool should_check_for_notifs) override;
  void on_stop() override;
  void on_new_receipts() override;
  void on_timer();

  [[nodiscard]] std::string_view pusher_kind_name() const noexcept override {
    return "EmailPusher";
  }

  // Тестовые методы приостановки/возобновления обработки (_pause_processing / _resume_processing).
  void pause_processing();
  void resume_processing();

  void process();

  [[nodiscard]] double seconds_until(std::int64_t ts_msec) const;
  [[nodiscard]] std::int64_t get_room_throttle_ms(std::string_view room_id) const;
  [[nodiscard]] std::int64_t get_room_last_sent_ts(std::string_view room_id) const;
  [[nodiscard]] std::int64_t room_ready_to_notify_at(std::string_view room_id) const;

  [[nodiscard]] const std::string& email() const noexcept { return email_; }

 protected:
  void start_processing() override;

 private:
  void unsafe_process();
  void save_last_stream_ordering_and_success(std::int64_t last_stream_ordering);
  void sent_notif_update_throttle(
      const std::string& room_id, const EmailPushAction& notified_push_action);
  void send_notification(
      const std::vector<EmailPushAction>& push_actions, EmailReason reason);

  std::string server_name_;
  std::int64_t delay_before_mail_ms_ =
      pcp::config::EmailConfig::kDefaultNotifDelayBeforeMailMs;
  std::string email_;
  std::shared_ptr<Mailer> mailer_;
  BackgroundTaskRunner bg_runner_;

  mutable std::mutex state_mutex_;
  std::map<std::string, ThrottleParams> throttle_params_;
  bool inited_ = false;
  bool is_processing_ = false;
  std::shared_ptr<pcp::util::DelayedCall> timed_call_;
};

// ============================================================================
// PusherFactory и PusherPool (перевод pusher.py и pusherpool.py)
// ============================================================================

// Метрика числа активных pushers (`synapse_pushers`).
[[nodiscard]] pcp::metrics::Gauge& synapse_pushers_gauge();

// Фабрика создания HttpPusher и EmailPusher по PusherConfig (synapse/push/pusher.py).
class PusherFactory {
 public:
  using CustomPusherCreator =
      std::function<std::shared_ptr<Pusher>(const PusherConfig&)>;

  PusherFactory(
      const pcp::config::HomeServerConfig& config,
      std::shared_ptr<PusherStore> store,
      pcp::util::Clock& clock,
      std::shared_ptr<PushHttpClient> http_client = nullptr,
      std::shared_ptr<SendEmailHandler> send_email_handler = nullptr,
      std::shared_ptr<pcp::util::MacaroonGenerator> macaroon_gen = nullptr,
      RemovePusherCallback remove_pusher_cb = {},
      BackgroundTaskRunner bg_runner = {});

  [[nodiscard]] std::shared_ptr<Pusher> create_pusher(
      const PusherConfig& pusher_config);

  void register_pusher_type(std::string kind, CustomPusherCreator creator);
  void set_remove_pusher_callback(RemovePusherCallback cb);

  [[nodiscard]] std::string app_name_from_pusherdict(
      const PusherConfig& pusher_config) const;

 private:
  std::shared_ptr<EmailPusher> create_email_pusher(
      const PusherConfig& pusher_config);

  HttpPusherOptions http_options_;
  MailerConfig mailer_config_;
  bool email_enable_notifs_ = false;
  std::string default_email_app_name_;
  std::int64_t notif_delay_before_mail_ms_ =
      pcp::config::EmailConfig::kDefaultNotifDelayBeforeMailMs;
  std::optional<pcp::config::LoadedTemplate> notif_template_html_;
  std::optional<pcp::config::LoadedTemplate> notif_template_text_;

  std::shared_ptr<PusherStore> store_;
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<PushHttpClient> http_client_;
  std::shared_ptr<SendEmailHandler> send_email_handler_;
  std::shared_ptr<pcp::util::MacaroonGenerator> macaroon_gen_;
  RemovePusherCallback remove_pusher_cb_;
  BackgroundTaskRunner bg_runner_;

  mutable std::mutex mutex_;
  std::map<std::string, CustomPusherCreator> pusher_types_;
  std::map<std::string, std::shared_ptr<Mailer>> mailers_;
};

// Колбэки репликации для удаления pushers с воркера через главный процесс.
struct PusherPoolReplicationClients {
  std::function<void(
      const std::string& app_id,
      const std::string& pushkey,
      const std::string& user_id)>
      remove_pusher;
  std::function<void(const std::string& user_id)> delete_all_pushers_for_user;
};

// Пул управления жизненным циклом всех активных pushers пользователей (synapse/push/pusherpool.py).
class PusherPool {
 public:
  PusherPool(
      const pcp::config::HomeServerConfig& config,
      std::shared_ptr<PusherStore> store,
      pcp::util::Clock& clock,
      std::shared_ptr<PushHttpClient> http_client = nullptr,
      std::shared_ptr<SendEmailHandler> send_email_handler = nullptr,
      std::shared_ptr<pcp::util::MacaroonGenerator> macaroon_gen = nullptr,
      PusherPoolReplicationClients replication_clients = {},
      BackgroundTaskRunner bg_runner = {});

  ~PusherPool();

  PusherPool(const PusherPool&) = delete;
  PusherPool& operator=(const PusherPool&) = delete;

  // Запускает все включённые pushers данного шарда в фоновом процессе.
  void start();

  // Создаёт или обновляет pusher в БД и запускает/останавливает его в пуле.
  // Для kind == "email" проверяет владение 3PID (THREEPID_NOT_FOUND при несоответствии).
  std::shared_ptr<Pusher> add_or_update_pusher(
      const std::string& user_id,
      const std::string& kind,
      const std::string& app_id,
      const std::string& app_display_name,
      const std::string& device_display_name,
      const std::string& pushkey,
      const std::optional<std::string>& lang,
      const pcp::Json& data,
      const std::string& profile_tag = "",
      bool enabled = true,
      std::optional<std::string> device_id = std::nullopt);

  void remove_pushers_by_app_id_and_pushkey_not_user(
      const std::string& app_id,
      const std::string& pushkey,
      const std::string& not_user_id);

  void remove_pushers_by_access_tokens(
      const std::string& user_id,
      const std::vector<std::int64_t>& access_tokens);

  void remove_pushers_by_devices(
      const std::string& user_id,
      const pcp::types::StrCollection& devices);

  void on_new_notifications(const pcp::types::RoomStreamToken& max_token);
  void on_new_receipts(const pcp::types::StrCollection& users_affected);

  std::shared_ptr<Pusher> process_pusher_change_by_id(
      const std::string& app_id,
      const std::string& pushkey,
      const std::string& user_id);

  void remove_pusher(
      const std::string& app_id,
      const std::string& pushkey,
      const std::string& user_id);

  void delete_all_pushers_for_user(const std::string& user_id);

  void maybe_stop_pusher(
      const std::string& app_id,
      const std::string& pushkey,
      const std::string& user_id);

  // Останавливает все активные pushers (вызывается при завершении работы сервера).
  void stop_all();

  [[nodiscard]] PusherFactory& pusher_factory() noexcept { return *pusher_factory_; }
  [[nodiscard]] std::size_t active_pusher_count() const;

 private:
  void start_pushers();
  std::shared_ptr<Pusher> start_pusher(const PusherConfig& pusher_config);
  void on_new_notifications_bg(const pcp::types::RoomStreamToken& max_token);
  [[nodiscard]] std::optional<PusherConfig>
  get_pusher_config_for_user_by_app_id_and_pushkey(
      const std::string& user_id,
      const std::string& app_id,
      const std::string& pushkey);

  std::string server_name_;
  std::string instance_name_;
  pcp::config::ShardedWorkerHandlingConfig pusher_shard_config_;
  bool should_start_pushers_ = true;

  std::shared_ptr<PusherStore> store_;
  pcp::util::Clock* clock_ = nullptr;
  std::unique_ptr<PusherFactory> pusher_factory_;
  PusherPoolReplicationClients replication_clients_;
  BackgroundTaskRunner bg_runner_;

  std::atomic<std::int64_t> last_room_stream_id_seen_{0};

  mutable std::mutex pushers_mutex_;
  // user_id -> ("app_id:pushkey" -> Pusher)
  std::map<std::string, std::map<std::string, std::shared_ptr<Pusher>>> pushers_;
};

}  // namespace pcp::push
