#pragma once

// Внутренние метаданные событий Matrix Synapse (перевод
// rust/src/events/internal_metadata.rs из Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include <cstdint>
#include <memory>
#include <optional>
#include <ostream>
#include <string>
#include <string_view>
#include <vector>

namespace pcp::events {

// Внутренние метаданные события Synapse, не входящие в федеративный JSON PDU.
//
// Часть полей хранится в JSON-столбце `internal_metadata` базы данных (возвращается
// методом `get_dict()`), а поля `outlier`, `stream_ordering`, `received_ts`,
// `instance_name` и `rejected_reason` хранятся в отдельных столбцах БД;
// `redacted_by` выставляется динамически при загрузке события.
//
// Класс потокобезопасен (внутренняя блокировка std::shared_mutex) и поддерживает
// внутреннюю изменяемость через const-методы для совместимости с
// `std::shared_ptr<const EventBase>`, сохраняя при этом value-семантику копирования
// (каждая копия независима от оригинала).
class EventInternalMetadata {
 public:
  EventInternalMetadata();
  explicit EventInternalMetadata(const pcp::Json& internal_metadata_dict);

  EventInternalMetadata(const EventInternalMetadata& other);
  EventInternalMetadata& operator=(const EventInternalMetadata& other);
  EventInternalMetadata(EventInternalMetadata&& other) noexcept;
  EventInternalMetadata& operator=(EventInternalMetadata&& other) noexcept;
  ~EventInternalMetadata();

  // Создаёт из словаря столбца `internal_metadata` БД (аналог Rust EventInternalMetadata::new).
  // Неизвестные ключи игнорируются; поля с некорректным типом логируются и пропускаются.
  [[nodiscard]] static EventInternalMetadata from_dict(const pcp::Json& dict);

  // Полная десериализация из JSON, включая `outlier`, `stream_ordering`, `received_ts`,
  // `instance_name`, `redacted_by`, `rejected_reason` и поля столбца `internal_metadata`.
  [[nodiscard]] static EventInternalMetadata from_json(const pcp::Json& j);

  // Возвращает независимую глубокую копию метаданных.
  [[nodiscard]] EventInternalMetadata deep_copy() const;
  [[nodiscard]] EventInternalMetadata copy() const { return deep_copy(); }

  // Возвращает JSON-словарь для столбца `internal_metadata` БД.
  // Поля отдельных столбцов (`outlier`, `stream_ordering`, `received_ts`,
  // `instance_name`, `redacted_by`, `rejected_reason`) сюда не включаются.
  [[nodiscard]] pcp::Json get_dict() const;

  // Возвращает полный JSON-словарь всех полей метаданных для обратимой сериализации.
  [[nodiscard]] pcp::Json to_json() const;

  // --- Предикаты состояния события (аналоги методов Rust EventInternalMetadata) ---

  // Является ли событие outlier (отсутствует состояние комнаты в этой точке DAG).
  [[nodiscard]] bool is_outlier() const;
  [[nodiscard]] bool outlier() const { return is_outlier(); }

  // Является ли событие out-of-band membership (например, входящий invite по федерации).
  [[nodiscard]] bool is_out_of_band_membership() const;

  // Имя сервера, от имени которого следует разослать событие (например, send_join).
  [[nodiscard]] std::optional<std::string> get_send_on_behalf_of() const;
  [[nodiscard]] std::optional<std::string> send_on_behalf_of() const {
    return get_send_on_behalf_of();
  }

  // Требуется ли повторная проверка прав на редакцию при чтении из БД (комнаты v3+).
  [[nodiscard]] bool need_to_check_redaction() const;

  // Прошло ли событие мягкий отказ (soft-fail): не отдаётся в /sync и не попадает в extremities.
  [[nodiscard]] bool is_soft_failed() const;
  [[nodiscard]] bool soft_failed() const { return is_soft_failed(); }

  // Следует ли проактивно рассылать наше событие клиентам и удалённым серверам
  // (по умолчанию true; false используется для внутренних dummy-событий).
  [[nodiscard]] bool should_proactively_send() const;

  // Помечено ли событие как отредактированное (кэшированный флаг без лишнего запроса в БД).
  [[nodiscard]] bool is_redacted() const;

  // Может ли событие вызывать push-уведомление (!outlier || is_out_of_band_membership()).
  [[nodiscard]] bool is_notifiable() const;

  // Помечено ли событие как спам сервером политик (policy server).
  [[nodiscard]] bool policy_server_spammy() const;
  [[nodiscard]] bool get_policy_server_spammy() const { return policy_server_spammy(); }

  // Помечено ли событие как спам модулем spam checker.
  [[nodiscard]] bool spam_checker_spammy() const;
  [[nodiscard]] bool get_spam_checker_spammy() const { return spam_checker_spammy(); }

  // Требуется ли запись события в таблицу состояния комнаты.
  [[nodiscard]] bool need_to_record_in_state() const;

  // --- Поля отдельных столбцов БД и динамические поля ---

  [[nodiscard]] std::optional<std::int64_t> stream_ordering() const;
  [[nodiscard]] std::optional<std::int64_t> get_stream_ordering() const {
    return stream_ordering();
  }
  // Выбрасывает std::invalid_argument при значении 0 (соответствует Rust NonZeroI64).
  void set_stream_ordering(std::optional<std::int64_t> value) const;

  [[nodiscard]] std::optional<std::int64_t> received_ts() const;
  [[nodiscard]] std::optional<std::int64_t> get_received_ts() const { return received_ts(); }
  void set_received_ts(std::optional<std::int64_t> value) const;

  [[nodiscard]] std::optional<std::string> instance_name() const;
  [[nodiscard]] std::optional<std::string> get_instance_name() const { return instance_name(); }
  void set_instance_name(std::optional<std::string> value) const;

  [[nodiscard]] std::optional<std::string> redacted_by() const;
  [[nodiscard]] std::optional<std::string> get_redacted_by() const { return redacted_by(); }
  void set_redacted_by(std::optional<std::string> value) const;

  [[nodiscard]] std::optional<std::string> rejected_reason() const;
  [[nodiscard]] std::optional<std::string> get_rejected_reason() const {
    return rejected_reason();
  }
  void set_rejected_reason(std::optional<std::string> value) const;

  void set_outlier(bool value) const;

  // --- Опциональные геттеры и сеттеры полей столбца `internal_metadata` ---

  [[nodiscard]] std::optional<bool> get_out_of_band_membership() const;
  void set_out_of_band_membership(bool value) const;
  void clear_out_of_band_membership() const;

  void set_send_on_behalf_of(std::optional<std::string> value) const;

  [[nodiscard]] std::optional<bool> get_recheck_redaction() const;
  void set_recheck_redaction(bool value) const;
  void clear_recheck_redaction() const;

  [[nodiscard]] std::optional<bool> get_soft_failed() const;
  void set_soft_failed(bool value) const;
  void clear_soft_failed() const;

  [[nodiscard]] std::optional<bool> get_proactively_send() const;
  void set_proactively_send(bool value) const;
  void clear_proactively_send() const;

  void set_policy_server_spammy(bool value) const;
  void set_spam_checker_spammy(bool value) const;

  [[nodiscard]] std::optional<bool> get_redacted() const;
  void set_redacted(bool value) const;
  void clear_redacted() const;

  [[nodiscard]] std::optional<std::string> txn_id() const;
  [[nodiscard]] std::optional<std::string> get_txn_id() const { return txn_id(); }
  void set_txn_id(std::optional<std::string> value) const;

  [[nodiscard]] std::optional<std::string> delay_id() const;
  [[nodiscard]] std::optional<std::string> get_delay_id() const { return delay_id(); }
  void set_delay_id(std::optional<std::string> value) const;

  [[nodiscard]] std::optional<std::int64_t> token_id() const;
  [[nodiscard]] std::optional<std::int64_t> get_token_id() const { return token_id(); }
  void set_token_id(std::optional<std::int64_t> value) const;

  [[nodiscard]] std::optional<std::string> device_id() const;
  [[nodiscard]] std::optional<std::string> get_device_id() const { return device_id(); }
  void set_device_id(std::optional<std::string> value) const;

  // MSC4242 State DAGs: вычисленный список auth_event_ids.
  [[nodiscard]] std::optional<std::vector<std::string>> calculated_auth_event_ids() const;
  [[nodiscard]] std::optional<std::vector<std::string>> get_calculated_auth_event_ids() const {
    return calculated_auth_event_ids();
  }
  void set_calculated_auth_event_ids(
      std::optional<std::vector<std::string>> value) const;

  // Внутренний идентификатор редактируемого события (если задан в метаданных).
  [[nodiscard]] std::optional<std::string> redacts() const;
  [[nodiscard]] std::optional<std::string> get_redacts() const { return redacts(); }
  void set_redacts(std::optional<std::string> value) const;

  // Флаг необходимости записи в состояние комнаты.
  [[nodiscard]] std::optional<bool> get_need_to_record_in_state() const;
  void set_need_to_record_in_state(bool value) const;
  void clear_need_to_record_in_state() const;

  [[nodiscard]] std::string repr() const;
  [[nodiscard]] bool operator==(const EventInternalMetadata& other) const;

 private:
  struct Inner;

  [[nodiscard]] Inner& require_inner() const;

  std::unique_ptr<Inner> inner_;
};

std::ostream& operator<<(std::ostream& os, const EventInternalMetadata& metadata);
void to_json(pcp::Json& j, const EventInternalMetadata& metadata);
void from_json(const pcp::Json& j, EventInternalMetadata& metadata);

}  // namespace pcp::events
