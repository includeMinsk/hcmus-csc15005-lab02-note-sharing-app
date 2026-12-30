// e2e_client.h - D2 (client): gui/nhan ghi chu dau-cuoi va kiem tra fingerprint.
// Dung D1 (crypto/e2e.h) de boc/mo NK, B3 (notes_client.h) de doc ghi chu va luu tep,
// API server o docs/D2-api.md. Tai lieu lenh: docs/D2-cli.md.
//
// Server KHONG duoc tin: khoa cong khai no tra ve chi duoc dung sau khi doi chieu
// fingerprint, va moi truong nhan ve deu duoc kiem tra truoc khi dung/in ra.
#pragma once

#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "api_client.h"
#include "crypto/types.h"

namespace client {

// ---- Khoa cong khai va fingerprint ----

struct RecipientKey {
  std::string username;
  crypto::Bytes public_key;  // X25519, 32 byte
  std::string fingerprint;   // tu tinh tai client: "ab12 cd34 ..."
};

// GET /api/users/{username}/public-key. Username sai -> ClientError (chua goi mang).
// Server tra khoa hong hoac cua username khac -> ClientError.
RecipientKey fetch_public_key(const ApiClient& api, const std::string& username);

// Fingerprint da duoc nguoi dung xac nhan, luu theo (server, username) trong mot tep JSON.
// Chi chua du lieu cong khai, nhung quyet dinh khoa nao duoc tin.
class KnownKeys {
 public:
  explicit KnownKeys(std::filesystem::path file) : path_(std::move(file)) {}
  // Canh tep phien: <thu muc phien>/known_keys.json
  static std::filesystem::path default_path();

  // Chua co -> nullopt. Tep hong -> ClientError (khong am tham coi nhu chua biet).
  std::optional<std::string> find(const std::string& server, const std::string& username) const;
  void save(const std::string& server, const std::string& username,
            const std::string& fingerprint) const;

 private:
  std::filesystem::path path_;
};

// Hoi nguoi dung da doi chieu fingerprint qua kenh ngoai chua. true = dong y.
using ConfirmFingerprint = std::function<bool(const RecipientKey&)>;

// Chi tra ve binh thuong khi khoa duoc tin, va luu lai fingerprint cho lan sau:
//   1. expected (--fingerprint) khac rong: phai khop, khong khop -> ClientError.
//   2. Da luu tu truoc: khop thi qua; KHAC -> ClientError, khong hoi (nghi bi trao khoa).
//   3. Lan dau: goi confirm. confirm rong hoac tu choi -> ClientError.
void require_trusted_key(const RecipientKey& key, const std::string& server, const KnownKeys& known,
                         const std::string& expected, const ConfirmFingerprint& confirm);

// ---- Gui / nhan ----

struct InboxMessage {
  std::string id;
  std::string note_id;
  std::string sender;  // do server khai, KHONG duoc xac thuc bang mat ma (G0 v2 muc 3)
  std::string eph_pk;
  std::string wrapped_nk;
  std::string enc_name;
  std::int64_t size_bytes = 0;
  std::int64_t created_at = 0;
};

// Mo NK bang UK, boc lai cho nguoi nhan bang khoa phien moi (D1) roi gui. Tra ve msg_id.
// Nguoi goi phai chay require_trusted_key cho recipient truoc.
std::string send_note(const ApiClient& api, crypto::ByteView uk, const std::string& note_id,
                      const RecipientKey& recipient);

std::vector<InboxMessage> list_inbox(const ApiClient& api);

// Ten tep goc cua mot thu. Goi khong danh cho khoa nay hoac bi sua -> crypto::Error.
std::string message_name(crypto::ByteView private_key, const InboxMessage& msg);

// Tim thu trong hop thu, mo NK, tai blob, giai ma va luu tep (quy tac out/overwrite nhu
// download_file cua B3). Goi khong danh cho minh hoac du lieu bi sua -> ClientError.
std::filesystem::path receive_note(const ApiClient& api, crypto::ByteView private_key,
                                   const std::string& msg_id, std::filesystem::path out,
                                   bool overwrite);

}  // namespace client
