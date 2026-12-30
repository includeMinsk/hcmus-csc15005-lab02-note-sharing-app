#include "e2e_client.h"

#include <fstream>
#include <sstream>
#include <system_error>

#include "auth_flow.h"
#include "crypto/crypto.h"
#include "notes_client.h"
#include "session_store.h"

namespace client {
namespace fs = std::filesystem;
using json = nlohmann::json;

namespace {

// NK cua mot thu: tinh lai khoa phien tu khoa rieng (D1). D1 tu xoa khoa phien.
crypto::SecureBytes message_note_key(crypto::ByteView private_key, const InboxMessage& m) {
  return crypto::e2e_open_note_key(private_key,
                                   crypto::e2e_from_wire({m.id, m.eph_pk, m.wrapped_nk}));
}

InboxMessage to_message(const json& j) {
  InboxMessage m;
  try {
    m.id = j.at("id").get<std::string>();
    m.note_id = j.at("note_id").get<std::string>();
    m.sender = j.at("sender").get<std::string>();
    m.eph_pk = j.at("eph_pk").get<std::string>();
    m.wrapped_nk = j.at("wrapped_nk").get<std::string>();
    m.enc_name = j.at("name_enc").get<std::string>();
    m.size_bytes = j.at("size").get<std::int64_t>();
    m.created_at = j.at("created_at").get<std::int64_t>();
  } catch (const json::exception&) {
    throw ClientError("Phan hoi hop thu tu server khong dung dinh dang.");
  }
  // Cac truong nay duoc in ra man hinh: chan ky tu dieu khien do server chen vao.
  if (!crypto::is_valid_e2e_msg_id(m.id) || !crypto::is_valid_object_id(m.note_id) ||
      !is_valid_username(m.sender)) {
    throw ClientError("Phan hoi hop thu tu server khong dung dinh dang.");
  }
  return m;
}

}  // namespace

RecipientKey fetch_public_key(const ApiClient& api, const std::string& username) {
  if (!is_valid_username(username)) throw ClientError("Ten nguoi dung khong hop le.");
  const json body = api.get_json("/api/users/" + username + "/public-key");

  RecipientKey key;
  try {
    key.username = body.at("username").get<std::string>();
    key.public_key = crypto::base64url_decode(body.at("public_key").get<std::string>());
  } catch (const json::exception&) {
    throw ClientError("Phan hoi khoa cong khai tu server khong dung dinh dang.");
  } catch (const crypto::Error&) {
    throw ClientError("Khoa cong khai do server tra ve khong hop le.");
  }
  if (key.username != username) throw ClientError("Server tra ve khoa cua nguoi dung khac.");
  if (key.public_key.size() != crypto::kX25519KeySize) {
    throw ClientError("Khoa cong khai do server tra ve khong hop le.");
  }
  key.fingerprint = crypto::fingerprint(key.public_key);
  return key;
}

// ---- KnownKeys ----

namespace {

// { "version": 1, "servers": { "<url>": { "<username>": "<fingerprint>" } } }
json load_known(const fs::path& path) {
  std::error_code ec;
  if (!fs::exists(path, ec) && !ec) {
    return json{{"version", 1}, {"servers", json::object()}};
  }
  std::ifstream in(path, std::ios::binary);
  std::stringstream ss;
  ss << in.rdbuf();
  json j = json::parse(ss.str(), nullptr, /*allow_exceptions=*/false);
  if (!in || !j.is_object() || !j.contains("servers") || !j["servers"].is_object()) {
    throw ClientError("Tep fingerprint da luu bi hong: " + path.u8string() +
                      ". Hay kiem tra hoac xoa tep roi doi chieu lai fingerprint.");
  }
  return j;
}

}  // namespace

fs::path KnownKeys::default_path() {
  return SessionStore::default_path().parent_path() / "known_keys.json";
}

std::optional<std::string> KnownKeys::find(const std::string& server,
                                           const std::string& username) const {
  const json j = load_known(path_);
  const auto s = j["servers"].find(server);
  if (s == j["servers"].end()) return std::nullopt;
  if (s->is_object()) {
    const auto u = s->find(username);
    if (u == s->end()) return std::nullopt;
    if (u->is_string()) return u->get<std::string>();
  }
  throw ClientError("Tep fingerprint da luu bi hong: " + path_.u8string());
}

void KnownKeys::save(const std::string& server, const std::string& username,
                     const std::string& fingerprint) const {
  json j = load_known(path_);
  j["servers"][server][username] = fingerprint;

  std::error_code ec;
  if (!path_.parent_path().empty()) fs::create_directories(path_.parent_path(), ec);
  fs::path tmp = path_;
  tmp += ".tmp";
  {
    std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
    out << j.dump(2);
    out.flush();
    if (!out) throw ClientError("Khong ghi duoc tep fingerprint: " + tmp.u8string());
  }
  fs::rename(tmp, path_, ec);
  if (ec) throw ClientError("Khong luu duoc tep fingerprint: " + ec.message());
}

void require_trusted_key(const RecipientKey& key, const std::string& server, const KnownKeys& known,
                         const std::string& expected, const ConfirmFingerprint& confirm) {
  if (!expected.empty()) {
    if (!crypto::verify_fingerprint(key.public_key, expected)) {
      throw ClientError("CANH BAO: fingerprint KHONG KHOP voi khoa server tra ve cho " +
                        key.username + ". Khoa co the da bi trao. Khong gui.\n  Server tra ve: " +
                        key.fingerprint);
    }
    known.save(server, key.username, key.fingerprint);
    return;
  }

  if (const auto saved = known.find(server, key.username)) {
    if (crypto::verify_fingerprint(key.public_key, *saved)) return;
    throw ClientError("CANH BAO: khoa cong khai cua " + key.username +
                      " DA THAY DOI so voi lan xac nhan truoc. Khoa co the da bi trao. Khong gui.\n"
                      "  Da luu:        " + *saved + "\n  Server tra ve: " + key.fingerprint +
                      "\nHay hoi lai nguoi nhan qua kenh khac, neu dung thi gui kem "
                      "--fingerprint \"<fingerprint moi>\".");
  }

  if (!confirm) {
    throw ClientError("Chua xac nhan fingerprint cua " + key.username +
                      ". Hay doi chieu qua kenh khac roi gui kem --fingerprint \"<fingerprint>\".");
  }
  if (!confirm(key)) throw ClientError("Chua xac nhan fingerprint. Khong gui.");
  known.save(server, key.username, key.fingerprint);
}

// ---- Gui / nhan ----

std::string send_note(const ApiClient& api, crypto::ByteView uk, const std::string& note_id,
                      const RecipientKey& recipient) {
  const NoteInfo note = get_note(api, note_id);
  if (note.id != note_id) throw ClientError("Server tra ve sai ghi chu.");
  const crypto::SecureBytes nk =
      crypto::unwrap_note_key(uk, crypto::base64url_decode(note.wrapped_nk), note_id);

  const crypto::E2eWirePackage wire =
      crypto::e2e_to_wire(crypto::e2e_seal_note_key(nk, recipient.public_key));
  api.post_json("/api/e2e/send", {{"id", wire.msg_id},
                                  {"note_id", note_id},
                                  {"recipient", recipient.username},
                                  {"eph_pk", wire.eph_pk},
                                  {"wrapped_nk", wire.wrapped_nk}});
  return wire.msg_id;
}

std::vector<InboxMessage> list_inbox(const ApiClient& api) {
  const json body = api.get_json("/api/e2e/inbox");
  const auto it = body.find("messages");
  if (it == body.end() || !it->is_array()) {
    throw ClientError("Phan hoi tu server thieu truong: messages");
  }
  std::vector<InboxMessage> out;
  for (const auto& item : *it) out.push_back(to_message(item));
  return out;
}

std::string message_name(crypto::ByteView private_key, const InboxMessage& m) {
  return decrypt_name(message_note_key(private_key, m), m.note_id, m.enc_name);
}

fs::path receive_note(const ApiClient& api, crypto::ByteView private_key, const std::string& msg_id,
                      fs::path out, bool overwrite) {
  if (!crypto::is_valid_e2e_msg_id(msg_id)) throw ClientError("ID thu khong hop le.");
  for (const InboxMessage& m : list_inbox(api)) {
    if (m.id != msg_id) continue;
    try {
      return save_note(
          message_note_key(private_key, m), m.note_id, m.enc_name,
          [&] { return api.request_ok("GET", "/api/e2e/inbox/" + msg_id + "/blob").body; },
          std::move(out), overwrite);
    } catch (const crypto::Error& e) {
      if (e.code() == crypto::ErrorCode::AuthFailed ||
          e.code() == crypto::ErrorCode::MalformedData) {
        throw ClientError("Khong giai ma duoc: thu khong danh cho khoa cua ban, hoac du lieu da bi sua.");
      }
      throw;
    }
  }
  throw ClientError("Khong tim thay thu nay trong hop thu.");
}

}  // namespace client
