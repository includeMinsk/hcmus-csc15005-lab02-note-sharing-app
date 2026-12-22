// e2e.cpp - D1: X25519 + HKDF-SHA256 tao khoa phien duy nhat, boc NK va huy khoa sau khi dung.
#include "crypto/e2e.h"

#include <string>

#include "crypto/keywrap.h"
#include "crypto/primitives.h"

namespace crypto {
namespace {

[[noreturn]] void fail(ErrorCode code, const std::string& msg) {
  throw Error(code, msg);
}

void require_size(ByteView v, std::size_t n, const char* what) {
  if (v.size() != n) {
    fail(ErrorCode::InvalidArgument,
         std::string(what) + " must be " + std::to_string(n) + " bytes, got " +
             std::to_string(v.size()));
  }
}

void require_valid_msg_id(std::string_view msg_id) {
  if (!is_valid_e2e_msg_id(msg_id)) {
    fail(ErrorCode::InvalidArgument, "invalid E2E msg_id (expected 22-char canonical base64url)");
  }
}

int hex_nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

}  // namespace

std::string new_e2e_msg_id() {
  return base64url_encode(random_bytes(kE2eMsgIdRawSize));
}

bool is_valid_e2e_msg_id(std::string_view msg_id) {
  if (msg_id.size() != kE2eMsgIdLength) return false;
  try {
    const Bytes raw = base64url_decode(msg_id);
    return raw.size() == kE2eMsgIdRawSize && base64url_encode(raw) == msg_id;
  } catch (const Error&) {
    return false;
  }
}

Bytes make_e2e_hkdf_salt(ByteView eph_public_key, ByteView recipient_public_key) {
  require_size(eph_public_key, kX25519KeySize, "ephemeral X25519 public key");
  require_size(recipient_public_key, kX25519KeySize, "recipient X25519 public key");

  Bytes salt;
  salt.reserve(kE2eSaltSize);
  salt.insert(salt.end(), eph_public_key.data(), eph_public_key.data() + eph_public_key.size());
  salt.insert(salt.end(), recipient_public_key.data(),
              recipient_public_key.data() + recipient_public_key.size());
  return salt;
}

SecureBytes derive_e2e_session_key(ByteView my_private_key, ByteView peer_public_key,
                                   ByteView eph_public_key, ByteView recipient_public_key) {
  const Bytes salt = make_e2e_hkdf_salt(eph_public_key, recipient_public_key);
  SecureBytes shared_secret = x25519_shared_secret(my_private_key, peer_public_key);
  SecureBytes session_key = hkdf_sha256(shared_secret, salt, kE2eHkdfInfo, kKeySize);
  shared_secret.wipe();
  return session_key;
}

E2eEnvelope e2e_seal_note_key(ByteView note_key, ByteView recipient_public_key,
                              std::string_view msg_id) {
  require_size(note_key, kKeySize, "note key");
  require_size(recipient_public_key, kX25519KeySize, "recipient X25519 public key");

  std::string actual_msg_id;
  if (msg_id.empty()) {
    actual_msg_id = new_e2e_msg_id();
  } else {
    require_valid_msg_id(msg_id);
    actual_msg_id = std::string(msg_id);
  }

  X25519KeyPair eph = x25519_generate();
  SecureBytes session_key =
      derive_e2e_session_key(eph.private_key, recipient_public_key, eph.public_key,
                             recipient_public_key);
  // Huy ngay khoa rieng tam ngay sau khi tinh xong khoa phien.
  eph.private_key.wipe();

  Bytes wrapped_nk = wrap_key(session_key, note_key, KeyPurpose::NoteKeyE2E, actual_msg_id);
  // Huy ngay khoa phien ngay sau khi boc xong NK.
  session_key.wipe();

  E2eEnvelope env;
  env.msg_id = std::move(actual_msg_id);
  env.eph_pk = std::move(eph.public_key);
  env.wrapped_nk = std::move(wrapped_nk);
  return env;
}

SecureBytes e2e_open_note_key(ByteView recipient_private_key, ByteView eph_public_key,
                              ByteView wrapped_nk, std::string_view msg_id) {
  require_size(recipient_private_key, kX25519KeySize, "recipient X25519 private key");
  require_size(eph_public_key, kX25519KeySize, "ephemeral X25519 public key");
  require_valid_msg_id(msg_id);
  if (wrapped_nk.size() != kE2eWrappedKeySize) {
    fail(ErrorCode::MalformedData,
         "wrapped E2E note key must be " + std::to_string(kE2eWrappedKeySize) + " bytes");
  }

  const Bytes recipient_pk = x25519_public_from_private(recipient_private_key);
  SecureBytes session_key =
      derive_e2e_session_key(recipient_private_key, eph_public_key, eph_public_key, recipient_pk);

  // Neu unwrap_key nem AuthFailed, destructor cua SecureBytes van tu dong wipe session_key.
  SecureBytes note_key = unwrap_key(session_key, wrapped_nk, KeyPurpose::NoteKeyE2E, msg_id);
  session_key.wipe();

  if (note_key.size() != kKeySize) {
    fail(ErrorCode::MalformedData, "unwrapped E2E note key has unexpected size");
  }
  return note_key;
}

SecureBytes e2e_open_note_key(ByteView recipient_private_key, const E2eEnvelope& env) {
  return e2e_open_note_key(recipient_private_key, env.eph_pk, env.wrapped_nk, env.msg_id);
}

E2eWirePackage e2e_to_wire(const E2eEnvelope& env) {
  require_valid_msg_id(env.msg_id);
  require_size(env.eph_pk, kX25519KeySize, "ephemeral X25519 public key");
  require_size(env.wrapped_nk, kE2eWrappedKeySize, "wrapped E2E note key");

  E2eWirePackage wire;
  wire.msg_id = env.msg_id;
  wire.eph_pk = base64url_encode(env.eph_pk);
  wire.wrapped_nk = base64url_encode(env.wrapped_nk);
  return wire;
}

E2eEnvelope e2e_from_wire(const E2eWirePackage& wire) {
  if (!is_valid_e2e_msg_id(wire.msg_id)) {
    fail(ErrorCode::MalformedData, "malformed E2E msg_id in wire package");
  }
  if (wire.eph_pk.size() != kE2ePublicKeyB64Length) {
    fail(ErrorCode::MalformedData, "malformed E2E eph_pk length in wire package");
  }
  if (wire.wrapped_nk.size() != kE2eWrappedKeyB64Length) {
    fail(ErrorCode::MalformedData, "malformed E2E wrapped_nk length in wire package");
  }

  Bytes eph_raw = base64url_decode(wire.eph_pk);
  Bytes wrapped_raw = base64url_decode(wire.wrapped_nk);
  if (eph_raw.size() != kX25519KeySize || base64url_encode(eph_raw) != wire.eph_pk ||
      wrapped_raw.size() != kE2eWrappedKeySize || base64url_encode(wrapped_raw) != wire.wrapped_nk) {
    fail(ErrorCode::MalformedData, "non-canonical base64url in E2E wire package");
  }

  E2eEnvelope env;
  env.msg_id = wire.msg_id;
  env.eph_pk = std::move(eph_raw);
  env.wrapped_nk = std::move(wrapped_raw);
  return env;
}

bool verify_fingerprint(ByteView public_key, std::string_view expected_fingerprint) {
  // Tinh SHA-256 cua public_key (tu kiem tra dung 32 byte, sai -> InvalidArgument).
  require_size(public_key, kX25519KeySize, "fingerprint input (raw X25519 public key)");
  const Bytes actual_digest = sha256(public_key);

  Bytes parsed;
  parsed.reserve(kSha256Size);
  int high_nibble = -1;
  for (char c : expected_fingerprint) {
    if (c == ' ' || c == ':' || c == '-') {
      // Khong cho phep tach giua 1 byte (2 chu so hex).
      if (high_nibble != -1) return false;
      continue;
    }
    const int nib = hex_nibble(c);
    if (nib < 0) return false;
    if (high_nibble == -1) {
      high_nibble = nib;
    } else {
      if (parsed.size() >= kSha256Size) return false;
      parsed.push_back(static_cast<std::uint8_t>((high_nibble << 4) | nib));
      high_nibble = -1;
    }
  }
  if (high_nibble != -1 || parsed.size() != kSha256Size) return false;
  return constant_time_equal(actual_digest, parsed);
}

}  // namespace crypto
