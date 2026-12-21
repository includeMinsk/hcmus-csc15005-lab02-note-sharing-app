// keywrap.cpp - Boc/mo khoa voi AAD rang buoc muc dich va doi tuong.
#include "crypto/keywrap.h"

#include "crypto/primitives.h"
#include "internal.h"

namespace crypto {
namespace {
constexpr std::string_view kAadPrefix = "NoteShare/keywrap/v1";

Bytes make_aad(KeyPurpose p, std::string_view object_id) {
  const std::string_view label = purpose_label(p);
  Bytes aad;
  aad.reserve(kAadPrefix.size() + label.size() + object_id.size() + 2);
  aad.insert(aad.end(), kAadPrefix.begin(), kAadPrefix.end());
  aad.push_back(0x00);
  aad.insert(aad.end(), label.begin(), label.end());
  aad.push_back(0x00);
  aad.insert(aad.end(), object_id.begin(), object_id.end());
  return aad;
}
}  // namespace

std::string_view purpose_label(KeyPurpose p) {
  switch (p) {
    case KeyPurpose::UserKeyByKek: return "uk";
    case KeyPurpose::PrivateKeyByUk: return "x25519";
    case KeyPurpose::NoteKeyByUk: return "nk";
    case KeyPurpose::NoteKeyE2E: return "nk-e2e";
  }
  detail::fail(ErrorCode::InvalidArgument, "unknown key purpose");
}

Bytes wrap_key(ByteView wrapping_key, ByteView key_to_wrap, KeyPurpose purpose,
               std::string_view object_id) {
  if (key_to_wrap.empty()) detail::fail(ErrorCode::InvalidArgument, "nothing to wrap");
  return seal(wrapping_key, make_aad(purpose, object_id), key_to_wrap);
}

SecureBytes unwrap_key(ByteView wrapping_key, ByteView wrapped, KeyPurpose purpose,
                       std::string_view object_id) {
  return open_secure(wrapping_key, make_aad(purpose, object_id), wrapped);
}

}  // namespace crypto
