// crypto/keywrap.h - Boc/mo khoa (G0 muc 3, "Boc khoa").
// Dinh dang: nonce ngau nhien(12) || ciphertext(32) || tag(16) = 60 byte voi khoa 32 byte.
// AAD = "NoteShare/keywrap/v1" 0x00 nhan_muc_dich 0x00 id_doi_tuong
// => khoa boc cho muc dich/doi tuong nay khong the dem sang muc dich/doi tuong khac.
// B2 (UK, khoa rieng, NK) va D1 (NK trong goi E2E) deu goi qua day de AAD dong nhat.
#pragma once

#include <string_view>

#include "crypto/types.h"

namespace crypto {

enum class KeyPurpose {
  UserKeyByKek,     // "uk"      : KEK boc UK;                     id = user_id
  PrivateKeyByUk,   // "x25519"  : UK boc khoa rieng X25519;       id = user_id
  NoteKeyByUk,      // "nk"      : UK boc NK;                      id = note_id
  NoteKeyE2E        // "nk-e2e"  : khoa phien boc NK trong goi E2E; id = message_id
};

// Nhan chuoi cua muc dich (de dung trong AAD va de test).
std::string_view purpose_label(KeyPurpose p);

Bytes wrap_key(ByteView wrapping_key, ByteView key_to_wrap, KeyPurpose purpose,
               std::string_view object_id);
// Sai khoa/sai muc dich/sai id/bi sua -> Error(AuthFailed).
SecureBytes unwrap_key(ByteView wrapping_key, ByteView wrapped, KeyPurpose purpose,
                       std::string_view object_id);

}  // namespace crypto
