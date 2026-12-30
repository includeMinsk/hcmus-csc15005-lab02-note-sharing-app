// crypto/primitives.h - Cac ham mat ma co ban (B1).
// Loi: nem crypto::Error. Khong ghi khoa/mat khau vao log.
#pragma once

#include <string>
#include <string_view>

#include "crypto/types.h"

namespace crypto {

// ---- So ngau nhien an toan (CSPRNG cua he thong/OpenSSL) ----
Bytes random_bytes(std::size_t n);
SecureBytes random_secure(std::size_t n);  // dung de sinh UK, NK (32 byte)

// ---- Bam / so sanh ----
Bytes sha256(ByteView data);                         // 32 byte
bool constant_time_equal(ByteView a, ByteView b);    // khac do dai -> false

// ---- Argon2id (G0 muc 2) ----
struct Argon2Params {
  std::uint32_t memory_kib;
  std::uint32_t iterations;
  std::uint32_t parallelism;
};
// Client: 64 MiB, 3 vong, 1 luong. Server (bam lai auth_key): 19 MiB, 2 vong, 1 luong.
inline constexpr Argon2Params kArgon2Client{64 * 1024, 3, 1};
inline constexpr Argon2Params kArgon2Server{19 * 1024, 2, 1};

// salt >= 16 byte. `secret` (tuy chon) la pepper phia server; client de rong.
// Tra ve out_len byte (mac dinh 32).
SecureBytes argon2id(ByteView password, ByteView salt, const Argon2Params& params,
                     std::size_t out_len = kKeySize, ByteView secret = {});

// ---- HKDF-SHA256 (RFC 5869) ----
// salt co the rong. info chinh la "nhan" (vd "auth", "kek" - xem G0 muc 2).
SecureBytes hkdf_sha256(ByteView ikm, ByteView salt, ByteView info,
                        std::size_t out_len = kKeySize);

// ---- AES-256-GCM mot lan (key 32 byte, nonce 12 byte) ----
// Ket qua ma hoa = ciphertext || tag(16). Giai ma sai tag -> Error(AuthFailed).
Bytes aead_encrypt(ByteView key, ByteView nonce, ByteView aad, ByteView plaintext);
Bytes aead_decrypt(ByteView key, ByteView nonce, ByteView aad, ByteView ciphertext_and_tag);

// ---- seal/open: nonce ngau nhien duoc tu sinh va gan truoc ban ma ----
// Dinh dang: nonce(12) || ciphertext || tag(16). Dung cho ten file, boc khoa.
// Moi lan seal sinh nonce moi -> khong bao gio truyen nonce thu cong cho muc dich nay.
Bytes seal(ByteView key, ByteView aad, ByteView plaintext);
SecureBytes open_secure(ByteView key, ByteView aad, ByteView sealed);  // ket qua nhay cam
Bytes open(ByteView key, ByteView aad, ByteView sealed);               // ket qua thuong (vd ten file)

// ---- X25519 (D1) ----
struct X25519KeyPair {
  Bytes public_key;          // 32 byte
  SecureBytes private_key;   // 32 byte
};
X25519KeyPair x25519_generate();
Bytes x25519_public_from_private(ByteView private_key);
// Bi mat chung 32 byte. Nem InvalidArgument neu khoa cong khai la diem bac thap (ket qua toan 0).
SecureBytes x25519_shared_secret(ByteView my_private_key, ByteView peer_public_key);

// Fingerprint = SHA-256(khoa cong khai THO 32 byte, khong phai chuoi base64url; sai do dai
// -> InvalidArgument), hien thi dang hex 64 ky tu chia nhom 4
// ("ab12 cd34 ..."), de hai nguoi doc so sanh qua kenh ngoai (G0 muc 5).
std::string fingerprint(ByteView public_key);

// ---- Ma hoa van ban: base64url KHONG dem (G0 muc 3) ----
std::string base64url_encode(ByteView data);
Bytes base64url_decode(std::string_view text);  // sai ky tu/dem -> Error(MalformedData)
std::string hex_encode(ByteView data);

}  // namespace crypto
