// crypto/e2e.h - D1: Ma hoa dau-cuoi (Ephemeral-Static X25519 + HKDF-SHA256 + KeyWrap).
// Theo G0-thiet-ke.md muc 5 va G0-chot-quyet-dinh-v2.md muc 1, 2, 3:
//
//   Nguoi gui:
//     1. Sinh cap khoa X25519 tam thoi (eph_sk, eph_pk) cho RIENG lan chia se nay.
//     2. Tinh bi mat chung: ss = X25519(eph_sk, recipient_pk).
//     3. Dan xuat khoa phien:
//          salt = eph_pk(32) || recipient_pk(32)
//          info = "NoteShare/e2e/v1" (16 byte ASCII, khong co '\0')
//          session_key = HKDF-SHA256(ikm = ss, salt, info, 32)
//     4. Boc khoa ghi chu NK:
//          wrapped_nk = wrap_key(session_key, nk, KeyPurpose::NoteKeyE2E, msg_id)
//        (60 byte = nonce(12) || ciphertext(32) || tag(16), AAD rang buoc "nk-e2e" va msg_id).
//     5. Xoa ngay eph_sk, ss, session_key bang SecureBytes::wipe().
//
//   Nguoi nhan:
//     1. Tinh lai ss = X25519(recipient_sk, eph_pk) va session_key qua HKDF cung salt, info.
//     2. Mo boc wrapped_nk voi msg_id -> thu duoc NK (32 byte).
//     3. Xoa ngay ss, session_key bang SecureBytes::wipe().
//
// PHAM VI BAO VE & GIOI HAN DA BIET (G0-chot-quyet-dinh-v2.md muc 3):
//   - Moi goi E2E dung mot cap khoa tam moi -> moi lan chia se co khoa phien duy nhat.
//   - msg_id nam trong AAD cua wrap_key -> khong the dem wrapped_nk sang tin nhan khac.
//   - Server trao note_id thi NK khong giai ma duoc blob cua ghi chu kia (GCM AuthFailed).
//   - Khoa tam khong gan voi danh tinh nguoi gui (chua co chu ky so), nen server doc hai co
//     the sua sender_id; hai ben can doi chieu fingerprint(recipient_pk) qua kenh ngoai de
//     chong server danh trao khoa cong khai nguoi nhan (MITM).
#pragma once

#include <cstddef>
#include <string>
#include <string_view>

#include "crypto/types.h"

namespace crypto {

// ---- Hang so giao thuc E2E (G0-chot-quyet-dinh-v2.md muc 1, 2, 3) ----
inline constexpr std::string_view kE2eHkdfInfo = "NoteShare/e2e/v1";
inline constexpr std::size_t kE2eSaltSize = 2 * kX25519KeySize;  // 64 byte: eph_pk || recipient_pk
inline constexpr std::size_t kE2eWrappedKeySize =
    kAesGcmNonceSize + kKeySize + kAesGcmTagSize;               // 60 byte
inline constexpr std::size_t kE2eMsgIdRawSize = 16;             // 16 byte CSPRNG
inline constexpr std::size_t kE2eMsgIdLength = 22;              // base64url khong dem
inline constexpr std::size_t kE2ePublicKeyB64Length = 43;       // 32 byte -> 43 ky tu base64url
inline constexpr std::size_t kE2eWrappedKeyB64Length = 80;      // 60 byte -> 80 ky tu base64url

// ---- ID tin nhan E2E (msg_id do client sinh truoc khi boc NK) ----
std::string new_e2e_msg_id();
bool is_valid_e2e_msg_id(std::string_view msg_id);

// ---- Tao salt va dan xuat khoa phien E2E ----
// salt = eph_public_key(32) || recipient_public_key(32). Sai kich thuoc -> InvalidArgument.
Bytes make_e2e_hkdf_salt(ByteView eph_public_key, ByteView recipient_public_key);

// Tinh bi mat chung X25519 roi dan xuat khoa phien 32 byte qua HKDF-SHA256.
// Bi mat chung trung gian duoc xoa ngay (wipe) truoc khi ham tra ve.
// Khoa sai kich thuoc hoac diem bac thap (ket qua toan 0) -> Error(InvalidArgument).
SecureBytes derive_e2e_session_key(ByteView my_private_key, ByteView peer_public_key,
                                   ByteView eph_public_key, ByteView recipient_public_key);

// ---- Goi E2E dang nhi phan ----
struct E2eEnvelope {
  std::string msg_id;  // 22 ky tu base64url (nam trong AAD cua wrapped_nk)
  Bytes eph_pk;        // 32 byte khoa cong khai X25519 tam thoi
  Bytes wrapped_nk;    // 60 byte: nonce(12) || ciphertext(32) || tag(16)
};

// Phia gui: sinh cap khoa X25519 tam, dan xuat khoa phien, boc note_key (32 byte),
// roi xoa ngay khoa rieng tam, bi mat chung va khoa phien khoi RAM.
// Neu msg_id de rong, ham tu sinh msg_id moi bang new_e2e_msg_id().
// Sai kich thuoc khoa / msg_id sai dinh dang / diem bac thap -> Error(InvalidArgument).
E2eEnvelope e2e_seal_note_key(ByteView note_key, ByteView recipient_public_key,
                              std::string_view msg_id = {});

// Phia nhan: tinh lai khoa phien tu recipient_private_key va eph_public_key, mo boc wrapped_nk
// voi msg_id, roi xoa ngay bi mat chung va khoa phien khoi RAM.
// Sai kich thuoc khoa / msg_id sai dinh dang / diem bac thap -> Error(InvalidArgument).
// wrapped_nk khac 60 byte -> Error(MalformedData).
// Sai khoa nhan / sai msg_id / du lieu bi sua -> Error(AuthFailed).
SecureBytes e2e_open_note_key(ByteView recipient_private_key, ByteView eph_public_key,
                              ByteView wrapped_nk, std::string_view msg_id);
SecureBytes e2e_open_note_key(ByteView recipient_private_key, const E2eEnvelope& env);

// ---- Dinh dang truyen tai base64url cho JSON API (D2) ----
struct E2eWirePackage {
  std::string msg_id;      // 22 ky tu base64url
  std::string eph_pk;      // 43 ky tu base64url (32 byte)
  std::string wrapped_nk;  // 80 ky tu base64url (60 byte)
};

E2eWirePackage e2e_to_wire(const E2eEnvelope& env);
// Giai ma va kiem tra base64url chuan + dung do dai cho ca 3 truong.
// Sai dinh dang/kich thuoc -> Error(MalformedData).
E2eEnvelope e2e_from_wire(const E2eWirePackage& wire);

// ---- Kiem tra fingerprint khoa cong khai (ho tro D2) ----
// So sanh hang thoi gian SHA-256(public_key) voi chuoi fingerprint nguoi dung doi chieu.
// Chap nhan hex hoa/thuong va cac ky tu tach nhom ' ', ':', '-' (tong cong dung 64 chu so hex).
// public_key khac 32 byte -> Error(InvalidArgument). Chuoi ky vong sai dinh dang/khong khop -> false.
bool verify_fingerprint(ByteView public_key, std::string_view expected_fingerprint);

}  // namespace crypto

