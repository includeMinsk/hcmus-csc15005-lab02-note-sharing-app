// crypto/account.h - B2: phan cap khoa phia client (G0 muc 2, G0-chot-quyet-dinh-v2 muc 1).
//
//   mat khau --Argon2id(salt)--> MK --HKDF("auth")--> auth_key  (gui server de dang nhap)
//                                  \--HKDF("kek") --> KEK       (khong roi client)
//   KEK boc UK;  UK boc khoa rieng X25519 va cac NK.
//
// Tat ca ham o day chay o CLIENT. Server chi thay: salt, tham so KDF, auth_key,
// khoa cong khai, wrapped_uk, wrapped_private_key. Server khong bao gio thay
// mat khau, MK, KEK, UK, khoa rieng hay NK dang ro.
//
// GIOI HAN DA BIET: mat khau duoc dung nguyen cac byte UTF-8 nhap vao, CHUA chuan hoa
// Unicode (NFC/NFKC). Cung mot mat khau co dau go tren hai he dieu hanh co the ra hai
// chuoi byte khac nhau (vd "e" + dau ' roi vs "e" co dau dung san) -> khong dang nhap duoc.
#pragma once

#include <string>
#include <string_view>

#include "crypto/primitives.h"
#include "crypto/types.h"

namespace crypto {

    // ---- ID doi tuong do client sinh (user_id, note_id, msg_id) ----
    // 16 byte CSPRNG, base64url khong dem, dung 22 ky tu.
// Ky tu dau KHONG bao gio la '-' (de dung lam doi so dong lenh). is_valid_object_id van chap nhan
// ID bat dau bang '-' de khong lam hong du lieu da tao.
    inline constexpr std::size_t kObjectIdLength = 22;
    std::string new_object_id();
    // Server dung ham nay de kiem tra ID client gui len (dung do dai, base64url chuan).
    bool is_valid_object_id(std::string_view id);

    // ---- Nhan HKDF (G0 muc 2) ----
    inline constexpr std::string_view kHkdfLabelAuth = "auth";
    inline constexpr std::string_view kHkdfLabelKek = "kek";

    // ---- Tham so KDF do server tra ve phai nam trong khoang chap nhan ----
    // Chan server dua tham so yeu (ha cap) hoac tham so khong lo (lam client treo).
    // Can duoi = kArgon2Client. Can tren: 1 GiB bo nho, 16 vong, 8 luong.
    // Sai khoang -> Error(InvalidArgument).
    void validate_kdf_params(const Argon2Params& params);

    struct LoginKeys {
        SecureBytes auth_key;  // 32 byte, gui len server (server xem nhu mat khau)
        SecureBytes kek;       // 32 byte, chi dung de mo wrapped_uk
    };

    // Dang nhap buoc 1: sau khi lay salt + tham so tu server.
    // Mat khau rong -> InvalidArgument. salt < 16 byte -> InvalidArgument.
    LoginKeys derive_login_keys(std::string_view password, ByteView salt, const Argon2Params& params);

    // Khoa da mo, chi ton tai trong RAM cua client. Huy doi tuong = xoa khoa.
    struct UnlockedAccount {
        std::string user_id;
        SecureBytes uk;           // khoa kho, 32 byte
        SecureBytes private_key;  // X25519, 32 byte
        Bytes public_key;         // X25519, tinh lai tu private_key
    };

    // Dang nhap buoc 2: server tra ve user_id, wrapped_uk, wrapped_private_key.
    // Sai mat khau/ sai user_id / du lieu bi sua -> Error(AuthFailed).
    // user_id sai dinh dang -> Error(MalformedData).
    UnlockedAccount unlock_account(const LoginKeys& keys, std::string_view user_id,
        ByteView wrapped_uk, ByteView wrapped_private_key);

    // ---- Dang ky ----
    // Du lieu gui len server. KHONG chua mat khau, MK, KEK, UK hay khoa rieng dang ro.
    struct RegistrationRequest {
        std::string user_id;               // do client sinh
        Bytes salt;                        // 16 byte
        Argon2Params kdf_params{};         // = kArgon2Client, luu o server de nang cap sau
        SecureBytes auth_key;              // 32 byte (xoa sau khi gui)
        Bytes public_key;                  // X25519, 32 byte
        Bytes wrapped_uk;                  // 60 byte: nonce || ct || tag
        Bytes wrapped_private_key;         // 60 byte
    };

    struct RegistrationResult {
        RegistrationRequest request;  // gui len server
        UnlockedAccount account;      // giu lai neu muon dung ngay, khong can dang nhap lai
    };

    // Sinh salt, user_id, UK, cap khoa X25519; dan xuat khoa va boc theo dung G0 muc 2.
    // Mat khau rong -> InvalidArgument.
    RegistrationResult create_account(std::string_view password);

    // ---- Khoa ghi chu (NK) ----
    // Moi ghi chu mot NK ngau nhien. note_id do client sinh bang new_object_id().
    SecureBytes generate_note_key();
    Bytes wrap_note_key(ByteView uk, ByteView note_key, std::string_view note_id);     // 60 byte
    // Sai UK / sai note_id / bi sua -> Error(AuthFailed).
    SecureBytes unwrap_note_key(ByteView uk, ByteView wrapped, std::string_view note_id);

}  // namespace crypto
