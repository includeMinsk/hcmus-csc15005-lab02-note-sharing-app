#include "prompt.h"

#include <iostream>

#include "env_util.h"

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <termios.h>
#include <unistd.h>
#endif

namespace client {
namespace {

void strip_eol(std::string& s) {
  while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
}

#ifdef _WIN32

bool windows_console_mode(DWORD& mode) {
  HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
  return h != INVALID_HANDLE_VALUE && GetConsoleMode(h, &mode) != 0;
}

SecretString read_tty(const std::string& prompt) {
  HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
  DWORD mode = 0;
  GetConsoleMode(h, &mode);
  std::cerr << prompt << std::flush;
  SetConsoleMode(h, mode & ~ENABLE_ECHO_INPUT);

  // Doc UTF-16 roi doi sang UTF-8 de mat khau co dau luon la cung mot chuoi byte.
  wchar_t wbuf[512] = {};
  DWORD n = 0;
  const BOOL ok = ReadConsoleW(h, wbuf, 511, &n, nullptr);
  SetConsoleMode(h, mode);
  std::cerr << "\n";
  if (!ok) return SecretString();

  while (n > 0 && (wbuf[n - 1] == L'\n' || wbuf[n - 1] == L'\r')) --n;
  std::string utf8;
  if (n > 0) {
    const int len = WideCharToMultiByte(CP_UTF8, 0, wbuf, static_cast<int>(n), nullptr, 0, nullptr, nullptr);
    utf8.assign(static_cast<std::size_t>(len), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wbuf, static_cast<int>(n), &utf8[0], len, nullptr, nullptr);
  }
  SecureZeroMemory(wbuf, sizeof(wbuf));
  return SecretString(std::move(utf8));
}

#else

SecretString read_tty(const std::string& prompt) {
  std::cerr << prompt << std::flush;
  termios oldt{};
  tcgetattr(STDIN_FILENO, &oldt);
  termios newt = oldt;
  newt.c_lflag &= static_cast<tcflag_t>(~ECHO);
  tcsetattr(STDIN_FILENO, TCSANOW, &newt);
  std::string line;
  std::getline(std::cin, line);
  tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
  std::cerr << "\n";
  strip_eol(line);
  return SecretString(std::move(line));
}

#endif

}  // namespace

bool stdin_is_interactive() {
#ifdef _WIN32
  DWORD mode = 0;
  return windows_console_mode(mode);
#else
  return isatty(STDIN_FILENO) != 0;
#endif
}

SecretString read_password(const std::string& prompt) {
  std::string from_env = env_get("LAB02_PASSWORD");
  if (!from_env.empty()) return SecretString(std::move(from_env));

  if (stdin_is_interactive()) return read_tty(prompt);

  std::string line;
  std::getline(std::cin, line);
  strip_eol(line);
  return SecretString(std::move(line));
}

}  // namespace client
