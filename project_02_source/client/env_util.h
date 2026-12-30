// env_util.h - Doc bien moi truong khong dung getenv truc tiep (MSVC canh bao C4996).
#pragma once

#include <cstdlib>
#include <string>

namespace client {

inline std::string env_get(const char* name) {
#ifdef _WIN32
  char* buf = nullptr;
  std::size_t len = 0;
  if (_dupenv_s(&buf, &len, name) != 0 || buf == nullptr) return {};
  std::string v(buf);
  std::free(buf);
  return v;
#else
  const char* v = std::getenv(name);
  return v != nullptr ? std::string(v) : std::string();
#endif
}

}  // namespace client
