#include "process.h"

#include <chrono>
#include <stdexcept>
#include <thread>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdlib>
#endif

namespace e2e {
namespace fs = std::filesystem;

#ifdef _WIN32

namespace {

std::wstring widen(const std::string& utf8) { return fs::u8path(utf8).wstring(); }

// Quy tac trich dan cua CommandLineToArgvW.
std::wstring quote(const std::wstring& arg) {
  std::wstring out = L"\"";
  std::size_t backslashes = 0;
  for (const wchar_t c : arg) {
    if (c == L'\\') {
      ++backslashes;
      continue;
    }
    out.append(c == L'"' ? backslashes * 2 + 1 : backslashes, L'\\');
    backslashes = 0;
    out += c;
  }
  out.append(backslashes * 2, L'\\');
  return out + L"\"";
}

std::wstring environment_block(const Env& overrides) {
  struct NoCase {
    bool operator()(const std::wstring& a, const std::wstring& b) const {
      return _wcsicmp(a.c_str(), b.c_str()) < 0;
    }
  };
  std::map<std::wstring, std::wstring, NoCase> vars;
  wchar_t* current = GetEnvironmentStringsW();
  for (const wchar_t* p = current; *p != L'\0'; p += wcslen(p) + 1) {
    const std::wstring entry = p;
    const auto eq = entry.find(L'=', 1);  // bo qua dau '=' dau dong ("=C:=...")
    if (eq != std::wstring::npos) vars[entry.substr(0, eq)] = entry.substr(eq + 1);
  }
  FreeEnvironmentStringsW(current);
  for (const auto& [name, value] : overrides) vars[widen(name)] = widen(value);

  std::wstring block;
  for (const auto& [name, value] : vars) block += name + L"=" + value + L'\0';
  return block + L'\0';
}

HANDLE open_inheritable(const fs::path& path, DWORD access, DWORD disposition) {
  SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
  return CreateFileW(path.c_str(), access, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, disposition,
                     FILE_ATTRIBUTE_NORMAL, nullptr);
}

}  // namespace

struct Process::Impl {
  HANDLE process = nullptr;
};

Process::Process(const fs::path& exe, const std::vector<std::string>& args, const Env& env,
                 const fs::path& cwd, const fs::path& out, const fs::path& err)
    : impl_(std::make_unique<Impl>()) {
  std::wstring command = quote(exe.wstring());
  for (const auto& arg : args) command += L" " + quote(widen(arg));
  std::wstring block = environment_block(env);

  STARTUPINFOW si{};
  si.cb = sizeof(si);
  si.dwFlags = STARTF_USESTDHANDLES;
  si.hStdInput = open_inheritable(L"NUL", GENERIC_READ, OPEN_EXISTING);
  si.hStdOutput = open_inheritable(out, FILE_APPEND_DATA, OPEN_ALWAYS);
  si.hStdError = open_inheritable(err, FILE_APPEND_DATA, OPEN_ALWAYS);

  PROCESS_INFORMATION pi{};
  const BOOL ok = CreateProcessW(exe.c_str(), command.data(), nullptr, nullptr, TRUE,
                                 CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW, block.data(),
                                 cwd.c_str(), &si, &pi);
  const DWORD error = GetLastError();
  for (const HANDLE h : {si.hStdInput, si.hStdOutput, si.hStdError}) {
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
  }
  if (!ok) throw std::runtime_error("CreateProcess loi " + std::to_string(error));
  CloseHandle(pi.hThread);
  impl_->process = pi.hProcess;
}

int Process::wait(int timeout_ms) {
  if (WaitForSingleObject(impl_->process, static_cast<DWORD>(timeout_ms)) != WAIT_OBJECT_0) {
    kill();
    throw std::runtime_error("tien trinh con chay qua lau");
  }
  DWORD code = 0;
  GetExitCodeProcess(impl_->process, &code);
  return static_cast<int>(code);
}

void Process::kill() {
  TerminateProcess(impl_->process, 1);
  WaitForSingleObject(impl_->process, 5000);
}

Process::~Process() {
  if (impl_->process != nullptr) {
    kill();
    CloseHandle(impl_->process);
  }
}

#else

struct Process::Impl {
  pid_t pid = -1;
  int status = 0;
  bool done = false;

  bool poll() {
    if (!done && waitpid(pid, &status, WNOHANG) == pid) done = true;
    return done;
  }
};

Process::Process(const fs::path& exe, const std::vector<std::string>& args, const Env& env,
                 const fs::path& cwd, const fs::path& out, const fs::path& err)
    : impl_(std::make_unique<Impl>()) {
  std::vector<char*> argv{const_cast<char*>(exe.c_str())};
  for (const auto& arg : args) argv.push_back(const_cast<char*>(arg.c_str()));
  argv.push_back(nullptr);

  impl_->pid = fork();
  if (impl_->pid < 0) throw std::runtime_error("fork that bai");
  if (impl_->pid == 0) {
    const int in_fd = open("/dev/null", O_RDONLY);
    const int out_fd = open(out.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0600);
    const int err_fd = open(err.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (in_fd < 0 || out_fd < 0 || err_fd < 0 || dup2(in_fd, 0) < 0 || dup2(out_fd, 1) < 0 ||
        dup2(err_fd, 2) < 0 || chdir(cwd.c_str()) != 0) {
      _exit(127);
    }
    for (const auto& [name, value] : env) setenv(name.c_str(), value.c_str(), 1);
    execv(exe.c_str(), argv.data());
    _exit(127);
  }
}

int Process::wait(int timeout_ms) {
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  while (!impl_->poll()) {
    if (std::chrono::steady_clock::now() > deadline) {
      kill();
      throw std::runtime_error("tien trinh con chay qua lau");
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  return WIFEXITED(impl_->status) ? WEXITSTATUS(impl_->status) : -1;
}

void Process::kill() {
  if (impl_->poll()) return;
  ::kill(impl_->pid, SIGKILL);
  waitpid(impl_->pid, &impl_->status, 0);
  impl_->done = true;
}

Process::~Process() {
  if (impl_->pid > 0) kill();
}

#endif

}  // namespace e2e
