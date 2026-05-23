#include "reactions/trafficBlocker.hpp"

#include "parsers/packetParser.hpp"

#if defined(_WIN32)
#include <windows.h>
#endif

#include <cstdio>
#include <mutex>
#include <unordered_set>
#include <vector>

namespace {

std::mutex g_mutex;
std::unordered_set<uint32_t> g_blocked_ips;
std::vector<std::string> g_rule_names;

std::string ipv4_be_to_dotted(uint32_t ipBe) {
  char buf[64]{};
  ipv4ToString(ipBe, buf, sizeof buf);
  return buf;
}

#if defined(_WIN32)
int run_netsh_hidden(const std::wstring& args) {
  std::wstring cmd = L"netsh " + args;
  std::vector<wchar_t> mutable_cmd(cmd.begin(), cmd.end());
  mutable_cmd.push_back(L'\0');

  STARTUPINFOW si{};
  si.cb = sizeof(si);
  si.dwFlags = STARTF_USESHOWWINDOW;
  si.wShowWindow = SW_HIDE;

  PROCESS_INFORMATION pi{};
  if (!CreateProcessW(nullptr, mutable_cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                      nullptr, nullptr, &si, &pi)) {
    return -1;
  }

  WaitForSingleObject(pi.hProcess, INFINITE);

  DWORD exit_code = 1;
  GetExitCodeProcess(pi.hProcess, &exit_code);
  CloseHandle(pi.hProcess);
  CloseHandle(pi.hThread);
  return static_cast<int>(exit_code);
}
#endif

}  // namespace

bool tryBlockInboundIpv4(uint32_t ipBe, std::string& detailOut) {
  detailOut.clear();
  if (ipBe == 0) {
    detailOut = "IP не задан";
    return false;
  }

  {
    std::lock_guard lock(g_mutex);
    if (g_blocked_ips.count(ipBe) != 0) {
      detailOut = "уже заблокирован " + ipv4_be_to_dotted(ipBe);
      return true;
    }
  }

#if !defined(_WIN32)
  detailOut = "блокировка реализована только для Windows";
  return false;
#else
  const std::string ip = ipv4_be_to_dotted(ipBe);
  const std::string rule_name = "IDS-Block-" + ip;

  std::wstring wargs = L"advfirewall firewall add rule name=\"" +
                       std::wstring(rule_name.begin(), rule_name.end()) +
                       L"\" dir=in action=block remoteip=" +
                       std::wstring(ip.begin(), ip.end()) + L" enable=yes";

  const int rc = run_netsh_hidden(wargs);
  if (rc != 0) {
    detailOut = "netsh завершился с кодом " + std::to_string(rc) +
                " (нужен запуск от администратора?)";
    return false;
  }

  {
    std::lock_guard lock(g_mutex);
    g_blocked_ips.insert(ipBe);
    g_rule_names.push_back(rule_name);
  }

  detailOut = "добавлено правило брандмауэра inbound block для " + ip;
  return true;
#endif
}

void cleanupIdsFirewallRules() {
#if defined(_WIN32)
  std::vector<std::string> names;
  {
    std::lock_guard lock(g_mutex);
    names = g_rule_names;
    g_rule_names.clear();
    g_blocked_ips.clear();
  }

  for (const auto& name : names) {
    std::wstring wargs = L"advfirewall firewall delete rule name=\"" +
                         std::wstring(name.begin(), name.end()) + L"\"";
    run_netsh_hidden(wargs);
  }
#endif
}
