#define WIN32_LEAN_AND_MEAN
#include "core/api.hpp"

#include "core/idsException.hpp"

#include <winsock2.h>

void enemy_init_winsock() {
  WSADATA wsa{};
  if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
    throw IdsException("Ошибка WSAStartup");
  }
}

void enemy_cleanup_winsock() { WSACleanup(); }
