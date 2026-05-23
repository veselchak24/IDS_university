#pragma once

#include <cstdint>

namespace ids::lab_feed {

// Именованный канал Windows: ids.exe (сервер) ← ids_enemy (клиент)
inline constexpr const wchar_t* kPipeName = L"\\\\.\\pipe\\IDS-LabFeed";

enum class MsgType : std::uint8_t {
  Frame = 1,
  SetArpTable = 2,
  ClearArpTable = 3,
  AdvanceTimeUs = 4,
  Quit = 5,
};

}  // namespace ids::lab_feed
