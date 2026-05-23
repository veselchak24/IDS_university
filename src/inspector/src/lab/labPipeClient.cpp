#include "lab/labPipeClient.hpp"

#include "lab/labFeedProtocol.hpp"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

#include <cstring>
#include <vector>

namespace {

using ids::lab_feed::MsgType;

void write_u32_le(std::uint8_t* p, const std::uint32_t v) {
  p[0] = static_cast<std::uint8_t>(v);
  p[1] = static_cast<std::uint8_t>(v >> 8);
  p[2] = static_cast<std::uint8_t>(v >> 16);
  p[3] = static_cast<std::uint8_t>(v >> 24);
}

}  // namespace

LabPipeClient::~LabPipeClient() { disconnect(); }

bool LabPipeClient::connect() {
  disconnect();
#if !defined(_WIN32)
  return false;
#else
  if (!WaitNamedPipeW(ids::lab_feed::kPipeName, 3000)) {
    return false;
  }
  HANDLE pipe = CreateFileW(ids::lab_feed::kPipeName, GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0,
                          nullptr);
  if (pipe == INVALID_HANDLE_VALUE) {
    return false;
  }
  this->_handle = pipe;
  this->_connected = true;
  return true;
#endif
}

void LabPipeClient::disconnect() {
#if defined(_WIN32)
  HANDLE pipe = static_cast<HANDLE>(this->_handle);
  if (pipe != nullptr) {
    if (this->_connected) {
      const std::uint8_t quit_msg[1] = {static_cast<std::uint8_t>(MsgType::Quit)};
      DWORD written = 0;
      WriteFile(pipe, quit_msg, 1, &written, nullptr);
    }
    CloseHandle(pipe);
    this->_handle = nullptr;
  }
#endif
  this->_connected = false;
}

bool LabPipeClient::writeMessage(const void* data, const std::uint32_t size) {
#if !defined(_WIN32)
  (void)data;
  (void)size;
  return false;
#else
  if (!this->_connected || this->_handle == nullptr) {
    return false;
  }
  const auto* bytes = static_cast<const std::uint8_t*>(data);
  DWORD total = 0;
  while (total < size) {
    DWORD chunk = 0;
    if (!WriteFile(static_cast<HANDLE>(this->_handle), bytes + total, size - total, &chunk, nullptr) ||
        chunk == 0) {
      disconnect();
      return false;
    }
    total += chunk;
  }
  return true;
#endif
}

bool LabPipeClient::sendFrame(const std::vector<std::uint8_t>& ethFrame) {
  if (!this->_connected || ethFrame.empty()) {
    return false;
  }
  std::vector<std::uint8_t> msg(1 + 4 + ethFrame.size());
  msg[0] = static_cast<std::uint8_t>(MsgType::Frame);
  write_u32_le(msg.data() + 1, static_cast<std::uint32_t>(ethFrame.size()));
  std::memcpy(msg.data() + 5, ethFrame.data(), ethFrame.size());
  return writeMessage(msg.data(), static_cast<std::uint32_t>(msg.size()));
}

bool LabPipeClient::setArpTable(const std::vector<ArpTableEntry>& entries) {
  if (!this->_connected) {
    return false;
  }
  std::vector<std::uint8_t> msg(1 + 4 + entries.size() * 12);
  msg[0] = static_cast<std::uint8_t>(MsgType::SetArpTable);
  write_u32_le(msg.data() + 1, static_cast<std::uint32_t>(entries.size()));
  std::size_t off = 5;
  for (const auto& e : entries) {
    write_u32_le(msg.data() + off, e.ip);
    for (int b = 0; b < 6; ++b) {
      msg[off + 4 + static_cast<std::size_t>(b)] =
          static_cast<std::uint8_t>((e.mac >> (8 * (5 - b))) & 0xFF);
    }
    off += 12;
  }
  return writeMessage(msg.data(), static_cast<std::uint32_t>(msg.size()));
}

bool LabPipeClient::clearArpTable() {
  if (!this->_connected) {
    return false;
  }
  const std::uint8_t msg[1] = {static_cast<std::uint8_t>(MsgType::ClearArpTable)};
  return writeMessage(msg, 1);
}

bool LabPipeClient::advanceTimeUs(const std::uint64_t deltaUs) {
  if (!this->_connected) {
    return false;
  }
  std::uint8_t msg[9];
  msg[0] = static_cast<std::uint8_t>(MsgType::AdvanceTimeUs);
  for (int i = 0; i < 8; ++i) {
    msg[1 + i] = static_cast<std::uint8_t>((deltaUs >> (8 * i)) & 0xFF);
  }
  return writeMessage(msg, 9);
}
