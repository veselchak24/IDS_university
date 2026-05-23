#include "lab/labPipeServer.hpp"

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

bool read_exact(HANDLE pipe, void* buf, const DWORD size) {
  auto* out = static_cast<std::uint8_t*>(buf);
  DWORD total = 0;
  while (total < size) {
    DWORD chunk = 0;
    if (!ReadFile(pipe, out + total, size - total, &chunk, nullptr) || chunk == 0) {
      return false;
    }
    total += chunk;
  }
  return true;
}

std::uint32_t read_u32_le(const std::uint8_t* p) {
  return static_cast<std::uint32_t>(p[0]) | (static_cast<std::uint32_t>(p[1]) << 8) |
         (static_cast<std::uint32_t>(p[2]) << 16) |
         (static_cast<std::uint32_t>(p[3]) << 24);
}

}  // namespace

LabPipeServer::~LabPipeServer() { stop(); }

bool LabPipeServer::start(FrameCallback onFrame, ArpTableCallback onSetArp,
                          VoidCallback onClearArp, AdvanceCallback onAdvanceUs) {
  if (this->_running.load()) {
    return true;
  }
  this->_onFrame = std::move(onFrame);
  this->_onSetArp = std::move(onSetArp);
  this->_onClearArp = std::move(onClearArp);
  this->_onAdvanceUs = std::move(onAdvanceUs);
  this->_stopRequested.store(false);
  this->_running.store(true);
  this->_thread = std::thread([this] { threadMain(); });
  return true;
}

void LabPipeServer::stop() {
  this->_stopRequested.store(true);
  if (this->_thread.joinable()) {
#if defined(_WIN32)
    CancelSynchronousIo(reinterpret_cast<HANDLE>(this->_thread.native_handle()));
#endif
    this->_thread.join();
  }
  this->_running.store(false);
}

void LabPipeServer::threadMain() {
#if !defined(_WIN32)
  this->_running.store(false);
  return;
#else
  std::uint64_t lab_ts_us = 1;
  while (!this->_stopRequested.load()) {
    HANDLE pipe =
        CreateNamedPipeW(ids::lab_feed::kPipeName, PIPE_ACCESS_INBOUND,
                         PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 65536, 65536, 0,
                         nullptr);
    if (pipe == INVALID_HANDLE_VALUE) {
      break;
    }
    const BOOL connected =
        ConnectNamedPipe(pipe, nullptr) ? TRUE : (GetLastError() == ERROR_PIPE_CONNECTED);
    if (!connected) {
      CloseHandle(pipe);
      if (this->_stopRequested.load()) {
        break;
      }
      Sleep(100);
      continue;
    }

    while (!this->_stopRequested.load()) {
      std::uint8_t type_byte = 0;
      if (!read_exact(pipe, &type_byte, 1)) {
        break;
      }
      const auto type = static_cast<MsgType>(type_byte);
      if (type == MsgType::Frame) {
        std::uint8_t len_buf[4]{};
        if (!read_exact(pipe, len_buf, 4)) {
          break;
        }
        const std::uint32_t len = read_u32_le(len_buf);
        if (len == 0 || len > 65535) {
          break;
        }
        std::vector<std::uint8_t> data(len);
        if (!read_exact(pipe, data.data(), len)) {
          break;
        }
        if (this->_onFrame) {
          PacketFrame frame{};
          frame.capture_iface = "lab-feed";
          frame.ts_us = lab_ts_us++;
          frame.datalink = kLinkTypeEthernet;
          frame.data = std::move(data);
          this->_onFrame(std::move(frame));
        }
      } else if (type == MsgType::SetArpTable) {
        std::uint8_t count_buf[4]{};
        if (!read_exact(pipe, count_buf, 4)) {
          break;
        }
        const std::uint32_t count = read_u32_le(count_buf);
        std::vector<ArpTableEntry> table;
        table.reserve(count);
        for (std::uint32_t i = 0; i < count; ++i) {
          std::uint8_t row[12]{};
          if (!read_exact(pipe, row, 12)) {
            table.clear();
            break;
          }
          ArpTableEntry e{};
          e.ip = read_u32_le(row);
          std::uint64_t mac = 0;
          for (int b = 0; b < 6; ++b) {
            mac = (mac << 8) | row[4 + b];
          }
          e.mac = mac;
          table.push_back(e);
        }
        if (this->_onSetArp) {
          this->_onSetArp(std::move(table));
        }
      } else if (type == MsgType::ClearArpTable) {
        if (this->_onClearArp) {
          this->_onClearArp();
        }
      } else if (type == MsgType::AdvanceTimeUs) {
        std::uint8_t delta_buf[8]{};
        if (!read_exact(pipe, delta_buf, 8)) {
          break;
        }
        std::uint64_t delta = 0;
        for (int i = 0; i < 8; ++i) {
          delta |= static_cast<std::uint64_t>(delta_buf[i]) << (8 * i);
        }
        lab_ts_us += delta;
        if (this->_onAdvanceUs) {
          this->_onAdvanceUs(delta);
        }
      } else if (type == MsgType::Quit) {
        break;
      } else {
        break;
      }
    }
    DisconnectNamedPipe(pipe);
    CloseHandle(pipe);
  }
  this->_running.store(false);
#endif
}
