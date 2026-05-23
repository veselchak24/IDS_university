#pragma once

#include "detection/hips/arpTable.hpp"

#include <cstdint>
#include <vector>

class LabPipeClient {
 public:
  ~LabPipeClient();
  LabPipeClient() = default;
  LabPipeClient(const LabPipeClient&) = delete;
  LabPipeClient& operator=(const LabPipeClient&) = delete;

  bool connect();
  void disconnect();
  bool connected() const { return _connected; }

  bool sendFrame(const std::vector<std::uint8_t>& ethFrame);
  bool setArpTable(const std::vector<ArpTableEntry>& entries);
  bool clearArpTable();
  bool advanceTimeUs(std::uint64_t deltaUs);

 private:
  bool writeMessage(const void* data, std::uint32_t size);

#if defined(_WIN32)
  void* _handle{nullptr};
#endif
  bool _connected{false};
};
