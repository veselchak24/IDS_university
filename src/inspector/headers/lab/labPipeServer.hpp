#pragma once

#include "core/packetFrame.hpp"
#include "detection/hips/arpTable.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <thread>
#include <vector>

class LabPipeServer {
 public:
  using FrameCallback = std::function<void(PacketFrame)>;
  using ArpTableCallback = std::function<void(std::vector<ArpTableEntry>)>;
  using VoidCallback = std::function<void()>;
  using AdvanceCallback = std::function<void(std::uint64_t)>;

  LabPipeServer() = default;
  ~LabPipeServer();

  bool start(FrameCallback onFrame, ArpTableCallback onSetArp, VoidCallback onClearArp,
             AdvanceCallback onAdvanceUs);
  void stop();
  bool running() const { return _running.load(); }

 private:
  void threadMain();

  FrameCallback _onFrame;
  ArpTableCallback _onSetArp;
  VoidCallback _onClearArp;
  AdvanceCallback _onAdvanceUs;
  std::thread _thread;
  std::atomic<bool> _running{false};
  std::atomic<bool> _stopRequested{false};
};
