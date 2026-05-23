#pragma once

#include "core/packetFrame.hpp"

#include <atomic>
#include <functional>
#include <memory>
#include <string>
#include <vector>

class PcapSession;

/// Мультиплексор захвата: один offline .pcap или несколько live-интерфейсов Npcap
class CaptureHub {
 public:
  using FrameHandler = std::function<void(const PacketFrame&)>;

  CaptureHub();
  ~CaptureHub();

  /// Открыть файл pcap для последующего run()
  void openOffline(const std::string& path, const std::string& bpf);
  /// Открыть один или несколько live-адаптеров
  void openLive(const std::vector<std::string>& iface_names, const std::string& bpf);
  /// Блокирующий цикл: вызывает handler на каждый кадр (max_packets < 0 — без лимита)
  void run(const FrameHandler& handler, int max_packets);
  /// Запрос остановки из другого потока
  void requestStop();

 private:
  struct LiveSession {
    std::string iface;
    std::unique_ptr<PcapSession> session;
    int datalink{kLinkTypeEthernet};
  };

  bool _offline{false};
  std::string _offlinePath;
  std::string _bpf;
  std::vector<LiveSession> _liveSessions;
  std::atomic<bool> _stopRequested{false};
  PcapSession* _activeOfflineSession{nullptr};
};
