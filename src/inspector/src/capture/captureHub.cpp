#include "capture/captureHub.hpp"

#include "capture/pcapSession.hpp"
#include "core/idsException.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <thread>

CaptureHub::CaptureHub() = default;
CaptureHub::~CaptureHub() = default;

namespace {

class FrameQueue {
 public:
  void push(PacketFrame frame) {
    std::lock_guard lock(this->_mutex);
    this->_queue.push_back(std::move(frame));
    this->_cv.notify_one();
  }

  bool pop(PacketFrame& out) {
    std::unique_lock lock(this->_mutex);
    this->_cv.wait_for(lock, std::chrono::milliseconds(100),
                       [&] { return this->_closed || !this->_queue.empty(); });
    if (this->_queue.empty()) {
      return false;
    }
    out = std::move(this->_queue.front());
    this->_queue.pop_front();
    return true;
  }

  void close() {
    std::lock_guard lock(this->_mutex);
    this->_closed = true;
    this->_cv.notify_all();
  }

 private:
  std::mutex _mutex;
  std::condition_variable _cv;
  std::deque<PacketFrame> _queue;
  bool _closed{false};
};

}  // namespace

void CaptureHub::openOffline(const std::string& path, const std::string& bpf) {
  this->_offline = true;
  this->_offlinePath = path;
  this->_bpf = bpf;
  this->_liveSessions.clear();
  PcapSession probe;
  probe.openOffline(path);
  probe.setFilter(bpf);
}

void CaptureHub::openLive(const std::vector<std::string>& iface_names, const std::string& bpf) {
  this->_offline = false;
  this->_bpf = bpf;
  this->_liveSessions.clear();
  for (const auto& iface : iface_names) {
    auto session = std::make_unique<PcapSession>();
    try {
      session->openLive(iface);
      session->setFilter(bpf);
    } catch (const std::exception& e) {
      throw IdsException(std::string("Failed to open interface ") + iface + ": " + e.what());
    }

    LiveSession live{};
    live.iface = iface;
    live.session = std::move(session);
    live.datalink = live.session->datalink();
    this->_liveSessions.push_back(std::move(live));
  }
  if (this->_liveSessions.empty()) {
    throw IdsException("No interfaces selected");
  }
}

void CaptureHub::requestStop() {
  this->_stopRequested.store(true);
  if (this->_activeOfflineSession != nullptr) {
    this->_activeOfflineSession->breakLoop();
  }
  for (auto& live : this->_liveSessions) {
    if (live.session) {
      live.session->breakLoop();
    }
  }
}

void CaptureHub::run(const FrameHandler& handler, int max_packets) {
  this->_stopRequested.store(false);
  if (this->_offline) {
    PcapSession session;
    session.openOffline(this->_offlinePath);
    session.setFilter(this->_bpf);
    const int datalink = session.datalink();
    this->_activeOfflineSession = &session;
    session.runLoop(
        [&](const uint8_t* data, std::size_t len, std::uint64_t ts_us) {
          if (this->_stopRequested.load()) {
            return;
          }
          PacketFrame frame{};
          frame.capture_iface = this->_offlinePath;
          frame.ts_us = ts_us;
          frame.datalink = datalink;
          frame.data.assign(data, data + len);
          handler(frame);
        },
        max_packets);
    this->_activeOfflineSession = nullptr;
    return;
  }

  FrameQueue queue;
  std::atomic<bool> stop{false};
  std::atomic<int> processed{0};
  std::vector<std::thread> workers;

  for (const auto& live : this->_liveSessions) {
    PcapSession* session_ptr = live.session.get();
    const std::string iface = live.iface;
    const int datalink = live.datalink;
    workers.emplace_back([&, session_ptr, iface, datalink]() {
      session_ptr->runLoop(
          [&](const uint8_t* data, std::size_t len, std::uint64_t ts_us) {
            if (stop.load() || this->_stopRequested.load()) {
              return;
            }
            PacketFrame frame{};
            frame.capture_iface = iface;
            frame.ts_us = ts_us;
            frame.datalink = datalink;
            frame.data.assign(data, data + len);
            queue.push(std::move(frame));
          },
          -1);
    });
  }

  while (!stop.load() && !this->_stopRequested.load()) {
    PacketFrame frame;
    if (!queue.pop(frame)) {
      continue;
    }

    handler(frame);
    if (max_packets > 0 && processed.fetch_add(1) + 1 >= max_packets) {
      stop.store(true);
      requestStop();
      break;
    }
  }

  stop.store(true);
  requestStop();
  queue.close();
  for (const auto& live : this->_liveSessions) {
    live.session->breakLoop();
  }
  for (auto& worker : workers) {
    if (worker.joinable()) {
      worker.join();
    }
  }
}
