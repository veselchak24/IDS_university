#pragma once

#include <deque>
#include <mutex>
#include <string>
#include <vector>

// Кольцевой буфер строк трассировки (поток захвата пишет, UI/консоль читает)
class PacketTraceLog {
 public:
  static PacketTraceLog& instance();

  void push(std::string line);
  std::vector<std::string> drain();

 private:
  PacketTraceLog() = default;

  std::mutex _mutex;
  std::deque<std::string> _lines;
  static constexpr std::size_t kMaxLines = 256;
};
