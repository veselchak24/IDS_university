// Контрольные суммы IPv4 (заголовок) и TCP (pseudo-header + сегмент)
// Используется при сборке кадров в frames.cpp

#include "packet/checksum.hpp"

#include <cstring>

// RFC 1071: сумма 16-битных слов, свёртка переносов, инверсия
std::uint16_t ip_checksum(const std::uint8_t* data, const std::size_t len) {
  std::uint32_t sum = 0;
  for (std::size_t i = 0; i + 1 < len; i += 2) {
    sum += (static_cast<std::uint16_t>(data[i]) << 8) | data[i + 1];
  }
  if (len & 1) {
    sum += static_cast<std::uint16_t>(data[len - 1]) << 8;
  }
  while (sum >> 16) {
    sum = (sum & 0xffff) + (sum >> 16);
  }
  return static_cast<std::uint16_t>(~sum);
}

// Pseudo-header перед TCP (12 байт) + TCP-заголовок:
// [0..3] src IP (LE в буфере — из src_be как в wire для IPv4 поля)
// [4..7] dst IP
// [8] zero
// [9] protocol 6 (TCP)
// [10..11] TCP length (заголовок + data. Здесь только 20 байт заголовка)
std::uint16_t tcp_checksum(const std::uint32_t src_be, const std::uint32_t dst_be,
                           const std::uint8_t* tcp, const std::size_t tcp_len) {
  const std::size_t pseudo_len = 12 + tcp_len;
  std::vector<std::uint8_t> pseudo(pseudo_len);
  pseudo[0] = static_cast<std::uint8_t>(src_be & 0xff);
  pseudo[1] = static_cast<std::uint8_t>((src_be >> 8) & 0xff);
  pseudo[2] = static_cast<std::uint8_t>((src_be >> 16) & 0xff);
  pseudo[3] = static_cast<std::uint8_t>((src_be >> 24) & 0xff);
  pseudo[4] = static_cast<std::uint8_t>(dst_be & 0xff);
  pseudo[5] = static_cast<std::uint8_t>((dst_be >> 8) & 0xff);
  pseudo[6] = static_cast<std::uint8_t>((dst_be >> 16) & 0xff);
  pseudo[7] = static_cast<std::uint8_t>((dst_be >> 24) & 0xff);
  pseudo[8] = 0;
  pseudo[9] = 6;
  pseudo[10] = static_cast<std::uint8_t>((tcp_len >> 8) & 0xff);
  pseudo[11] = static_cast<std::uint8_t>(tcp_len & 0xff);
  std::memcpy(pseudo.data() + 12, tcp, tcp_len);
  return ip_checksum(pseudo.data(), pseudo.size());
}
