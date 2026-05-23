#pragma once

#include "parsers/arpParser.hpp"
#include "parsers/packetParser.hpp"

#include <variant>

struct ParsedPacketNone {};
using ParsedPacket = std::variant<ParsedPacketNone, TcpPacketView, ArpPacketView>;
