cmake_minimum_required(VERSION 3.16)
# CMake 4.x: vendored FreeType in SDL2_ttf declares cmake_minimum_required(< 3.5).
if(CMAKE_VERSION VERSION_GREATER_EQUAL "4.0")
  set(CMAKE_POLICY_VERSION_MINIMUM 3.5)
endif()
project(ids LANGUAGES CXX)

if(CMAKE_INSTALL_PREFIX_INITIALIZED_TO_DEFAULT)
  set(CMAKE_INSTALL_PREFIX "C:/Program Files/ids" CACHE PATH "Install prefix" FORCE)
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT WIN32)
  message(FATAL_ERROR "This project is configured for Windows + Npcap SDK only.")
endif()

if(MSVC)
  add_compile_options(/W4 /permissive- /utf-8)
else()
  add_compile_options(-Wall -Wextra -Wpedantic)
endif()

set(NPCAP_LOCAL_ROOT "${CMAKE_SOURCE_DIR}/include/npcap")

find_path(NPCAP_INCLUDE_DIR NAMES pcap.h
  HINTS
    "${NPCAP_LOCAL_ROOT}"
    "${NPCAP_LOCAL_ROOT}/Include"
    "$ENV{NPCAP_SDK}/Include"
    "$ENV{NPCAPDIR}/Include"
    "C:/Program Files/Npcap/Include"
)
find_library(NPCAP_WPCAP_LIBRARY NAMES wpcap
  HINTS
    "${NPCAP_LOCAL_ROOT}/Lib/x64"
    "${NPCAP_LOCAL_ROOT}/Lib"
    "$ENV{NPCAP_SDK}/Lib/x64"
    "$ENV{NPCAPDIR}/Lib/x64"
    "C:/Program Files/Npcap/Lib/x64"
)
find_library(NPCAP_PACKET_LIBRARY NAMES Packet
  HINTS
    "${NPCAP_LOCAL_ROOT}/Lib/x64"
    "${NPCAP_LOCAL_ROOT}/Lib"
    "$ENV{NPCAP_SDK}/Lib/x64"
    "$ENV{NPCAPDIR}/Lib/x64"
    "C:/Program Files/Npcap/Lib/x64"
)

if(NOT NPCAP_INCLUDE_DIR OR NOT NPCAP_WPCAP_LIBRARY OR NOT NPCAP_PACKET_LIBRARY)
  message(FATAL_ERROR
    "Npcap SDK not found. Expected local path: ${NPCAP_LOCAL_ROOT}")
endif()

set(IDS_INSPECTOR_ROOT "${CMAKE_SOURCE_DIR}/src/inspector")
set(IDS_HEADERS_ROOT "${IDS_INSPECTOR_ROOT}/headers")
set(IDS_SRC_ROOT "${IDS_INSPECTOR_ROOT}/src")
set(IDS_ENEMY_ROOT "${CMAKE_SOURCE_DIR}/src/enemy")
set(ENEMY_HEADERS_ROOT "${IDS_ENEMY_ROOT}/headers")
set(ENEMY_SRC_ROOT "${IDS_ENEMY_ROOT}/src")

function(configure_ids_target target)
  target_include_directories(${target} PUBLIC ${IDS_HEADERS_ROOT} ${NPCAP_INCLUDE_DIR})
  target_link_libraries(${target} PUBLIC ${NPCAP_WPCAP_LIBRARY} ${NPCAP_PACKET_LIBRARY} ws2_32 iphlpapi)
endfunction()

add_library(ids_core
  ${IDS_HEADERS_ROOT}/core/packetFrame.hpp
  ${IDS_HEADERS_ROOT}/core/parsedPacket.hpp
  ${IDS_SRC_ROOT}/core/idsEngine.cpp
  ${IDS_HEADERS_ROOT}/core/idsEngine.hpp
)
configure_ids_target(ids_core)

add_library(ids_capture
  ${IDS_SRC_ROOT}/capture/interfaceCatalog.cpp
  ${IDS_SRC_ROOT}/capture/interfaceSelector.cpp
  ${IDS_SRC_ROOT}/capture/pcapSession.cpp
  ${IDS_SRC_ROOT}/capture/captureHub.cpp
)
configure_ids_target(ids_capture)
target_link_libraries(ids_capture PUBLIC ids_core)

add_library(ids_parsers
  ${IDS_SRC_ROOT}/parsers/packetParser.cpp
  ${IDS_SRC_ROOT}/parsers/arpParser.cpp
  ${IDS_SRC_ROOT}/parsers/packetDispatcher.cpp
)
configure_ids_target(ids_parsers)
target_link_libraries(ids_parsers PUBLIC ids_core)

add_library(ids_config
  ${IDS_SRC_ROOT}/config/baselineConfig.cpp
)
configure_ids_target(ids_config)

add_library(ids_detection
  ${IDS_SRC_ROOT}/detection/detectorEmit.cpp
  ${IDS_SRC_ROOT}/detection/nids/arpMac.cpp
  ${IDS_SRC_ROOT}/detection/hips/arpTable.cpp
  ${IDS_SRC_ROOT}/lab/arpTableLab.cpp
  ${IDS_SRC_ROOT}/detection/hips/hipsTiming.cpp
  ${IDS_SRC_ROOT}/detection/nids/nidsTiming.cpp
  ${IDS_SRC_ROOT}/detection/attacks/nids/synBurstDetector.cpp
  ${IDS_SRC_ROOT}/detection/attacks/nids/tcpPortScanDetector.cpp
  ${IDS_SRC_ROOT}/detection/attacks/nids/rstUnknownIpDetector.cpp
  ${IDS_SRC_ROOT}/detection/attacks/nids/arpGatewaySpoofDetector.cpp
  ${IDS_SRC_ROOT}/detection/attacks/nids/arpDhcpSpoofDetector.cpp
  ${IDS_SRC_ROOT}/detection/attacks/nids/arpIpMacConflictDetector.cpp
  ${IDS_SRC_ROOT}/detection/attacks/hips/hipsArpTableConflictDetector.cpp
  ${IDS_SRC_ROOT}/detection/attacks/hips/hipsDhcpArpMismatchDetector.cpp
  ${IDS_SRC_ROOT}/detection/packetTraceLog.cpp
  ${IDS_SRC_ROOT}/detection/packetTraceDetector.cpp
)
configure_ids_target(ids_detection)
target_link_libraries(ids_detection PUBLIC ids_core ids_parsers ids_config ids_reactions)

add_library(ids_rules
  ${IDS_SRC_ROOT}/rules/ruleParser.cpp
  ${IDS_SRC_ROOT}/rules/ruleEngine.cpp
)
configure_ids_target(ids_rules)
target_link_libraries(ids_rules PUBLIC ids_core ids_parsers ids_reactions)

add_library(ids_reactions
  ${IDS_SRC_ROOT}/reactions/alertSink.cpp
  ${IDS_SRC_ROOT}/reactions/reactionManager.cpp
  ${IDS_SRC_ROOT}/reactions/uiAlertSink.cpp
  ${IDS_SRC_ROOT}/reactions/trafficBlocker.cpp
  ${IDS_SRC_ROOT}/reactions/blockAlertSink.cpp
)
configure_ids_target(ids_reactions)
target_link_libraries(ids_reactions PUBLIC ids_parsers)

add_library(ids_app
  ${IDS_SRC_ROOT}/app/cliOptions.cpp
  ${IDS_SRC_ROOT}/app/captureRequest.cpp
  ${IDS_SRC_ROOT}/app/idsApp.cpp
  ${IDS_SRC_ROOT}/app/idsSetup.cpp
  ${IDS_SRC_ROOT}/app/idsController.cpp
  ${IDS_SRC_ROOT}/lab/labPipeServer.cpp
)
configure_ids_target(ids_app)
target_link_libraries(ids_app PUBLIC ids_capture ids_detection ids_rules ids_reactions ids_config)

add_library(ids_lab
  ${IDS_SRC_ROOT}/lab/idsLabHarness.cpp
  ${IDS_SRC_ROOT}/lab/collectingAlertSink.cpp
)
configure_ids_target(ids_lab)
target_link_libraries(ids_lab PUBLIC ids_app)

option(IDS_BUILD_UI "Build SDL2 UI" ON)

add_executable(ids ${IDS_INSPECTOR_ROOT}/main.cpp)
target_link_libraries(ids PRIVATE ids_app)

if(IDS_BUILD_UI)
  set(SDL2_LOCAL_ROOT "${CMAKE_SOURCE_DIR}/include/sdl2")
  find_package(SDL2 CONFIG QUIET)
  find_package(SDL2_ttf CONFIG QUIET)

  if(NOT SDL2_FOUND)
    find_path(SDL2_INCLUDE_DIR SDL.h
      HINTS "${SDL2_LOCAL_ROOT}/include/SDL2" "${SDL2_LOCAL_ROOT}/include")
    find_library(SDL2_LIBRARY NAMES SDL2 SDL2-static
      HINTS "${SDL2_LOCAL_ROOT}/lib/x64" "${SDL2_LOCAL_ROOT}/lib")
    if(SDL2_INCLUDE_DIR AND SDL2_LIBRARY)
      add_library(SDL2::SDL2 UNKNOWN IMPORTED)
      set_target_properties(SDL2::SDL2 PROPERTIES
        IMPORTED_LOCATION "${SDL2_LIBRARY}"
        INTERFACE_INCLUDE_DIRECTORIES "${SDL2_INCLUDE_DIR}")
      set(SDL2_FOUND TRUE)
    endif()
  endif()

  if(NOT SDL2_ttf_FOUND AND SDL2_FOUND)
    find_path(SDL2_TTF_INCLUDE_DIR SDL_ttf.h
      HINTS "${SDL2_LOCAL_ROOT}/include/SDL2" "${SDL2_LOCAL_ROOT}/include")
    find_library(SDL2_TTF_LIBRARY NAMES SDL2_ttf SDL2_ttf-static
      HINTS "${SDL2_LOCAL_ROOT}/lib/x64" "${SDL2_LOCAL_ROOT}/lib")
    if(SDL2_TTF_INCLUDE_DIR AND SDL2_TTF_LIBRARY)
      add_library(SDL2_ttf::SDL2_ttf UNKNOWN IMPORTED)
      set_target_properties(SDL2_ttf::SDL2_ttf PROPERTIES
        IMPORTED_LOCATION "${SDL2_TTF_LIBRARY}"
        INTERFACE_INCLUDE_DIRECTORIES "${SDL2_TTF_INCLUDE_DIR}"
        INTERFACE_LINK_LIBRARIES "SDL2::SDL2")
      set(SDL2_ttf_FOUND TRUE)
    endif()
  endif()

  if(NOT SDL2_FOUND OR NOT SDL2_ttf_FOUND)
    include(FetchContent)
    set(SDL_SHARED OFF CACHE BOOL "" FORCE)
    set(SDL_STATIC ON CACHE BOOL "" FORCE)
    set(SDL_TEST OFF CACHE BOOL "" FORCE)
    set(SDL2_DISABLE_INSTALL ON CACHE BOOL "" FORCE)
    FetchContent_Declare(SDL2
      GIT_REPOSITORY https://github.com/libsdl-org/SDL.git
      GIT_TAG release-2.30.10
      GIT_SHALLOW TRUE)
    FetchContent_MakeAvailable(SDL2)
    set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
    set(SDL2TTF_SAMPLES OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(SDL2_ttf
      GIT_REPOSITORY https://github.com/libsdl-org/SDL_ttf.git
      GIT_TAG release-2.22.0
      GIT_SHALLOW TRUE)
    FetchContent_MakeAvailable(SDL2_ttf)
  endif()

  add_library(ids_ui
    ${IDS_SRC_ROOT}/ui/alertFormat.cpp
    ${IDS_SRC_ROOT}/ui/sdlUi.cpp
    ${IDS_SRC_ROOT}/ui/textRenderer.cpp
  )
  target_include_directories(ids_ui PUBLIC ${IDS_HEADERS_ROOT})
  target_compile_definitions(ids_ui PUBLIC IDS_HAS_SDL_UI)
  if(TARGET SDL2::SDL2-static)
    set(_ids_sdl2_target SDL2::SDL2-static)
  else()
    set(_ids_sdl2_target SDL2::SDL2)
  endif()
  if(TARGET SDL2_ttf::SDL2_ttf-static)
    set(_ids_sdl2_ttf_target SDL2_ttf::SDL2_ttf-static)
  else()
    set(_ids_sdl2_ttf_target SDL2_ttf::SDL2_ttf)
  endif()
  target_link_libraries(ids_ui PUBLIC ids_app ${_ids_sdl2_target} ${_ids_sdl2_ttf_target})
  target_compile_definitions(ids PRIVATE IDS_HAS_SDL_UI)
  target_link_libraries(ids PRIVATE ids_ui)

  set(ENEMY_CORE_SOURCES
    ${ENEMY_SRC_ROOT}/attacks/attack_catalog.cpp
    ${ENEMY_SRC_ROOT}/attacks/all_scenario.cpp
    ${ENEMY_SRC_ROOT}/attacks/nids/syn_flood.cpp
    ${ENEMY_SRC_ROOT}/attacks/nids/port_scan.cpp
    ${ENEMY_SRC_ROOT}/attacks/nids/tcp_rst.cpp
    ${ENEMY_SRC_ROOT}/attacks/nids/arp_gateway.cpp
    ${ENEMY_SRC_ROOT}/attacks/nids/arp_conflict.cpp
    ${ENEMY_SRC_ROOT}/attacks/hips/arp_table_conflict.cpp
    ${ENEMY_SRC_ROOT}/attacks/hips/dhcp_mismatch.cpp
    ${ENEMY_SRC_ROOT}/lab/enemy_lab.cpp
    ${IDS_SRC_ROOT}/lab/labPipeClient.cpp
    ${ENEMY_SRC_ROOT}/core/cli.cpp
    ${ENEMY_SRC_ROOT}/core/console.cpp
    ${ENEMY_SRC_ROOT}/core/logging.cpp
    ${ENEMY_SRC_ROOT}/core/runner.cpp
    ${ENEMY_SRC_ROOT}/core/winsock.cpp
    ${ENEMY_SRC_ROOT}/net/iface.cpp
    ${ENEMY_SRC_ROOT}/net/ipv4.cpp
    ${ENEMY_SRC_ROOT}/packet/checksum.cpp
    ${ENEMY_SRC_ROOT}/packet/frames.cpp
  )
  add_library(enemy_core ${ENEMY_CORE_SOURCES})
  target_include_directories(enemy_core PUBLIC ${ENEMY_HEADERS_ROOT} ${IDS_HEADERS_ROOT}
                                         ${NPCAP_INCLUDE_DIR})
  target_link_libraries(enemy_core PUBLIC ids_lab ${NPCAP_WPCAP_LIBRARY} ${NPCAP_PACKET_LIBRARY}
                                         ws2_32 iphlpapi)

  add_executable(ids_enemy
    ${IDS_ENEMY_ROOT}/main.cpp
    ${ENEMY_SRC_ROOT}/ui/enemy_ui.cpp
    ${IDS_SRC_ROOT}/ui/textRenderer.cpp
  )
  target_include_directories(ids_enemy PRIVATE ${ENEMY_HEADERS_ROOT} ${IDS_HEADERS_ROOT})
  target_compile_definitions(ids_enemy PRIVATE IDS_ENEMY_HAS_UI)
  target_link_libraries(ids_enemy PRIVATE enemy_core ${_ids_sdl2_target} ${_ids_sdl2_ttf_target})
  add_custom_command(TARGET ids_enemy POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_directory
            ${CMAKE_SOURCE_DIR}/config $<TARGET_FILE_DIR:ids_enemy>/config)
  set_target_properties(ids_enemy PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
else()
  set(ENEMY_CORE_SOURCES
    ${ENEMY_SRC_ROOT}/attacks/attack_catalog.cpp
    ${ENEMY_SRC_ROOT}/attacks/all_scenario.cpp
    ${ENEMY_SRC_ROOT}/attacks/nids/syn_flood.cpp
    ${ENEMY_SRC_ROOT}/attacks/nids/port_scan.cpp
    ${ENEMY_SRC_ROOT}/attacks/nids/tcp_rst.cpp
    ${ENEMY_SRC_ROOT}/attacks/nids/arp_gateway.cpp
    ${ENEMY_SRC_ROOT}/attacks/nids/arp_conflict.cpp
    ${ENEMY_SRC_ROOT}/attacks/hips/arp_table_conflict.cpp
    ${ENEMY_SRC_ROOT}/attacks/hips/dhcp_mismatch.cpp
    ${ENEMY_SRC_ROOT}/lab/enemy_lab.cpp
    ${IDS_SRC_ROOT}/lab/labPipeClient.cpp
    ${ENEMY_SRC_ROOT}/core/cli.cpp
    ${ENEMY_SRC_ROOT}/core/console.cpp
    ${ENEMY_SRC_ROOT}/core/logging.cpp
    ${ENEMY_SRC_ROOT}/core/runner.cpp
    ${ENEMY_SRC_ROOT}/core/winsock.cpp
    ${ENEMY_SRC_ROOT}/net/iface.cpp
    ${ENEMY_SRC_ROOT}/net/ipv4.cpp
    ${ENEMY_SRC_ROOT}/packet/checksum.cpp
    ${ENEMY_SRC_ROOT}/packet/frames.cpp
  )
  add_library(enemy_core ${ENEMY_CORE_SOURCES})
  target_include_directories(enemy_core PUBLIC ${ENEMY_HEADERS_ROOT} ${IDS_HEADERS_ROOT}
                                         ${NPCAP_INCLUDE_DIR})
  target_link_libraries(enemy_core PUBLIC ids_lab ${NPCAP_WPCAP_LIBRARY} ${NPCAP_PACKET_LIBRARY}
                                         ws2_32 iphlpapi)
  add_executable(ids_enemy ${IDS_ENEMY_ROOT}/main.cpp)
  target_include_directories(ids_enemy PRIVATE ${ENEMY_HEADERS_ROOT} ${IDS_HEADERS_ROOT})
  target_link_libraries(ids_enemy PRIVATE enemy_core)
  add_custom_command(TARGET ids_enemy POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_directory
            ${CMAKE_SOURCE_DIR}/config $<TARGET_FILE_DIR:ids_enemy>/config)
  set_target_properties(ids_enemy PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
endif()

set_target_properties(ids PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
add_custom_command(TARGET ids POST_BUILD
  COMMAND ${CMAKE_COMMAND} -E copy_directory
          ${CMAKE_SOURCE_DIR}/config $<TARGET_FILE_DIR:ids>/config)

enable_testing()

add_executable(ids_packet_parser_test tests/packet_parser_test.cpp)
target_include_directories(ids_packet_parser_test PRIVATE ${IDS_HEADERS_ROOT})
target_link_libraries(ids_packet_parser_test PRIVATE ids_parsers ids_core)

add_executable(ids_arp_detector_test tests/arp_detector_test.cpp)
target_include_directories(ids_arp_detector_test PRIVATE ${IDS_HEADERS_ROOT})
target_link_libraries(ids_arp_detector_test PRIVATE ids_parsers ids_detection ids_core ids_reactions)

add_test(NAME ids_packet_parser_test COMMAND ids_packet_parser_test)
add_test(NAME ids_arp_detector_test COMMAND ids_arp_detector_test)
