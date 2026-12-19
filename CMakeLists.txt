cmake_minimum_required(VERSION 3.24)

project(flowprobe-windows
    VERSION 0.1.0
    DESCRIPTION "Windows-native C++20 passive DNS network analyzer"
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT WIN32)
    message(FATAL_ERROR "flowprobe-windows targets Windows 10/11 only.")
endif()

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")

# Fail clearly when NPCAP_SDK / Npcap SDK is missing
find_package(Npcap REQUIRED)

function(flowprobe_configure_warnings target_name)
    if(MSVC)
        target_compile_options(${target_name} PRIVATE
            /W4
            /permissive-
            /Zc:__cplusplus
            /EHsc
        )
        if(CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
            target_compile_options(${target_name} PRIVATE
                -Wno-c++98-compat
                -Wno-c++98-compat-pedantic
            )
        endif()
    endif()
endfunction()

function(flowprobe_copy_npcap_dll target_name)
    if(NPCAP_PACKET_DLL AND EXISTS "${NPCAP_PACKET_DLL}")
        add_custom_command(TARGET ${target_name} POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "${NPCAP_PACKET_DLL}"
                "$<TARGET_FILE_DIR:${target_name}>/Packet.dll"
            COMMENT "Copying Packet.dll beside $<TARGET_FILE_NAME:${target_name}>"
        )
    endif()
endfunction()

add_library(flowprobe_windows_core STATIC
    src/version.cpp
    src/config.cpp
    src/logging.cpp
    src/console.cpp
    src/engine.cpp
    src/packet_pool.cpp
    src/capture_engine.cpp
    src/packet_parser.cpp
    src/flow_table.cpp
    src/dns_detector.cpp
    src/dashboard.cpp
    src/pcap_reader.cpp
)

target_include_directories(flowprobe_windows_core
    PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}/include"
)

target_link_libraries(flowprobe_windows_core
    PUBLIC
        Npcap::Packet
)

target_compile_definitions(flowprobe_windows_core
    PUBLIC
        WIN32_LEAN_AND_MEAN
        NOMINMAX
        UNICODE
        _UNICODE
        _WIN32_WINNT=0x0A00
)

flowprobe_configure_warnings(flowprobe_windows_core)

add_executable(flowprobe-windows
    src/main.cpp
)

target_link_libraries(flowprobe-windows
    PRIVATE
        flowprobe_windows_core
)

flowprobe_configure_warnings(flowprobe-windows)
flowprobe_copy_npcap_dll(flowprobe-windows)

include(CTest)
if(BUILD_TESTING)
    add_subdirectory(tests)
endif()

add_subdirectory(tools)
