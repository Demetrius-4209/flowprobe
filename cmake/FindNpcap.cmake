#[=======================================================================[.rst:
FindNpcap
---------

Finds the Npcap SDK (Packet32.h, Packet.lib, and optional Packet.dll) on Windows.

Search order:
  1. NPCAP_SDK CMake cache variable
  2. NPCAP_SDK environment variable ($ENV{NPCAP_SDK})
  3. NPCAP_SDK_DIR CMake/env fallback
  4. C:/npcap-sdk and C:/Program Files/Npcap/SDK

Imported Targets:
  Npcap::Packet
#]=======================================================================]

include(FindPackageHandleStandardArgs)

set(NPCAP_SDK "" CACHE PATH "Path to the Npcap SDK root directory")

set(_npcap_hints
    "${NPCAP_SDK}"
    "$ENV{NPCAP_SDK}"
    "${NPCAP_SDK_DIR}"
    "$ENV{NPCAP_SDK_DIR}"
    "C:/npcap-sdk"
    "C:/Program Files/Npcap/SDK"
)

find_path(NPCAP_INCLUDE_DIR
    NAMES Packet32.h
    HINTS ${_npcap_hints}
    PATH_SUFFIXES Include include
)

if(CMAKE_SIZEOF_VOID_P EQUAL 8)
    set(_npcap_lib_suffixes Lib/x64 lib/x64 Lib lib)
    set(_npcap_bin_suffixes Bin/x64 bin/x64 Bin bin Lib/x64 Lib)
else()
    set(_npcap_lib_suffixes Lib lib)
    set(_npcap_bin_suffixes Bin bin Lib)
endif()

find_library(NPCAP_PACKET_LIBRARY
    NAMES Packet
    HINTS ${_npcap_hints}
    PATH_SUFFIXES ${_npcap_lib_suffixes}
)

find_file(NPCAP_PACKET_DLL
    NAMES Packet.dll
    HINTS ${_npcap_hints} "C:/Windows/System32/Npcap"
    PATH_SUFFIXES ${_npcap_bin_suffixes}
)

find_package_handle_standard_args(Npcap
    REQUIRED_VARS NPCAP_PACKET_LIBRARY NPCAP_INCLUDE_DIR
    FAIL_MESSAGE
        "Npcap SDK not found. Set the NPCAP_SDK environment variable or pass -DNPCAP_SDK=C:/path/to/npcap-sdk."
)

if(Npcap_FOUND AND NOT TARGET Npcap::Packet)
    add_library(Npcap::Packet UNKNOWN IMPORTED)
    set_target_properties(Npcap::Packet PROPERTIES
        IMPORTED_LOCATION "${NPCAP_PACKET_LIBRARY}"
        INTERFACE_INCLUDE_DIRECTORIES "${NPCAP_INCLUDE_DIR}"
    )
endif()

mark_as_advanced(NPCAP_INCLUDE_DIR NPCAP_PACKET_LIBRARY NPCAP_PACKET_DLL)
