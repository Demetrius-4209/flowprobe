add_executable(flowprobe_pcap_gen
    pcap_generator.cpp
)

flowprobe_configure_warnings(flowprobe_pcap_gen)

add_executable(flowprobe_pcap_replay
    pcap_replay.cpp
)

target_link_libraries(flowprobe_pcap_replay
    PRIVATE
        flowprobe_windows_core
        Npcap::Packet
)

flowprobe_configure_warnings(flowprobe_pcap_replay)
flowprobe_copy_npcap_dll(flowprobe_pcap_replay)
