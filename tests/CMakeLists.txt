foreach(test_target_spec
    "flowprobe_windows_tests|test_config_and_engine.cpp|flowprobe_windows_unit_tests"
    "flowprobe_windows_packet_tests|test_packet_architecture.cpp|flowprobe_windows_packet_tests"
    "flowprobe_windows_parser_tests|test_packet_parser.cpp|flowprobe_windows_parser_tests"
    "flowprobe_windows_flow_detection_tests|test_flow_and_detection.cpp|flowprobe_windows_flow_detection_tests"
    "flowprobe_windows_snapshot_tests|test_dashboard_snapshot.cpp|flowprobe_windows_snapshot_tests"
    "flowprobe_windows_engine_pcap_tests|test_engine_and_pcap.cpp|flowprobe_windows_engine_pcap_tests"
)
    string(REPLACE "|" ";" _parts "${test_target_spec}")
    list(GET _parts 0 _exe)
    list(GET _parts 1 _src)
    list(GET _parts 2 _name)

    add_executable(${_exe} ${_src})
    target_link_libraries(${_exe} PRIVATE flowprobe_windows_core)
    flowprobe_configure_warnings(${_exe})
    flowprobe_copy_npcap_dll(${_exe})
    add_test(NAME ${_name} COMMAND ${_exe})
endforeach()
