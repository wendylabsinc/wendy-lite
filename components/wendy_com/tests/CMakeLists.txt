cmake_minimum_required(VERSION 3.16)
project(wendy_com_sensor_test C)
set(CMAKE_C_STANDARD 11)
enable_testing()
find_package(Threads REQUIRED)
add_executable(service_description_success_test service_description_success_test.c ../src/wendy_com_service.c)
target_include_directories(service_description_success_test PRIVATE ../include
    ../../wendy_conf/include ../../nanopb ../../wendy_pki/tests/stubs)
target_compile_options(service_description_success_test PRIVATE -UNDEBUG -Wall -Wextra -Werror)
add_test(NAME service_description_success COMMAND service_description_success_test)

add_executable(sensor_stream_test sensor_stream_test.c ../src/wendy_com_sensor.c
    ../../wendy_native_api/src/wendy_sensor.c ../src/sensorlink.pb.c
    ../../nanopb/pb_common.c ../../nanopb/pb_encode.c ../../nanopb/pb_decode.c)
target_include_directories(sensor_stream_test PRIVATE sensor_stubs ../include
    ../../wendy_native_api/include ../../nanopb)
target_compile_options(sensor_stream_test PRIVATE -UNDEBUG -Wall -Wextra -Werror
    -Wno-unused-parameter)
target_link_libraries(sensor_stream_test PRIVATE Threads::Threads)
foreach(scenario parallel independent_links busy cancel cancel_deferred disconnect
        link_failure core_queue core_parallel core_begin_race timed sample_time)
    add_test(NAME sensor_stream_${scenario} COMMAND sensor_stream_test ${scenario})
    set_tests_properties(sensor_stream_${scenario} PROPERTIES TIMEOUT 10)
endforeach()

add_executable(sensor_stream_coalesced_test sensor_stream_test.c ../src/wendy_com_sensor.c
    ../../wendy_native_api/src/wendy_sensor.c ../src/sensorlink.pb.c
    ../../nanopb/pb_common.c ../../nanopb/pb_encode.c ../../nanopb/pb_decode.c)
target_include_directories(sensor_stream_coalesced_test PRIVATE sensor_stubs ../include
    ../../wendy_native_api/include ../../nanopb)
target_compile_definitions(sensor_stream_coalesced_test PRIVATE CONFIG_WENDY_SENSOR_LINK_XIAO_ESP32S3=1)
target_compile_options(sensor_stream_coalesced_test PRIVATE -UNDEBUG -Wall -Wextra -Werror -Wno-unused-parameter)
target_link_libraries(sensor_stream_coalesced_test PRIVATE Threads::Threads)
foreach(scenario parallel independent_links busy cancel cancel_deferred disconnect link_failure core_queue core_parallel core_begin_race timed)
    add_test(NAME sensor_coalesced_${scenario} COMMAND sensor_stream_coalesced_test ${scenario})
    set_tests_properties(sensor_coalesced_${scenario} PROPERTIES TIMEOUT 10)
endforeach()

add_executable(routed_stream_success_test routed_stream_success_test.c usb_mesh_sim.c ../src/wendy_com_stdio_pump.c ../src/wendy_com_usb_mesh.c ../src/wendy_com_uart.c
    ../../wendy_net_peer/src/topology_record.c
    ../src/wendy_com_msg.pb.c ../src/wendy_com_response.c
    ../src/topology.pb.c ../src/references.pb.c ../src/leadership.pb.c ../src/sensorlink.pb.c
    ../../nanopb/pb_common.c ../../nanopb/pb_encode.c ../../nanopb/pb_decode.c)
target_include_directories(routed_stream_success_test PRIVATE stubs ../../wendy_pki/tests/stubs
    ../include ../../wendy_pki/include ../../wendy_conf/include ../../wendy_stdio/include ../../nanopb ../../wendy_net_common/include)
target_compile_definitions(routed_stream_success_test PRIVATE CONFIG_WENDY_NET_USB=1 CONFIG_WENDY_COM_TASK_PRIORITY=1
    CONFIG_WENDY_COM_TASK_CORE_AFFINITY=0)
target_compile_options(routed_stream_success_test PRIVATE -UNDEBUG -Wall -Wextra -Werror
    -Wno-unused-parameter -Wno-unused-function)
target_include_directories(routed_stream_success_test PRIVATE ../../wendy_stdio/tests/stubs)
target_link_libraries(routed_stream_success_test PRIVATE Threads::Threads)
add_test(NAME routed_stream_success COMMAND routed_stream_success_test)
set_tests_properties(routed_stream_success PROPERTIES TIMEOUT 10)

add_executable(topology_codec_success_test topology_codec_success_test.c
    ../../wendy_net_peer/src/topology_record.c
    ../src/wendy_com_msg.pb.c ../src/wendy_com_response.c
    ../src/topology.pb.c ../src/references.pb.c ../src/leadership.pb.c ../src/sensorlink.pb.c
    ../../nanopb/pb_common.c ../../nanopb/pb_encode.c ../../nanopb/pb_decode.c)
target_include_directories(topology_codec_success_test PRIVATE ../include ../../nanopb ../../wendy_net_common/include)
target_compile_options(topology_codec_success_test PRIVATE -UNDEBUG -Wall -Wextra -Werror)
add_test(NAME topology_codec_success COMMAND topology_codec_success_test "${CMAKE_CURRENT_LIST_DIR}/fixtures/topology_page.hex")

# Run the lifecycle and fairness cases with a slow transport's message budget.
foreach(target sensor_stream_test sensor_stream_coalesced_test)
    foreach(scenario parallel independent_links busy cancel cancel_deferred disconnect
            link_failure core_queue core_parallel timed)
        add_test(NAME ${target}_slow_${scenario} COMMAND ${target} ${scenario} slow)
        set_tests_properties(${target}_slow_${scenario} PROPERTIES TIMEOUT 10)
    endforeach()
    add_test(NAME ${target}_mixed_links COMMAND ${target} independent_links mixed)
endforeach()

add_executable(hosted_companion_test ../../wendy_core/tests/hosted_companion_test.c
    ../../wendy_core/src/hosted_companion.c)
target_include_directories(hosted_companion_test PRIVATE ../../wendy_core/src
    ../../wendy_core/tests/hosted_stubs ../../wendy_pki/tests/stubs ../include ../../nanopb)
target_compile_options(hosted_companion_test PRIVATE -UNDEBUG -Wall -Wextra -Werror)
add_test(NAME hosted_companion COMMAND hosted_companion_test)

add_executable(wendy_com_permissions_test permissions_test.c
    ../src/wendy_com_msg.pb.c ../src/wendy_com_response.c
    ../src/topology.pb.c ../src/references.pb.c ../src/leadership.pb.c ../src/sensorlink.pb.c
    ../../nanopb/pb_common.c ../../nanopb/pb_encode.c ../../nanopb/pb_decode.c)
target_include_directories(wendy_com_permissions_test PRIVATE stubs ../../wendy_pki/tests/stubs
    ../include ../../wendy_pki/include ../../wendy_conf/include ../../wendy_stdio/include ../../nanopb)
target_compile_definitions(wendy_com_permissions_test PRIVATE CONFIG_WENDY_COM_TASK_PRIORITY=1
    CONFIG_WENDY_COM_TASK_CORE_AFFINITY=0)
# The link's eventfd wakeups and drains intentionally discard their counts.
target_compile_options(wendy_com_permissions_test PRIVATE -UNDEBUG -Wall -Wextra -Werror
    -Wno-unused-parameter -Wno-unused-function -Wno-unused-result)
add_test(NAME wendy_com_permissions COMMAND wendy_com_permissions_test)

add_executable(usb_mesh_test usb_mesh_test.c ../src/wendy_com_usb_mesh.c)
target_include_directories(usb_mesh_test PRIVATE ../include ../../wendy_stdio/tests/stubs)
target_compile_definitions(usb_mesh_test PRIVATE CONFIG_WENDY_NET_USB=1)
target_compile_options(usb_mesh_test PRIVATE -UNDEBUG -Wall -Wextra -Werror)
target_link_libraries(usb_mesh_test PRIVATE Threads::Threads)
add_test(NAME usb_mesh COMMAND usb_mesh_test)

add_executable(direct_links_test ../../wendy_net_peer/tests/direct_links_test.c
    ../../wendy_net_peer/src/mesh_topology.c ../src/topology.pb.c ../src/references.pb.c
    ../../nanopb/pb_common.c ../../nanopb/pb_encode.c ../../nanopb/pb_decode.c)
target_include_directories(direct_links_test PRIVATE ../include ../../nanopb
    ../../wendy_pki/tests/stubs ../../wendy_net_peer/src ../../wendy_net_common/include)
target_compile_options(direct_links_test PRIVATE -Wall -Wextra -Werror -UNDEBUG)
target_link_libraries(direct_links_test PRIVATE Threads::Threads)
add_test(NAME direct_links COMMAND direct_links_test)

add_executable(topology_rpc_test ../../wendy_net_peer/tests/topology_rpc_test.c
    ../../wendy_net_peer/src/mesh_topology.c ../src/wendy_com_msg.pb.c ../src/wendy_com_response.c
    ../src/topology.pb.c ../src/references.pb.c ../src/leadership.pb.c ../src/sensorlink.pb.c
    ../../nanopb/pb_common.c ../../nanopb/pb_encode.c ../../nanopb/pb_decode.c)
target_include_directories(topology_rpc_test PRIVATE stubs ../include ../../nanopb
    ../../wendy_net_peer/include ../../wendy_net_peer/src ../../wendy_net_common/include
    ../../wendy_pki/tests/stubs ../../wendy_pki/include ../../wendy_conf/include ../../wendy_stdio/include)
target_compile_options(topology_rpc_test PRIVATE -Wall -Wextra -Werror -Wno-unused-parameter -UNDEBUG)
target_link_libraries(topology_rpc_test PRIVATE Threads::Threads)
add_test(NAME topology_rpc COMMAND topology_rpc_test)
set_tests_properties(topology_rpc PROPERTIES TIMEOUT 10)
