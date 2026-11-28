cmake_minimum_required(VERSION 3.29)
set(WENDY_LITE_PATH "${CMAKE_CURRENT_LIST_DIR}/../..")
set(EXTRA_COMPONENT_DIRS "${WENDY_LITE_PATH}/components")
set(IDF_TARGET "esp32p4" CACHE STRING "FireBeetle chip")
file(MAKE_DIRECTORY "${CMAKE_BINARY_DIR}/camera-config")
file(WRITE "${CMAKE_BINARY_DIR}/camera-config/paths.defaults"
    "CONFIG_PARTITION_TABLE_CUSTOM_FILENAME=\"${WENDY_LITE_PATH}/partitions.ota.16mb.csv\"\n")
set(SDKCONFIG_DEFAULTS
    "${WENDY_LITE_PATH}/sdkconfig.defaults"
    "${WENDY_LITE_PATH}/boards/dfr1172_firebeetle_native.defaults"
    "${WENDY_LITE_PATH}/boards/dfr1172_firebeetle_camera.defaults"
    "${CMAKE_BINARY_DIR}/camera-config/paths.defaults")
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
idf_build_set_property(MINIMAL_BUILD ON)
project(firebeetle_camera)
