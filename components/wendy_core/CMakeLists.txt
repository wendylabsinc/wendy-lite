idf_component_register(
    SRCS "src/wendy_core.c" "src/wendy_core_wdt.c"
    INCLUDE_DIRS "include"
    REQUIRES wendy_native_api wendy_conf wendy_stdio wendy_usj wendy_wifi wendy_ble nvs_flash esp_partition app_update
    PRIV_REQUIRES esp_hal_wdt wendy_pki wendy_net_peer wendy_sensor_link wendy_display esp_driver_tsens
)

if(CONFIG_IDF_TARGET_ESP32P4)
    target_sources(${COMPONENT_LIB} PRIVATE "src/wendy_p4_spm_reservation.c")
    # Pull the reservation object out of the component archive before KEEP
    # retains its entry in the ESP-IDF heap reservation table.
    # Match the word boundary that ESP-IDF uses when rounding the end of
    # its static SPM reservation up.
    target_link_options(${COMPONENT_LIB} INTERFACE
        "LINKER:-u,wendy_p4_spm_reservation"
        "LINKER:--defsym,wendy_p4_spm_heap_start=(_spm_data_end+3)&~3"
    )
endif()

# Integration test fixture: SoC temperature as a SensorLink channel.
if(CONFIG_WENDY_NET_TEST_SENSOR_SERVICE)
    target_sources(${COMPONENT_LIB} PRIVATE "src/wendy_core_sensor_probe.c")
endif()

if(CONFIG_IDF_TARGET_ESP32P4 AND CONFIG_ESP_HOSTED_CP_TARGET_ESP32C6 AND
   CONFIG_WENDY_WIFI_ENABLED AND NOT CMAKE_BUILD_EARLY_EXPANSION)
    idf_component_optional_requires(PRIVATE espressif__esp_hosted)
    target_sources(${COMPONENT_LIB} PRIVATE "src/hosted_companion.c")
endif()

# Fail the configure step if the PSRAM throughput profile is enabled with
# unsupported or stale settings. It is here, not in the top-level
# CMakeLists.txt, so that native apps (which use wendy_core) also run it.
include("${CMAKE_CURRENT_LIST_DIR}/network_profile.cmake")
wendy_check_network_profile()

# ESP32-S31 support starts with ESP-IDF 6.1. This check is here, not in the
# wendy-lite top-level CMakeLists.txt, so that native apps also run it.
if(IDF_TARGET STREQUAL "esp32s31"
        AND "${IDF_VERSION_MAJOR}.${IDF_VERSION_MINOR}" VERSION_LESS "6.1")
    message(FATAL_ERROR "ESP32-S31 requires ESP-IDF 6.1 or newer. Use idf.py --preview with ESP-IDF 6.1.")
endif()
