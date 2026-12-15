idf_build_get_property(blink_target IDF_TARGET)
set(blink_sources "main.c")
set(blink_private_requires)
if(blink_target MATCHES "^esp32c(5|6|61)$")
    list(APPEND blink_sources "rgb_led.c")
elseif(blink_target STREQUAL "esp32p4" OR blink_target STREQUAL "esp32s3")
    list(APPEND blink_private_requires esp_driver_gpio)
endif()

idf_component_register(SRCS ${blink_sources}
                    INCLUDE_DIRS "."
                    REQUIRES wendy_core
                    PRIV_REQUIRES ${blink_private_requires})
