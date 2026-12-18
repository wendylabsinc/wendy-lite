idf_component_register(SRCS "main.c" REQUIRES wendy_pki esp_timer mbedtls)

# Only public material goes into the image. The signing keys die with the generator.
set(fixtures "${CMAKE_CURRENT_BINARY_DIR}/fixtures.h")
add_custom_command(OUTPUT "${fixtures}"
    COMMAND "${PYTHON}" "${CMAKE_CURRENT_SOURCE_DIR}/../vectors.py" generate "${fixtures}"
    DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/../vectors.py" VERBATIM)
target_sources(${COMPONENT_LIB} PRIVATE "${fixtures}")
target_include_directories(${COMPONENT_LIB} PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
