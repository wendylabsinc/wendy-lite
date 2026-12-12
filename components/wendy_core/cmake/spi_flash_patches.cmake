# Backport Espressif's SPM stack check to a build-local cache_utils.c. Keep
# IDF's cache-disable safety assertion and the installed SDK unchanged.
function(wendy_core_patch_spi_flash)
    if(NOT CONFIG_IDF_TARGET_ESP32P4 OR CONFIG_FREERTOS_UNICORE OR
       CONFIG_APP_BUILD_TYPE_PURE_RAM_APP)
        return()
    endif()
    if(NOT COMMAND wendy_prepare_patched_tree)
        idf_component_get_property(pki_dir wendy_pki COMPONENT_DIR)
        include("${pki_dir}/cmake/pqc_patches.cmake")
    endif()
    idf_component_get_property(source spi_flash COMPONENT_DIR)
    set(destination "${CMAKE_BINARY_DIR}/wendy_patched/spi_flash")
    get_filename_component(patch "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../patches/idf-spi-flash-spm-stack.patch" ABSOLUTE)
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
        "${source}/cache_utils.c" "${patch}")

    # A newer IDF may already contain this upstream fix. Recognize the exact
    # backport in reverse; unknown source layouts must still fail configuration.
    find_package(Git REQUIRED)
    get_filename_component(parent "${source}" DIRECTORY)
    execute_process(COMMAND "${CMAKE_COMMAND}" -E env
        --unset=GIT_DIR --unset=GIT_WORK_TREE "GIT_CEILING_DIRECTORIES=${parent}"
        "${GIT_EXECUTABLE}" apply --check --reverse --no-index "${patch}"
        WORKING_DIRECTORY "${source}" RESULT_VARIABLE fixed
        OUTPUT_QUIET ERROR_QUIET)
    if(fixed EQUAL 0)
        return()
    endif()
    wendy_prepare_patched_tree("${source}" "${destination}" "${patch}")

    # Redirect only this translation unit. The other spi_flash sources retain
    # their original paths and source properties (especially cache-off flags).
    get_target_property(source_dir __idf_spi_flash SOURCE_DIR)
    get_target_property(sources __idf_spi_flash SOURCES)
    set(updated)
    set(replaced FALSE)
    foreach(item IN LISTS sources)
        get_filename_component(absolute "${item}" ABSOLUTE BASE_DIR "${source_dir}")
        if(absolute STREQUAL "${source}/cache_utils.c" OR
           absolute STREQUAL "${destination}/cache_utils.c")
            list(APPEND updated "${destination}/cache_utils.c")
            set(replaced TRUE)
        else()
            list(APPEND updated "${item}")
        endif()
    endforeach()
    if(NOT replaced)
        message(FATAL_ERROR "Cannot locate spi_flash/cache_utils.c in the ESP-IDF target; review the SPM stack backport")
    endif()
    foreach(property COMPILE_FLAGS COMPILE_OPTIONS COMPILE_DEFINITIONS INCLUDE_DIRECTORIES)
        get_source_file_property(value "${source}/cache_utils.c"
            TARGET_DIRECTORY __idf_spi_flash ${property})
        if(NOT value STREQUAL "NOTFOUND")
            set_source_files_properties("${destination}/cache_utils.c"
                TARGET_DIRECTORY __idf_spi_flash PROPERTIES ${property} "${value}")
        endif()
    endforeach()
    set_property(TARGET __idf_spi_flash PROPERTY SOURCES "${updated}")
endfunction()
