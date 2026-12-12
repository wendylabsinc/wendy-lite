# Native apps must receive the same IDF correction as the stock firmware.
# Wait until spi_flash has registered its target and per-source compiler flags.
include("${CMAKE_CURRENT_LIST_DIR}/cmake/spi_flash_patches.cmake")
cmake_language(DEFER DIRECTORY "${CMAKE_SOURCE_DIR}" CALL wendy_core_patch_spi_flash)
