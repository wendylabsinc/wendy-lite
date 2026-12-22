idf_component_register(SRCS "src/tcp.c" "src/binary.c" "src/memory.c" "src/runtime_memory.c" "src/task.c" INCLUDE_DIRS "include" REQUIRES lwip heap freertos PRIV_REQUIRES esp_system)
