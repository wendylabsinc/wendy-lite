# The API that native apps use. Wendy Sensor (wendy_sensor.h) exposes the
# SensorLink functions of wendy_com.
idf_component_register(
    SRCS "src/wendy_sensor.c"
    INCLUDE_DIRS "include"
    # wendy_sensor.h includes wendy_com.h and wendy_com_sensor.h.
    REQUIRES wendy_com
    # wendy_server_set_caps() when CONFIG_WENDY_WIFI_ENABLED is set.
    # pthread: the lock in wendy_sensor_stream_begin().
    PRIV_REQUIRES wendy_server log pthread
)
