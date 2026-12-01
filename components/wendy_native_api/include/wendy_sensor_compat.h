#pragma once

/// Deprecated names, for native apps written for the wendy_core_sensor_* API.
/// They map to the Wendy Sensor API. New code includes wendy_sensor.h and
/// uses the wendy_sensor_* names.

#include "wendy_sensor.h"

#define wendy_core_register_sensor_link_source wendy_sensor_register_source

#define wendy_core_sensor_result wendy_sensor_result
#define WENDY_CORE_SENSOR_OK WENDY_SENSOR_OK
#define WENDY_CORE_SENSOR_BUSY WENDY_SENSOR_BUSY
#define WENDY_CORE_SENSOR_BAD_ARG WENDY_SENSOR_BAD_ARG

typedef wendy_sensor_done_t wendy_core_sensor_done_t;

#define wendy_core_sensor_stream_begin wendy_sensor_stream_begin
#define wendy_core_sensor_stream_push wendy_sensor_stream_push
#define wendy_core_sensor_stream_try_push wendy_sensor_stream_try_push
#define wendy_core_sensor_stream_end wendy_sensor_stream_end
