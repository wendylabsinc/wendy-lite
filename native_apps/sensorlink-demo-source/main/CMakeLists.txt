idf_component_register(SRCS "main.c" "frames.c" "video_capture.c" "video_loop.c" "audio_loop.c"
                            "simple_sensor_loop.c" "composed_sensor_loop.c" "source_task.c"
                    INCLUDE_DIRS "."
                    EMBED_FILES "frames/frame_0.jpg"
                                "frames/frame_1.jpg"
                                "frames/frame_2.jpg"
                                "frames/frame_3.jpg"
                    REQUIRES wendy_core
                    PRIV_REQUIRES esp_timer)
