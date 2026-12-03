# esp_cam_sensor gives esp_ipa the OV5647 tuning file. The IMX219 driver does
# not, and without a tuning file esp_video starts the camera without the ISP
# pipeline controller (no auto exposure, no white balance). esp_ipa reads this
# property when its own CMakeLists.txt runs, so set it here, not deferred.
if(CONFIG_WENDY_FIREBEETLE_CAMERA_IMX219)
    idf_component_get_property(wendy_imx_dir mushbraindave__esp_cam_sensor_imx COMPONENT_DIR)
    idf_build_set_property(ESP_IPA_JSON_CONFIG_FILE_PATH
        "${wendy_imx_dir}/sensors/imx219/cfg/imx219_default.json" APPEND)
endif()
