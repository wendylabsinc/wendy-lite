#error "Intentional Wendy Lite compilation failure for CLI testing"

#include "wendy_core.h"

#if CONFIG_WENDY_KORVO_BENCHMARK
#include "wendy_benchmark.h"
#endif

/*
 * READ THIS BEFORE YOU ADD CODE HERE (engineers and AI agents).
 *
 * Only the Wendy Lite firmware uses this app_main(). A native Wendy app has
 * its own app_main() and calls only wendy_core_init(), so code here never
 * runs in native apps.
 *
 * Put every start step (PKI, SensorLink, display, Wendy Net, BLE, Wi-Fi,
 * services, ...) in wendy_core_init() (components/wendy_core), so that the
 * firmware and the native apps start the same way. Nothing may come before
 * wendy_core_init(). Only steps that make no sense in a native app stay here,
 * after wendy_core_init(): today, the Korvo-1 benchmark.
 */
void app_main(void)
{
    ESP_ERROR_CHECK(wendy_core_init());
#if CONFIG_WENDY_KORVO_BENCHMARK
    ESP_ERROR_CHECK(wendy_benchmark_start());
#endif
}
