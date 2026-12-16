#include "heap_memory_layout.h"
#include "soc/soc.h"

extern char wendy_p4_spm_heap_start[];

/* ESP-IDF reserves the preceding SPM for statically linked code and data.
 * Reserve the rest before heap initialization so neither malloc nor
 * FreeRTOS task stacks can use SPM.
 */
__attribute__((section(".reserved_memory_address"), used))
const soc_reserved_region_t wendy_p4_spm_reservation = {
    .start = (intptr_t)wendy_p4_spm_heap_start,
    .end = SOC_SPM_HIGH,
};
