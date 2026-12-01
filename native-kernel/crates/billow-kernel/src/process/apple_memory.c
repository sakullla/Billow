#include <mach/mach.h>
#include <stdint.h>

uint64_t billow_apple_footprint_bytes(uint64_t *peak) {
    task_vm_info_data_t info;
    mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
    kern_return_t status = task_info(mach_task_self(), TASK_VM_INFO,
                                     (task_info_t)&info, &count);
    if (status != KERN_SUCCESS || count < TASK_VM_INFO_REV1_COUNT) {
        return 0;
    }
    if (count >= TASK_VM_INFO_REV3_COUNT && info.ledger_phys_footprint_peak > 0) {
        *peak = (uint64_t)info.ledger_phys_footprint_peak;
    }
    return info.phys_footprint;
}
