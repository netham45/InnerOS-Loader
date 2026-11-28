#include <sys/types.h>
#include <ps5/kernel.h>

#include "kdlsym.h"
#include "offsets/10_60.h"

static uint64_t dmap_1060;

void kdset_dmap_1060(uint64_t dmap) { dmap_1060 = dmap; }

uint64_t ktext(uint64_t offset) { return KERNEL_ADDRESS_TEXT_BASE + offset; }

uint64_t kdlsym(ksym_t sym)
{
  if (sym >= KERNEL_SYM_MAX || kernel_get_fw_version() != 0x10600006U)
    return 0;
  uint64_t offset = g_sym_map_1060[sym];
  return offset ? ktext(offset) : 0;
}

uint64_t kgadget(kgadget_t gadget)
{
  if (gadget >= KERNEL_GADGET_MAX || kernel_get_fw_version() != 0x10600006U)
    return 0;
  uint64_t offset = g_gadget_map_1060[gadget];
  return offset ? ktext(offset) : 0;
}

uint64_t rawoff(ksym_t sym)
{
  if (sym >= KERNEL_SYM_MAX || kernel_get_fw_version() != 0x10600006U)
    return 0;
  return g_sym_map_1060[sym];
}

uint64_t kdldmap(uint64_t physical)
{
  return dmap_1060 ? dmap_1060 + physical : 0;
}
