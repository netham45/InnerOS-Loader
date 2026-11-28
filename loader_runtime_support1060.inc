// Shared runtime machinery used by the standalone Phase 3 loader.
// Derived from phase2_runtime1060.c; no Phase 2 carrier or Phase 2 main.
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <string.h>
#include <unistd.h>
#include <ps5/kernel.h>

#include "firmware_profile1060.h"
#include "kdlsym.h"
#include "paging.h"
#include "phase2_router1060.h"
#include "runtime_exec1060.h"
#include "util.h"

#define TEMP_SYSCALL 20U
#define TEMP_TABLE_OFFSET 0x10000ULL
#define TEMP_VECTOR_OFFSET 0x19000ULL
#define TEMP_HANDLER_MAX 192U
#define ATTACH_VECTOR_OFFSET 0x1000ULL
#define ATTACH_TABLE_OFFSET 0x2000ULL

static int phase(int client, const char *name, uint64_t a, uint64_t b)
{
  (void)client; (void)name; (void)a; (void)b;
  return 0;
}

static int copy_kernel_region(uint64_t destination, uint64_t source,
                              size_t length)
{
  uint8_t page[0x1000];
  while (length) {
    size_t chunk = length < sizeof(page) ? length : sizeof(page);
    if (kernel_copyout(source, page, chunk) ||
        kernel_copyin(page, destination, chunk))
      return -1;
    destination += chunk;
    source += chunk;
    length -= chunk;
  }
  return 0;
}

static uint64_t raw_syscall(unsigned number, uint64_t argument,
                            unsigned char *carry)
{
  register uint64_t rax __asm__("rax") = number;
  register uint64_t rdi __asm__("rdi") = argument;
  unsigned char cf;
  __asm__ volatile("syscall\n\tsetc %2"
                   : "+a"(rax), "+D"(rdi), "=qm"(cf)
                   : : "rcx", "r11", "memory", "cc");
  *carry = cf;
  return rax;
}

static size_t append(uint8_t *out, size_t at, const void *bytes, size_t count)
{
  memcpy(out + at, bytes, count);
  return at + count;
}

static size_t build_permission_handler(uint8_t out[TEMP_HANDLER_MAX],
                                       uint64_t leaf_address,
                                       uint64_t leaf_value)
{
  static const uint8_t push_save[] = {0x53, 0x48, 0x89, 0xfb};
  static const uint8_t mov_rdi[] = {0x48, 0xbf};
  static const uint8_t mov_rax[] = {0x48, 0xb8};
  static const uint8_t store[] = {0x48, 0x89, 0x07};
  static const uint8_t restore_rdi[] = {0x48, 0x89, 0xdf};
  static const uint8_t call_rax[] = {0xff, 0xd0};
  static const uint8_t store_zero[] = {0x48, 0xc7, 0x83};
  static const uint8_t done[] = {0, 0, 0, 0, 0x31, 0xc0, 0x5b, 0xc3};
  uint64_t tlb = KERNEL_ADDRESS_TEXT_BASE +
                 g_fw1060_profile.all_core_guest_tlb_offset;
  uint64_t insn = KERNEL_ADDRESS_TEXT_BASE +
                  g_fw1060_profile.all_core_instruction_offset;
  uint32_t retval = g_fw1060_profile.thread_retval0_offset;
  size_t at = 0;
  at = append(out, at, push_save, sizeof(push_save));
  at = append(out, at, mov_rdi, sizeof(mov_rdi));
  at = append(out, at, &leaf_address, 8);
  at = append(out, at, mov_rax, sizeof(mov_rax));
  at = append(out, at, &leaf_value, 8);
  at = append(out, at, store, sizeof(store));
  at = append(out, at, restore_rdi, sizeof(restore_rdi));
  at = append(out, at, mov_rax, sizeof(mov_rax));
  at = append(out, at, &tlb, 8);
  at = append(out, at, call_rax, sizeof(call_rax));
  at = append(out, at, restore_rdi, sizeof(restore_rdi));
  at = append(out, at, mov_rax, sizeof(mov_rax));
  at = append(out, at, &insn, 8);
  at = append(out, at, call_rax, sizeof(call_rax));
  at = append(out, at, store_zero, sizeof(store_zero));
  at = append(out, at, &retval, 4);
  at = append(out, at, done, sizeof(done));
  return at;
}

typedef struct {
  int client;
  uint64_t cave;
  uint64_t proc;
  uint64_t target;
  uint64_t original_vector;
  uint64_t original_table;
  uint64_t clone_table;
  uint64_t clone_vector;
  uint64_t thunk;
  uint64_t landing;
  uint8_t saved_landing[FW1060_LANDING_BYTES];
  uint8_t installed_landing[FW1060_LANDING_BYTES];
  int landing_written;
  int vector_switched;
  int quarantined;
} temporary_route_t;

static int temporary_route_open(temporary_route_t *route,
                                const runtime_exec1060_page_t *page,
                                const uint8_t *handler, size_t handler_size)
{
  uint8_t verify[TEMP_HANDLER_MAX] = {0}, thunk[FW1060_CFI_BYTES_MAX] = {0};
  uint8_t trampoline[12] = {0x48, 0xb8};
  uint64_t observed, installed_handler, installed_table;
  route->proc = kernel_get_proc(getpid());
  route->target = page->address;
  route->thunk = KERNEL_ADDRESS_TEXT_BASE +
                 g_fw1060_profile.temporary_thunk_offset;
  route->landing = KERNEL_ADDRESS_TEXT_BASE +
                   g_fw1060_profile.temporary_landing_offset;
  route->clone_table = route->cave + TEMP_TABLE_OFFSET;
  route->clone_vector = route->cave + TEMP_VECTOR_OFFSET;
  if (!route->proc || handler_size > sizeof(verify) ||
      kernel_copyout(route->proc + g_fw1060_profile.proc_p_sysent_offset,
                     &route->original_vector, 8) || !route->original_vector ||
      kernel_copyout(route->original_vector +
                     g_fw1060_profile.sysentvec_table_offset,
                     &route->original_table, 8) || !route->original_table ||
      kernel_copyout(route->thunk, thunk, sizeof(thunk)) ||
      memcmp(thunk, g_fw1060_profile.temporary_thunk_bytes,
             sizeof(g_fw1060_profile.temporary_thunk_bytes)) ||
      kernel_copyout(route->landing, route->saved_landing,
                     sizeof(route->saved_landing)) ||
      memcmp(route->saved_landing,
             g_fw1060_profile.temporary_landing_bytes,
             sizeof(route->saved_landing)) ||
      phase(route->client, "temp-route-preflight", route->original_vector,
            route->original_table) ||
      phase(route->client, "rollback-order", route->original_vector,
            route->landing))
    return -1;
  if (kernel_copyin(handler, route->target, handler_size) ||
      kernel_copyout(route->target, verify, handler_size) ||
      memcmp(handler, verify, handler_size) ||
      phase(route->client, "permission-handler-readback", route->target,
            handler_size))
    return -1;
  memcpy(route->installed_landing, route->saved_landing,
         sizeof(route->installed_landing));
  memcpy(trampoline + 2, &route->target, 8);
  trampoline[10] = 0xff;
  trampoline[11] = 0xe0;
  memcpy(route->installed_landing, trampoline, sizeof(trampoline));
  if (kernel_copyin(route->installed_landing, route->landing,
                    sizeof(route->installed_landing)))
    return -1;
  route->landing_written = 1;
  if (kernel_copyout(route->landing, verify,
                     sizeof(route->installed_landing)) ||
      memcmp(verify, route->installed_landing,
             sizeof(route->installed_landing)) ||
      phase(route->client, "temp-landing-readback", route->landing,
            *(uint64_t *)verify) ||
      copy_kernel_region(route->clone_table, route->original_table,
          g_fw1060_profile.syscall_count * g_fw1060_profile.sysent_size) ||
      copy_kernel_region(route->clone_vector, route->original_vector,
                         g_fw1060_profile.sysentvec_size) ||
      kernel_copyin(&route->thunk, route->clone_table +
          TEMP_SYSCALL * g_fw1060_profile.sysent_size +
          g_fw1060_profile.sy_call_offset, 8) ||
      kernel_copyin(&route->clone_table, route->clone_vector +
                    g_fw1060_profile.sysentvec_table_offset, 8) ||
      kernel_copyout(route->clone_table +
          TEMP_SYSCALL * g_fw1060_profile.sysent_size +
          g_fw1060_profile.sy_call_offset, &installed_handler, 8) ||
      kernel_copyout(route->clone_vector +
          g_fw1060_profile.sysentvec_table_offset, &installed_table, 8) ||
      installed_handler != route->thunk || installed_table != route->clone_table)
    return -1;
  if (kernel_copyout(route->proc + g_fw1060_profile.proc_p_sysent_offset,
                     &observed, 8) || observed != route->original_vector ||
      kernel_copyin(&route->clone_vector,
                    route->proc + g_fw1060_profile.proc_p_sysent_offset, 8))
    return -1;
  route->vector_switched = 1;
  if (kernel_copyout(route->proc + g_fw1060_profile.proc_p_sysent_offset,
                     &observed, 8) || observed != route->clone_vector ||
      phase(route->client, "temp-vector-live", observed, route->thunk))
    return -1;
  return 0;
}

static int temporary_route_close(temporary_route_t *route)
{
  uint64_t observed = 0;
  uint8_t bytes[FW1060_LANDING_BYTES];
  int failed = 0;
  if (route->vector_switched) {
    if (kernel_copyout(route->proc + g_fw1060_profile.proc_p_sysent_offset,
                       &observed, 8) || observed != route->clone_vector ||
        kernel_copyin(&route->original_vector,
                      route->proc + g_fw1060_profile.proc_p_sysent_offset, 8) ||
        kernel_copyout(route->proc + g_fw1060_profile.proc_p_sysent_offset,
                       &observed, 8) || observed != route->original_vector ||
        phase(route->client, "temp-vector-restored", observed,
              route->original_vector))
      failed = 1;
    else
      route->vector_switched = 0;
  }
  if (route->landing_written && !failed) {
    if (kernel_copyout(route->landing, bytes, sizeof(bytes)) ||
        memcmp(bytes, route->installed_landing, sizeof(bytes)) ||
        kernel_copyin(route->saved_landing, route->landing, sizeof(bytes)) ||
        kernel_copyout(route->landing, bytes, sizeof(bytes)) ||
        memcmp(bytes, route->saved_landing, sizeof(bytes)) ||
        phase(route->client, "temp-landing-restored", route->landing,
              *(uint64_t *)bytes))
      failed = 1;
    else
      route->landing_written = 0;
  }
  if (failed) {
    route->quarantined = 1;
    phase(route->client, "QUARANTINED", observed, route->landing);
    return -1;
  }
  return 0;
}

static int validate_mapping_contracts(int client,
                                      const runtime_exec1060_page_t *page)
{
  uint64_t proc0, vmspace, pmap, pml4, cr3;
  proc0 = kernel_get_proc(0);
  if (!proc0 || kernel_copyout(proc0 + 0x200, &vmspace, 8) || !vmspace ||
      kernel_copyout(vmspace + 0x1d8, &pmap, 8) || !pmap ||
      kernel_copyout(pmap + 0x20, &pml4, 8) || !pml4 ||
      kernel_copyout(pmap + 0x28, &cr3, 8) || !cr3)
    return -1;
  kdset_dmap_1060(pml4 - cr3);
  for (unsigned i = 0; i < FW1060_CFI_PAIR_COUNT; ++i) {
    for (unsigned side = 0; side < 2; ++side) {
      uint64_t va = KERNEL_ADDRESS_TEXT_BASE +
          (side ? g_fw1060_profile.cfi_pairs[i].landing_offset :
                  g_fw1060_profile.cfi_pairs[i].thunk_offset);
      uint64_t leaf_address, leaf;
      unsigned levels;
      if (find_mapping_leaf(pmap, va, &leaf_address, &leaf, &levels) ||
          !runtime_exec1060_mapping_contract_matches(
              page->reservation_pte_address[i][side],
              page->reservation_pte_value[i][side],
              page->reservation_levels[i][side], leaf_address, leaf, levels) ||
          !(leaf & FW1060_PAGE_WRITABLE) ||
          (leaf & (FW1060_PAGE_XOTEXT | FW1060_PAGE_NX)) ||
          phase(client, "reserved-leaf", leaf_address,
                leaf | ((uint64_t)levels << 60)))
        return -1;
    }
  }
  return 0;
}

static int write_global(uint64_t address, const phase2_router_global_t *global)
{
  phase2_router_global_t readback;
  return kernel_copyin(global, address, sizeof(*global)) ||
         kernel_copyout(address, &readback, sizeof(readback)) ||
         memcmp(global, &readback, sizeof(readback));
}

static int resolve_kernel_pmap(uint64_t *out)
{
  uint64_t proc0, vmspace, pmap;
  proc0 = kernel_get_proc(0);
  if (!out || !proc0 ||
      kernel_copyout(proc0 + 0x200, &vmspace, sizeof(vmspace)) || !vmspace ||
      kernel_copyout(vmspace + 0x1d8, &pmap, sizeof(pmap)) || !pmap)
    return -1;
  *out = pmap;
  return 0;
}

static int verify_router_permissions(const phase2_router_global_t *global,
                                     int require_final, uint64_t pmap)
{
  uint64_t address, value;
  unsigned levels;
  if (!pmap && resolve_kernel_pmap(&pmap))
    return 1;
  if (find_mapping_leaf(pmap, global->code_address, &address, &value, &levels) ||
      levels != 4 || address != global->code_leaf_address ||
      !runtime_exec1060_pte_invariant_equal(
          require_final ? global->code_leaf_final : global->code_leaf_original,
          value) || (value & (FW1060_PAGE_NX | FW1060_PAGE_XOTEXT)) ||
      (require_final && (value & FW1060_PAGE_WRITABLE)))
    return 2;
  if (find_mapping_leaf(pmap, global->state_address, &address, &value, &levels) ||
      levels != 4 || address != global->data_leaf_address ||
      !(value & FW1060_PAGE_WRITABLE) || !(value & FW1060_PAGE_NX))
    return 3;
  for (unsigned i = 0; i < PHASE2_CLONE_PAGE_COUNT; ++i)
    if (find_mapping_leaf(pmap, global->clone_address + (uint64_t)i * 0x1000,
                          &address, &value, &levels) ||
        levels != 4 || address != global->clone_leaf_address[i] ||
        !runtime_exec1060_pte_invariant_equal(global->clone_leaf_value[i],
                                               value) ||
        !(value & FW1060_PAGE_WRITABLE) || !(value & FW1060_PAGE_NX))
      return 4 + (int)i;
  return 0;
}

static void build_landing(uint8_t out[FW1060_LANDING_BYTES],
                          const uint8_t saved[FW1060_LANDING_BYTES],
                          uint64_t code)
{
  memcpy(out, saved, FW1060_LANDING_BYTES);
  out[0] = 0x48;
  out[1] = 0xb8;
  memcpy(out + 2, &code, 8);
  out[10] = 0xff;
  out[11] = 0xe0;
}

static int verify_cfi(const phase2_router_global_t *global, int installed)
{
  uint8_t thunk[FW1060_CFI_BYTES_MAX], landing[FW1060_LANDING_BYTES];
  for (unsigned i = 0; i < FW1060_CFI_PAIR_COUNT; ++i) {
    if (kernel_copyout(global->cfi[i].thunk, thunk, sizeof(thunk)) ||
        kernel_copyout(global->cfi[i].landing, landing, sizeof(landing)) ||
        memcmp(thunk, global->cfi[i].saved_thunk, sizeof(thunk)) ||
        memcmp(landing, installed ? global->cfi[i].installed_landing :
                                   global->cfi[i].saved_landing,
               sizeof(landing)))
      return -1;
  }
  return 0;
}

static int publish_locator(int client, uint64_t cave,
                           const phase2_locator_t *locator)
{
  phase2_locator_t empty, partial, readback;
  memset(&empty, 0, sizeof(empty));
  if (kernel_copyout(cave + PHASE2_LOCATOR_OFFSET, &readback,
                     sizeof(readback)) || memcmp(&readback, &empty, sizeof(empty)))
    return -1;
  partial = *locator;
  partial.checksum = 0;
  if (kernel_copyin(&partial, cave + PHASE2_LOCATOR_OFFSET, sizeof(partial)) ||
      kernel_copyout(cave + PHASE2_LOCATOR_OFFSET, &readback,
                     sizeof(readback)) || memcmp(&partial, &readback,
                                                sizeof(partial)) ||
      kernel_copyin(&locator->checksum, cave + PHASE2_LOCATOR_OFFSET +
                    offsetof(phase2_locator_t, checksum), 8) ||
      kernel_copyout(cave + PHASE2_LOCATOR_OFFSET, &readback,
                     sizeof(readback)) || phase2_locator_validate(&readback) ||
      phase(client, "locator-live", readback.generation, readback.checksum))
    return -1;
  return 0;
}


static int write_attachment(uint64_t address,
                            const phase2_attachment_t *attachment)
{
  phase2_attachment_t readback;
  return kernel_copyin(attachment, address, sizeof(*attachment)) ||
         kernel_copyout(address, &readback, sizeof(readback)) ||
         memcmp(attachment, &readback, sizeof(readback));
}
