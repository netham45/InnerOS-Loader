/*
 * Standalone 10.60 post-Byepervisor bootstrap.
 *
 * No AP0, hypervisor payload, pre-resume hook or carrier-written preallocation
 * record is used here.  The existing kernel R/W primitive must already be
 * functional and the hypervisor permissions must already have been defeated.
 *
 * Included by phase3_runtime1060.c after loader_runtime_support1060.inc.
 */
#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>

#define LOADER_PTE_CHANGE_MAX 64U
#define LOADER_ALLOC_RETRIES 4U

typedef struct {
  uint64_t address;
  uint64_t original;
  uint64_t requested;
} loader_pte_change_t;

typedef struct {
  runtime_exec1060_page_t page;
  int exec_pipe_read;
  uint64_t pmap;
} loader_bootstrap_t;

static int loader_readq(uint64_t address, uint64_t *value)
{
  return kernel_copyout(address, value, sizeof(*value));
}

static int loader_writeq(uint64_t address, uint64_t value)
{
  uint64_t observed = 0;
  return kernel_copyin(&value, address, sizeof(value)) ||
         loader_readq(address, &observed) ||
         !runtime_exec1060_pte_invariant_equal(value, observed) ? -1 : 0;
}

static int loader_record_change(loader_pte_change_t *changes, size_t *count,
                                uint64_t address, uint64_t original)
{
  if (address == UINT64_MAX || !address || !(original & FW1060_PAGE_PRESENT))
    return -1;
  for (size_t i = 0; i < *count; ++i) {
    if (changes[i].address == address)
      return runtime_exec1060_pte_invariant_equal(changes[i].original,
                                                   original) ? 0 : -1;
  }
  if (*count == LOADER_PTE_CHANGE_MAX)
    return -1;
  changes[*count].address = address;
  changes[*count].original = original;
  changes[*count].requested =
      (original | FW1060_PAGE_WRITABLE) &
      ~(FW1060_PAGE_NX | FW1060_PAGE_XOTEXT);
  ++*count;
  return 0;
}

/* Plan the entire hierarchy before changing even one entry. */
static int loader_plan_rwx(uint64_t pmap, uint64_t va, unsigned min_levels,
                           loader_pte_change_t *changes, size_t *count)
{
  uint64_t entry_addr[4] = {0}, value[4] = {0};
  unsigned levels = 2;
  entry_addr[0] = find_pml4e(pmap, va, &value[0]);
  entry_addr[1] = find_pdpe(pmap, va, &value[1]);
  if (entry_addr[0] == UINT64_MAX || entry_addr[1] == UINT64_MAX ||
      !(value[0] & FW1060_PAGE_PRESENT) ||
      !(value[1] & FW1060_PAGE_PRESENT))
    return -1;
  if (!(value[1] & FW1060_PAGE_HUGE)) {
    entry_addr[2] = find_pde(pmap, va, &value[2]);
    if (entry_addr[2] == UINT64_MAX ||
        !(value[2] & FW1060_PAGE_PRESENT))
      return -1;
    levels = 3;
    if (!(value[2] & FW1060_PAGE_HUGE)) {
      entry_addr[3] = find_pte(pmap, va, &value[3]);
      if (entry_addr[3] == UINT64_MAX ||
          !(value[3] & FW1060_PAGE_PRESENT))
        return -1;
      levels = 4;
    }
  }
  if (levels < min_levels)
    return -1;
  for (unsigned i = 0; i < levels; ++i)
    if (loader_record_change(changes, count, entry_addr[i], value[i]))
      return -1;
  return 0;
}

static int loader_make_page_rwx(uint64_t pmap, uint64_t va,
                                uint64_t *leaf_address,
                                uint64_t *original,
                                uint64_t *prepared)
{
  uint64_t entry_addr[4], value[4], observed = 0;
  unsigned levels = 2;
  entry_addr[0] = find_pml4e(pmap, va, &value[0]);
  entry_addr[1] = find_pdpe(pmap, va, &value[1]);
  if (entry_addr[0] == UINT64_MAX || entry_addr[1] == UINT64_MAX ||
      !(value[0] & FW1060_PAGE_PRESENT) ||
      !(value[1] & FW1060_PAGE_PRESENT) ||
      (value[1] & FW1060_PAGE_HUGE))
    return -1;
  entry_addr[2] = find_pde(pmap, va, &value[2]);
  if (entry_addr[2] == UINT64_MAX ||
      !(value[2] & FW1060_PAGE_PRESENT) ||
      (value[2] & FW1060_PAGE_HUGE))
    return -1;
  levels = 4;
  entry_addr[3] = find_pte(pmap, va, &value[3]);
  if (entry_addr[3] == UINT64_MAX || !(value[3] & FW1060_PAGE_PRESENT))
    return -1;
  *leaf_address = entry_addr[3];
  *original = value[3];
  for (unsigned i = 0; i < levels; ++i) {
    uint64_t requested = (value[i] | FW1060_PAGE_WRITABLE) &
                         ~(FW1060_PAGE_NX | FW1060_PAGE_XOTEXT);
    if (loader_writeq(entry_addr[i], requested))
      return -1;
  }
  if (loader_readq(entry_addr[3], &observed) ||
      !(observed & FW1060_PAGE_WRITABLE) ||
      (observed & (FW1060_PAGE_NX | FW1060_PAGE_XOTEXT)))
    return -1;
  *prepared = observed;
  return 0;
}

/*
 * A new executable pipe page may have stale NX translations.  Flush guest
 * translations before invoking it by routing the temporary CFI thunk directly
 * to the firmware's existing (already executable) all-core sync routines.
 * This uses only the stock text landing; no generated code is executed yet.
 */
static int loader_sync_before_first_exec(uint64_t cave)
{
  uint64_t proc = kernel_get_proc(getpid());
  uint64_t original_vector = 0, original_table = 0;
  const uint64_t clone_table = cave + TEMP_TABLE_OFFSET;
  const uint64_t clone_vector = cave + TEMP_VECTOR_OFFSET;
  const uint64_t thunk = KERNEL_ADDRESS_TEXT_BASE +
                         g_fw1060_profile.temporary_thunk_offset;
  const uint64_t landing = KERNEL_ADDRESS_TEXT_BASE +
                           g_fw1060_profile.temporary_landing_offset;
  const uint64_t sync_targets[2] = {
    KERNEL_ADDRESS_TEXT_BASE + g_fw1060_profile.all_core_guest_tlb_offset,
    KERNEL_ADDRESS_TEXT_BASE + g_fw1060_profile.all_core_instruction_offset,
  };
  const uint64_t sysent_call = clone_table +
      TEMP_SYSCALL * g_fw1060_profile.sysent_size +
      g_fw1060_profile.sy_call_offset;
  uint8_t stock_thunk[5], saved_landing[FW1060_LANDING_BYTES];
  uint8_t installed_landing[FW1060_LANDING_BYTES], observed_landing[FW1060_LANDING_BYTES];
  uint64_t observed = 0;
  unsigned char carry = 0;
  int switched = 0, patched = 0, failed = 0;
  if (!proc ||
      kernel_copyout(proc + g_fw1060_profile.proc_p_sysent_offset,
                     &original_vector, sizeof(original_vector)) ||
      !original_vector ||
      kernel_copyout(original_vector + g_fw1060_profile.sysentvec_table_offset,
                     &original_table, sizeof(original_table)) ||
      !original_table ||
      kernel_copyout(thunk, stock_thunk, sizeof(stock_thunk)) ||
      memcmp(stock_thunk, g_fw1060_profile.temporary_thunk_bytes,
             sizeof(stock_thunk)) ||
      kernel_copyout(landing, saved_landing, sizeof(saved_landing)) ||
      memcmp(saved_landing, g_fw1060_profile.temporary_landing_bytes,
             sizeof(saved_landing)) ||
      copy_kernel_region(clone_table, original_table,
          g_fw1060_profile.syscall_count * g_fw1060_profile.sysent_size) ||
      copy_kernel_region(clone_vector, original_vector,
          g_fw1060_profile.sysentvec_size) ||
      kernel_copyin(&thunk, sysent_call, sizeof(thunk)) ||
      kernel_copyin(&clone_table,
                    clone_vector + g_fw1060_profile.sysentvec_table_offset,
                    sizeof(clone_table)))
    return -1;

  for (unsigned i = 0; i < 2; ++i) {
    memcpy(installed_landing, saved_landing, sizeof(installed_landing));
    installed_landing[0] = 0x48;
    installed_landing[1] = 0xb8;   /* movabs rax, target */
    memcpy(installed_landing + 2, &sync_targets[i], sizeof(uint64_t));
    installed_landing[10] = 0xff;
    installed_landing[11] = 0xe0; /* jmp rax */
    if (kernel_copyin(installed_landing, landing, sizeof(installed_landing))) {
      failed = 1;
      break;
    }
    patched = 1;
    if (kernel_copyout(landing, observed_landing,
                       sizeof(observed_landing)) ||
        memcmp(installed_landing, observed_landing,
               sizeof(installed_landing))) {
      failed = 1;
      break;
    }
    if (!switched) {
      if (kernel_copyout(proc + g_fw1060_profile.proc_p_sysent_offset,
                         &observed, sizeof(observed)) ||
          observed != original_vector ||
          kernel_copyin(&clone_vector,
                        proc + g_fw1060_profile.proc_p_sysent_offset,
                        sizeof(clone_vector))) {
        failed = 1;
        break;
      }
      switched = 1;
      if (kernel_copyout(proc + g_fw1060_profile.proc_p_sysent_offset,
                         &observed, sizeof(observed)) ||
          observed != clone_vector) {
        failed = 1;
        break;
      }
    }
    /* Return registers are unspecified for the two void kernel routines. */
    (void)raw_syscall(TEMP_SYSCALL, 0, &carry);
  }
  if (switched) {
    if (kernel_copyout(proc + g_fw1060_profile.proc_p_sysent_offset,
                       &observed, sizeof(observed)) ||
        observed != clone_vector ||
        kernel_copyin(&original_vector,
                      proc + g_fw1060_profile.proc_p_sysent_offset,
                      sizeof(original_vector)) ||
        kernel_copyout(proc + g_fw1060_profile.proc_p_sysent_offset,
                       &observed, sizeof(observed)) ||
        observed != original_vector)
      failed = 1;
    else
      switched = 0;
  }
  if (patched && !switched) {
    if (kernel_copyin(saved_landing, landing, sizeof(saved_landing)) ||
        kernel_copyout(landing, observed_landing,
                       sizeof(observed_landing)) ||
        memcmp(saved_landing, observed_landing, sizeof(saved_landing)))
      failed = 1;
    else
      patched = 0;
  }
  if (switched || patched)
    fprintf(stderr, "module-loader: bootstrap CFI cleanup incomplete; reboot required\n");
  return failed ? -1 : 0;
}

static int loader_prepare_exec_page(uint64_t cave, loader_bootstrap_t *boot)
{
  int fds[2] = {-1, -1};
  uint8_t zeroes[RUNTIME_EXEC1060_PAGE_SIZE] = {0};
  uint64_t file_data = 0, pmap = 0, pml4 = 0, cr3 = 0;
  loader_pte_change_t changes[LOADER_PTE_CHANGE_MAX] = {{0}};
  uint64_t reserved[8] = {0};
  size_t count = 0, written = 0, reserved_count;
  int rollback_failed = 0;
  memset(boot, 0, sizeof(*boot));
  boot->exec_pipe_read = -1;

  if (resolve_kernel_pmap(&pmap) ||
      loader_readq(pmap + 0x20, &pml4) ||
      loader_readq(pmap + 0x28, &cr3) || !pml4 || !cr3)
    return -1;
  kdset_dmap_1060(pml4 - cr3);
  boot->pmap = pmap;

  /* The pipe's kernel buffer is temporary executable scratch for syscalls. */
  if (pipe2(fds, O_NONBLOCK))
    return -1;
  if (write(fds[1], zeroes, sizeof(zeroes)) != (ssize_t)sizeof(zeroes))
    goto fail;
  close(fds[1]);
  fds[1] = -1;
  file_data = kernel_get_proc_file(-1, fds[0]);
  if (!file_data ||
      loader_readq(file_data + 0x10, &boot->page.address) ||
      boot->page.address < 0xffff800000000000ULL)
    goto fail;

  /* Collect all needed PTE changes first so a bad/huge mapping is refused. */
  if (loader_plan_rwx(pmap, boot->page.address, 4, changes, &count) ||
      loader_plan_rwx(pmap, KERNEL_ADDRESS_TEXT_BASE +
                     g_fw1060_profile.temporary_thunk_offset, 3,
                     changes, &count) ||
      loader_plan_rwx(pmap, KERNEL_ADDRESS_TEXT_BASE +
                     g_fw1060_profile.temporary_landing_offset, 3,
                     changes, &count))
    goto fail;
  reserved_count = fw1060_reserved_text_pages(reserved, 8);
  if (!reserved_count)
    goto fail;
  for (size_t i = 0; i < reserved_count; ++i) {
    if (loader_plan_rwx(pmap, KERNEL_ADDRESS_TEXT_BASE + reserved[i],
                        3, changes, &count))
      goto fail;
  }

  /* A live kernel R/W primitive plus defeated hypervisor is required here. */
  for (size_t i = 0; i < count; ++i) {
    written = i + 1;
    if (loader_writeq(changes[i].address, changes[i].requested))
      goto rollback;
  }

  {
    uint64_t leaf = 0;
    unsigned levels = 0;
    if (find_mapping_leaf(pmap, boot->page.address, &boot->page.pte_address,
                          &leaf, &levels) || levels != 4 ||
        !(leaf & FW1060_PAGE_WRITABLE) ||
        (leaf & (FW1060_PAGE_NX | FW1060_PAGE_XOTEXT)))
      goto rollback;
    boot->page.pte_value = leaf;
  }
  for (unsigned i = 0; i < FW1060_CFI_PAIR_COUNT; ++i) {
    for (unsigned side = 0; side < 2; ++side) {
      uint64_t va = KERNEL_ADDRESS_TEXT_BASE +
          (side ? g_fw1060_profile.cfi_pairs[i].landing_offset :
                  g_fw1060_profile.cfi_pairs[i].thunk_offset);
      uint64_t leaf = 0, addr = 0;
      unsigned levels = 0;
      if (find_mapping_leaf(pmap, va, &addr, &leaf, &levels) ||
          levels < 3 || !(leaf & FW1060_PAGE_WRITABLE) ||
          (leaf & (FW1060_PAGE_NX | FW1060_PAGE_XOTEXT)))
        goto rollback;
      boot->page.reservation_pte_address[i][side] = addr;
      boot->page.reservation_pte_value[i][side] = leaf;
      boot->page.reservation_levels[i][side] = (uint8_t)levels;
    }
  }
  if (loader_sync_before_first_exec(cave))
    goto rollback;
  boot->page.magic = RUNTIME_EXEC1060_MAGIC;
  boot->page.post_resume_state = RUNTIME_EXEC1060_POST_RESUME_VERIFIED;
  boot->exec_pipe_read = fds[0];
  return 0;

rollback:
  while (written) {
    const loader_pte_change_t *change = &changes[--written];
    if (loader_writeq(change->address, change->original))
      rollback_failed = 1;
  }
  if (rollback_failed)
    fprintf(stderr, "module-loader: bootstrap PTE rollback failed; reboot required\n");
fail:
  if (fds[0] >= 0) close(fds[0]);
  if (fds[1] >= 0) close(fds[1]);
  return -1;
}

/* A kernel sy_call handler that returns malloc's pointer in td_retval[0]. */
static size_t loader_build_malloc_handler(uint8_t out[TEMP_HANDLER_MAX],
                                          uint64_t bytes, uint64_t type,
                                          uint32_t flags)
{
  static const uint8_t save_td[] = {0x53, 0x48, 0x89, 0xfb};
  static const uint8_t mov_rdi[] = {0x48, 0xbf};
  static const uint8_t mov_rsi[] = {0x48, 0xbe};
  static const uint8_t mov_edx[] = {0xba};
  static const uint8_t mov_rax[] = {0x48, 0xb8};
  static const uint8_t call_rax[] = {0xff, 0xd0};
  static const uint8_t store_result[] = {0x48, 0x89, 0x83};
  static const uint8_t done[] = {0x31, 0xc0, 0x5b, 0xc3};
  uint64_t fn = KERNEL_ADDRESS_TEXT_BASE + g_fw1060_profile.malloc_offset;
  uint32_t ret_offset = g_fw1060_profile.thread_retval0_offset;
  size_t at = 0;
  at = append(out, at, save_td, sizeof(save_td));
  at = append(out, at, mov_rdi, sizeof(mov_rdi));
  at = append(out, at, &bytes, sizeof(bytes));
  at = append(out, at, mov_rsi, sizeof(mov_rsi));
  at = append(out, at, &type, sizeof(type));
  at = append(out, at, mov_edx, sizeof(mov_edx));
  at = append(out, at, &flags, sizeof(flags));
  at = append(out, at, mov_rax, sizeof(mov_rax));
  at = append(out, at, &fn, sizeof(fn));
  at = append(out, at, call_rax, sizeof(call_rax));
  at = append(out, at, store_result, sizeof(store_result));
  at = append(out, at, &ret_offset, sizeof(ret_offset));
  at = append(out, at, done, sizeof(done));
  return at;
}

static size_t loader_build_free_handler(uint8_t out[TEMP_HANDLER_MAX],
                                        uint64_t ptr, uint64_t type)
{
  static const uint8_t save_td[] = {0x53, 0x48, 0x89, 0xfb};
  static const uint8_t mov_rdi[] = {0x48, 0xbf};
  static const uint8_t mov_rsi[] = {0x48, 0xbe};
  static const uint8_t mov_rax[] = {0x48, 0xb8};
  static const uint8_t call_rax[] = {0xff, 0xd0};
  static const uint8_t store_zero[] = {0x48, 0xc7, 0x83};
  static const uint8_t done[] = {0x31, 0xc0, 0x5b, 0xc3};
  uint32_t ret_offset = g_fw1060_profile.thread_retval0_offset, zero = 0;
  uint64_t fn = KERNEL_ADDRESS_TEXT_BASE + g_fw1060_profile.free_offset;
  size_t at = 0;
  at = append(out, at, save_td, sizeof(save_td));
  at = append(out, at, mov_rdi, sizeof(mov_rdi));
  at = append(out, at, &ptr, sizeof(ptr));
  at = append(out, at, mov_rsi, sizeof(mov_rsi));
  at = append(out, at, &type, sizeof(type));
  at = append(out, at, mov_rax, sizeof(mov_rax));
  at = append(out, at, &fn, sizeof(fn));
  at = append(out, at, call_rax, sizeof(call_rax));
  at = append(out, at, store_zero, sizeof(store_zero));
  at = append(out, at, &ret_offset, sizeof(ret_offset));
  at = append(out, at, &zero, sizeof(zero));
  at = append(out, at, done, sizeof(done));
  return at;
}

static int loader_set_handler(temporary_route_t *route,
                              const uint8_t *handler, size_t size)
{
  uint8_t readback[TEMP_HANDLER_MAX] = {0};
  return !size || size > sizeof(readback) ||
         kernel_copyin(handler, route->target, size) ||
         kernel_copyout(route->target, readback, size) ||
         memcmp(handler, readback, size) ? -1 : 0;
}

static int loader_malloc_call(temporary_route_t *route,
                              uint64_t size, uint64_t type,
                              uint32_t flags, uint64_t *address)
{
  uint8_t handler[TEMP_HANDLER_MAX] = {0};
  unsigned char carry = 0;
  uint64_t result;
  size_t length = loader_build_malloc_handler(handler, size, type, flags);
  if (loader_set_handler(route, handler, length))
    return -1;
  result = raw_syscall(TEMP_SYSCALL, 0, &carry);
  if (carry || result < 0xffff800000000000ULL || (result & 0xfff))
    return -1;
  *address = result;
  return 0;
}

static int loader_free_call(temporary_route_t *route,
                            uint64_t address, uint64_t type)
{
  uint8_t handler[TEMP_HANDLER_MAX] = {0};
  unsigned char carry = 0;
  size_t length = loader_build_free_handler(handler, address, type);
  if (loader_set_handler(route, handler, length) ||
      raw_syscall(TEMP_SYSCALL, 0, &carry) != 0 || carry)
    return -1;
  return 0;
}

/* Install only the scratch sy_call route; the owned CFI pair is restored. */
static int loader_run_allocations(int client, uint64_t cave,
                                  const runtime_exec1060_page_t *page,
                                  phase2_prealloc_record_t *pre,
                                  int replace_index)
{
  temporary_route_t route = {.client = client, .cave = cave};
  uint8_t handler[TEMP_HANDLER_MAX] = {0};
  uint64_t replacement = 0;
  size_t length;
  int failed = 0;
  unsigned first = 0, end = PHASE2_ALLOCATION_COUNT;
  if (replace_index >= 0) {
    first = (unsigned)replace_index;
    end = first + 1;
  }
  length = loader_build_malloc_handler(handler, pre->sizes[first],
                                       pre->malloc_type, pre->flags);
  if (temporary_route_open(&route, page, handler, length)) {
    (void)temporary_route_close(&route);
    return -1;
  }
  for (unsigned i = first; i < end; ++i) {
    uint64_t address = 0;
    if (loader_malloc_call(&route, pre->sizes[i], pre->malloc_type,
                           pre->flags, &address)) {
      failed = 1;
      break;
    }
    if (replace_index >= 0) {
      replacement = address;
      if (loader_free_call(&route, pre->addresses[i], pre->malloc_type)) {
        failed = 1;
        break;
      }
    }
    pre->addresses[i] = address;
  }
  if (temporary_route_close(&route))
    failed = 1;
  if (failed) {
    /* Do not free an uncertain allocation or reuse an uncertain scratch route. */
    if (replacement)
      fprintf(stderr, "module-loader: allocation replacement incomplete; reboot advised\n");
    return -1;
  }
  return 0;
}

/* Returns -2/-3/-4 only for broad-mapped code/state/clone to retry. */
static int loader_journal_allocations(uint64_t pmap,
                                      phase2_prealloc_record_t *pre)
{
  phase3_code_journal_t *journal;
  uint64_t expected_code = 0, expected_state = 0, pages = 0;
  uint64_t address = 0, value = 0, prepared = 0;
  unsigned levels = 0;
  size_t journal_size = 0;
  if (pre->sizes[0] <= PHASE3_IMAGE_OFFSET ||
      phase3_prealloc_layout(pre->sizes[0] - PHASE3_IMAGE_OFFSET,
                             &expected_code, &expected_state, &pages,
                             &journal_size) ||
      expected_code != pre->sizes[0] || expected_state != pre->sizes[1])
    return -1;

  /* Reject large-page allocation before modifying any of its permissions. */
  for (uint64_t i = 0; i < pages; ++i) {
    levels = 0;
    if (find_mapping_leaf(pmap, pre->addresses[0] + i * 0x1000,
                          &address, &value, &levels))
      return -1;
    if (levels != 4)
      return levels == 3 ? -2 : -1;
  }
  levels = 0;
  if (find_mapping_leaf(pmap, pre->addresses[1], &address, &value, &levels))
    return -1;
  if (levels != 4)
    return levels == 3 ? -3 : -1;
  pre->data_leaf_address = address;
  pre->data_leaf_value = value;
  pre->data_levels = (uint8_t)levels;
  for (unsigned i = 0; i < PHASE2_CLONE_PAGE_COUNT; ++i) {
    levels = 0;
    if (find_mapping_leaf(pmap, pre->addresses[2] + (uint64_t)i * 0x1000,
                          &address, &value, &levels))
      return -1;
    if (levels != 4)
      return levels == 3 ? -4 : -1;
    pre->clone_leaf_address[i] = address;
    pre->clone_leaf_value[i] = value;
  }
  pre->clone_page_count = PHASE2_CLONE_PAGE_COUNT;

  journal = calloc(1, journal_size);
  if (!journal)
    return -1;
  journal->magic = PHASE3_JOURNAL_MAGIC;
  journal->count = pages;
  for (uint64_t i = 0; i < pages; ++i) {
    uint64_t va = pre->addresses[0] + i * 0x1000;
    uint64_t original = 0, changed = 0;
    address = 0;
    if (loader_make_page_rwx(pmap, va, &address, &original, &changed)) {
      /* The failing page may have been partly changed; restore its leaf. */
      if (address && (original & FW1060_PAGE_PRESENT)) {
        journal->entries[i].leaf_address = address;
        journal->entries[i].original = original;
        ++prepared;
      }
      goto rollback;
    }
    journal->entries[i].leaf_address = address;
    journal->entries[i].original = original;
    journal->entries[i].final = changed &
        ~(FW1060_PAGE_WRITABLE | FW1060_PAGE_NX | FW1060_PAGE_XOTEXT);
    ++prepared;
  }
  journal->checksum = phase3_code_journal_checksum(journal);
  pre->journal_address = pre->addresses[1] + PHASE3_JOURNAL_OFFSET;
  for (size_t off = 0; off < journal_size; off += 0x400) {
    size_t length = journal_size - off;
    uint8_t readback[0x400];
    if (length > sizeof(readback)) length = sizeof(readback);
    if (kernel_copyin((uint8_t *)journal + off, pre->journal_address + off,
                      length) ||
        kernel_copyout(pre->journal_address + off, readback, length) ||
        memcmp(readback, (uint8_t *)journal + off, length))
      goto rollback;
  }
  pre->journal_checksum = journal->checksum;
  pre->code_page_count = pages;
  pre->code_leaf_address = journal->entries[0].leaf_address;
  pre->code_leaf_original = journal->entries[0].original;
  pre->code_leaf_prepared = journal->entries[0].final | FW1060_PAGE_WRITABLE;
  pre->code_levels = 4;
  if (phase2_leaf_contract_safe(pre))
    goto rollback;
  free(journal);
  return 0;

rollback:
  /* Changes are never published if the journal was not completed. */
  {
    int failed = 0;
    while (prepared) {
      const phase3_code_page_entry_t *e = &journal->entries[--prepared];
      if (loader_writeq(e->leaf_address, e->original)) failed = 1;
    }
    if (failed)
      fprintf(stderr, "module-loader: code PTE rollback incomplete; reboot required\n");
  }
  free(journal);
  return -1;
}

static int loader_prepare_preallocation(int client, uint64_t cave,
                                         const loader_bootstrap_t *boot,
                                         uint64_t image_size,
                                         phase2_prealloc_record_t *pre)
{
  phase2_prealloc_record_t verify;
  uint64_t type = KERNEL_ADDRESS_TEXT_BASE +
                  g_fw1060_profile.malloc_type_offset;
  uint32_t flags = g_fw1060_profile.malloc_waitok |
                   g_fw1060_profile.malloc_zero;
  int result;
  unsigned attempts[PHASE2_ALLOCATION_COUNT] = {0};
  if (phase3_prealloc_prepare(pre, type, flags, image_size) ||
      loader_run_allocations(client, cave, &boot->page, pre, -1))
    return -1;
  pre->state = PHASE2_PREALLOC_FIRED;
  if (phase2_prealloc_fired_validate(pre, type, flags))
    return -1;

  result = loader_journal_allocations(boot->pmap, pre);
  while (result <= -2 && result >= -4) {
    unsigned index = (unsigned)(-result - 2);
    if (++attempts[index] > LOADER_ALLOC_RETRIES ||
        loader_run_allocations(client, cave, &boot->page, pre, (int)index) ||
        phase2_prealloc_fired_validate(pre, type, flags))
      return -1;
    result = loader_journal_allocations(boot->pmap, pre);
  }
  if (result)
    return -1;
  pre->state = PHASE2_PREALLOC_VERIFIED;
  pre->result_checksum = phase2_prealloc_result_checksum(pre);
  if (phase2_prealloc_validate(pre, type, flags) ||
      kernel_copyin(pre, cave + PHASE2_PREALLOC_OFFSET, sizeof(*pre)) ||
      kernel_copyout(cave + PHASE2_PREALLOC_OFFSET, &verify, sizeof(verify)) ||
      memcmp(pre, &verify, sizeof(verify)))
    return -1;
  return 0;
}
