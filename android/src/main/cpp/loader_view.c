// Gives what the system loader knows about the libraries of this process:
// how many are in its list, its own load and unload counters, and where
// each library is in memory. dl_iterate_phdr is a public call of the system.
//
// Result: 4 header values (libraries in the list, load counter, unload
// counter, 1 when all rows are there), then 4 values for each row (start
// and end of the library, start and end of one executable part, or 0 and 0
// for a library with no executable part).
#define _GNU_SOURCE
#include <jni.h>
#include <link.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

enum { HEADER_LENGTH = 4, ROW_LENGTH = 4, MAXIMUM_ROWS = 4096 };

struct view {
  jlong *rows;
  size_t row_count;
  jlong live_count;
  jlong load_count;
  jlong unload_count;
  jlong is_complete;
};

static void add_row(struct view *view, uintptr_t start, uintptr_t end, uintptr_t code_start, uintptr_t code_end) {
  if (view->row_count == MAXIMUM_ROWS) {
    view->is_complete = 0;
    return;
  }
  jlong *row = view->rows + view->row_count * ROW_LENGTH;
  row[0] = (jlong)start;
  row[1] = (jlong)end;
  row[2] = (jlong)code_start;
  row[3] = (jlong)code_end;
  view->row_count++;
}

static int add_library(struct dl_phdr_info *info, size_t size, void *data) {
  struct view *view = data;
  view->live_count++;
  // The system gives the counters from Android 11. The size tells if they are there.
  if (size >= offsetof(struct dl_phdr_info, dlpi_subs) + sizeof(info->dlpi_subs)) {
    view->load_count = (jlong)info->dlpi_adds;
    view->unload_count = (jlong)info->dlpi_subs;
  }
  if (info->dlpi_phdr == NULL) return 0;

  uintptr_t start = UINTPTR_MAX;
  uintptr_t end = 0;
  for (size_t index = 0; index < info->dlpi_phnum; index++) {
    const ElfW(Phdr) *part = &info->dlpi_phdr[index];
    if (part->p_type != PT_LOAD) continue;
    uintptr_t part_start = (uintptr_t)info->dlpi_addr + part->p_vaddr;
    uintptr_t part_end = part_start + part->p_memsz;
    if (part_start < start) start = part_start;
    if (part_end > end) end = part_end;
  }
  if (end == 0) return 0;

  int has_code = 0;
  for (size_t index = 0; index < info->dlpi_phnum; index++) {
    const ElfW(Phdr) *part = &info->dlpi_phdr[index];
    if (part->p_type != PT_LOAD || !(part->p_flags & PF_X)) continue;
    uintptr_t part_start = (uintptr_t)info->dlpi_addr + part->p_vaddr;
    add_row(view, start, end, part_start, part_start + part->p_memsz);
    has_code = 1;
  }
  if (!has_code) add_row(view, start, end, 0, 0);
  return 0;
}

JNIEXPORT jlongArray JNICALL
Java_dev_runtimeguard_runtime_1guard_checks_NativeLoader_read(JNIEnv *env, jclass type) {
  struct view view = {malloc(sizeof(jlong) * ROW_LENGTH * MAXIMUM_ROWS), 0, 0, -1, -1, 1};
  if (view.rows == NULL) return NULL;
  dl_iterate_phdr(add_library, &view);

  jsize row_values = (jsize)(view.row_count * ROW_LENGTH);
  jlongArray result = (*env)->NewLongArray(env, HEADER_LENGTH + row_values);
  if (result != NULL) {
    const jlong header[HEADER_LENGTH] = {view.live_count, view.load_count, view.unload_count, view.is_complete};
    (*env)->SetLongArrayRegion(env, result, 0, HEADER_LENGTH, header);
    (*env)->SetLongArrayRegion(env, result, HEADER_LENGTH, row_values, view.rows);
  }
  free(view.rows);
  return result;
}
