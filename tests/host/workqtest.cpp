// SPDX-License-Identifier: GPL-3.0-or-later

// Fork while the parent's event manager is serving a kevent. Its child must
// get a manager of its own, without waiting for the parent to finish.
#include <poll.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdio>

#include "../../kernel/ipc.h"
#include "../../kernel/kevent.h"
#include "../../kernel/log.h"
#include "../../kernel/proc.h"
#include "../../kernel/shm.h"
#include "../../kernel/threads.h"
#include "../../kernel/vm.h"

namespace idroid {
char g_exe_path[1024];  // the test replaces kernel/main.cpp
}

namespace {

int events[2];

// The workqueue upcall runs as guest code, without host libc's thread pointer.
// Send the event's ident back through the pipe and stay in the upcall.
[[noreturn]] void manager(uint64_t, uint64_t, uint64_t, const uint64_t* list, uint64_t flags, uint64_t n) {
  if (n == 1 && (flags & 0x00100000 /* WQ_FLAG_THREAD_EVENT_MANAGER */)) {
    register long fd asm("x0") = events[1];
    register const uint64_t* buf asm("x1") = list;
    register long size asm("x2") = sizeof(*list);
    register long nr asm("x8") = SYS_write;
    asm volatile("svc #0" : "+r"(fd) : "r"(buf), "r"(size), "r"(nr) : "memory");
  }
  for (;;) asm volatile("wfe");
}

bool delivered(uint64_t ident) {
  // kevent_qos_s (kernel/kevent.cpp): EVFILT_USER, EV_ADD | EV_ONESHOT,
  // _PTHREAD_PRIORITY_EVENT_MANAGER_FLAG, NOTE_TRIGGER.
  struct Event {
    uint64_t id;
    int16_t filter;
    uint16_t flags;
    int32_t qos;
    uint64_t udata;
    uint32_t fflags, xflags;
    uint64_t data, ext[4];
  } ev{ident, -10, 0x11, 0x02000000, 0, 0x01000000, 0, 0, {}};
  idroid::kevent::workq_apply(reinterpret_cast<uint64_t>(&ev), 1);
  pollfd p{events[0], POLLIN, 0};
  uint64_t got = 0;
  if (poll(&p, 1, 2000) == 1 && read(events[0], &got, sizeof got) == sizeof got && got == ident)
    return true;
  fprintf(stderr, "manager event %llu not delivered (pending: %d)\n",
          static_cast<unsigned long long>(ident), idroid::kevent::workq_pending(true));
  return false;
}

}  // namespace

int main() {
  using namespace idroid;
  if (pipe(events) != 0) return 1;
  log_init();
  shm::init();
  ipc::init(1);
  proc::init_first(1);
  vm::reserve_all();
  threads::g_reg = {0, reinterpret_cast<uint64_t>(manager), 16384, 16, 8};
  if (!delivered(1)) return 1;
  auto child = proc::fork();
  if (child.err) return 1;
  if (child.v1) _exit(delivered(2) ? 0 : 1);
  int status;
  if (wait(&status) < 0 || !WIFEXITED(status) || WEXITSTATUS(status)) return 1;
  puts("workqueue: parent and child both received their manager event");
  return 0;
}
