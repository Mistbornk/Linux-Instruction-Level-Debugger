#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <vector>
#include <sys/types.h>
#include <sys/user.h>

namespace sdb {
enum class State { Empty, Stopped, Running, Exited };
enum class Resume { Step, Continue, Syscall };
enum class Stop {
  Exit,
  Killed,
  Signal,
  BreakpointTrap,
  Step,
  SyscallEntry,
  SyscallExit,
  Exec,
  // The kernel auto-attaches the new task; release() it before resuming.
  Fork,
  Vfork,
  VforkDone,
  Clone
};
struct Event {
  Stop kind;
  int signal = 0;
  int exit_code = 0;
  uint64_t syscall_number = 0;
  int64_t result = 0;
  pid_t child = -1;
};
// Owns exactly one launched process and traces only its main thread.
class Tracee {
public:
  ~Tracee();
  Tracee() = default;
  Tracee(const Tracee &) = delete;
  Tracee &operator=(const Tracee &) = delete;
  void launch(const std::vector<std::string> &arguments);
  Event resume(Resume mode, int signal = 0);
  // Detach a task reported by Fork, Vfork or Clone; it continues untraced.
  void release(pid_t child);
  void terminate() noexcept;
  std::optional<Event> poll_exit();
  void require_stopped() const;
  user_regs_struct registers() const;
  void registers(const user_regs_struct &regs);
  pid_t pid() const { return pid_; }
  State state() const { return state_; }

private:
  Event wait(Resume mode, bool signal_injected);
  pid_t pid_ = -1;
  State state_ = State::Empty;
};
} // namespace sdb
