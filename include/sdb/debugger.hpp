#pragma once
#include "sdb/command.hpp"
#include "sdb/disassembler.hpp"
#include <optional>
namespace sdb {
class Debugger {
public:
  // for main() operation
  Debugger() : memory_(tracee_), points_(memory_) {}
  void load(const std::vector<std::string> &arguments);
  bool execute(const Command &command);
  void reset() noexcept;

private:
  void run(Resume mode);
  // Resume until a stop the user should see, handling new tasks on the way.
  Event advance(Resume mode, int signal = 0);
  // advance() by one instruction without exposing our trap flag to the target.
  Event step(int signal);
  void run_to_entry(uint64_t entry);
  bool at_syscall_instruction(uint64_t address) const;
  void report(Event event);
  void display() const;
  void print_registers() const;
  Tracee tracee_;
  Memory memory_;
  BreakpointManager points_;
  Disassembler disassembler_;
  uint64_t base_ = 0;
  int pending_signal_ = 0;
  bool loading_ = false;
  bool has_threads_ = false;
  std::optional<uint64_t> syscall_number_;
};
} // namespace sdb
