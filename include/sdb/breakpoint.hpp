#pragma once
#include "sdb/memory.hpp"
#include <map>
namespace sdb {
struct Breakpoint {
  unsigned id;
  uint8_t original;
  bool installed;
  // The target replaced or unmapped the code; never touch the site again.
  bool lost = false;
};
class BreakpointManager {
public:
  explicit BreakpointManager(Memory &memory) : memory_(memory) {}
  void add(uint64_t address);
  void remove(unsigned id);
  // Compare every site with the byte SDB left there. Call whenever the target
  // has run; returns the IDs of breakpoints found lost since the last call.
  std::vector<unsigned> refresh();
  void disable(uint64_t address);
  void enable(uint64_t address);
  bool installed(uint64_t address) const;
  // Lift every inserted INT3 while a vfork child borrows the address space,
  // and return the sites to pass to enable() afterwards.
  std::vector<uint64_t> suspend();
  // Remove inherited INT3 bytes from a forked child before it runs untraced.
  void erase_from_copy(pid_t child) const;
  void overlay(uint64_t address, std::vector<uint8_t> &bytes) const;
  void patch(uint64_t address, const std::vector<uint8_t> &bytes);
  void clear() {
    points_.clear();
    next_id_ = 0;
  }
  const std::map<uint64_t, Breakpoint> &all() const { return points_; }

private:
  Memory &memory_;
  std::map<uint64_t, Breakpoint> points_;
  unsigned next_id_ = 0;
};
} // namespace sdb
