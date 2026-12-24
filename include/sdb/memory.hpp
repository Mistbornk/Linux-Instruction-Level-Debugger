#pragma once
#include "sdb/tracee.hpp"
#include <stdexcept>
#include <vector>
namespace sdb {
struct Region {
  uint64_t start, end;
  bool executable;
};
struct MemoryCorruption : std::runtime_error {
  using std::runtime_error::runtime_error;
};
class Memory {
public:
  explicit Memory(const Tracee &tracee) : tracee_(tracee) {}
  std::vector<Region> mappings() const;
  // Value of one /proc/<pid>/auxv entry supplied by the kernel at exec.
  uint64_t auxiliary(uint64_t type) const;
  bool mapped(uint64_t address) const;
  void require_executable(uint64_t address, size_t size) const;
  std::vector<uint8_t> read(uint64_t address, size_t size) const;
  std::vector<uint8_t> code(uint64_t address, size_t maximum) const;
  // All or nothing: a partial write is rolled back before throwing.
  void write(uint64_t address, const std::vector<uint8_t> &bytes) const;
  // Change one byte in a forked copy of the tracee that is still stopped.
  static void write_copy(pid_t child, uint64_t address, uint8_t byte);

private:
  const Tracee &tracee_;
};
} // namespace sdb
