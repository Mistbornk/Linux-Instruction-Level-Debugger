#include "sdb/memory.hpp"
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <elf.h>
#include <fcntl.h>
#include <fstream>
#include <limits>
#include <sstream>
#include <unistd.h>
namespace sdb {
namespace {
struct Descriptor {
  int fd;
  Descriptor(pid_t pid, int flags)
      : fd(open(("/proc/" + std::to_string(pid) + "/mem").c_str(),
                flags | O_CLOEXEC)) {
    if (fd < 0)
      throw std::runtime_error("open memory: " +
                               std::string(std::strerror(errno)));
  }
  ~Descriptor() { close(fd); }
};
void range(uint64_t address, size_t size) {
  if (!size ||
      address > static_cast<uint64_t>(std::numeric_limits<off_t>::max()) ||
      size - 1 >
          static_cast<uint64_t>(std::numeric_limits<off_t>::max()) - address)
    throw std::runtime_error("invalid memory range");
}
// Advances done past every byte that reached the target, even when throwing.
void write_all(int fd, uint64_t address, const std::vector<uint8_t> &bytes,
               size_t &done) {
  while (done < bytes.size()) {
    ssize_t n =
        pwrite(fd, bytes.data() + done, bytes.size() - done, address + done);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0)
      throw std::runtime_error(
          "memory write failed: " +
          std::string(n < 0 ? std::strerror(errno) : "no progress"));
    done += static_cast<size_t>(n);
  }
}
} // namespace
std::vector<Region> Memory::mappings() const {
  tracee_.require_stopped();
  std::ifstream file("/proc/" + std::to_string(tracee_.pid()) + "/maps");
  if (!file)
    throw std::runtime_error("cannot read process mappings");
  std::vector<Region> result;
  std::string line;
  while (std::getline(file, line)) {
    Region region{};
    char dash;
    std::string perms;
    std::istringstream stream(line);
    if (!(stream >> std::hex >> region.start >> dash >> region.end >> perms) ||
        dash != '-' || region.start >= region.end || perms.size() < 3)
      throw std::runtime_error("malformed process mapping");
    region.executable = perms[2] == 'x';
    result.push_back(region);
  }
  if (file.bad())
    throw std::runtime_error("process mapping read failed");
  return result;
}
uint64_t Memory::auxiliary(uint64_t type) const {
  tracee_.require_stopped();
  std::ifstream file("/proc/" + std::to_string(tracee_.pid()) + "/auxv",
                     std::ios::binary);
  Elf64_auxv_t entry{};
  while (file.read(reinterpret_cast<char *>(&entry), sizeof(entry)) &&
         entry.a_type != AT_NULL) {
    if (entry.a_type == type)
      return entry.a_un.a_val;
  }
  throw std::runtime_error("cannot read process auxiliary vector");
}
bool Memory::mapped(uint64_t address) const {
  const auto regions = mappings();
  return std::any_of(regions.begin(), regions.end(), [&](const Region &region) {
    return address >= region.start && address < region.end;
  });
}
void Memory::require_executable(uint64_t address, size_t size) const {
  range(address, size);
  uint64_t cursor = address;
  const uint64_t end = address + size;
  for (const auto &region : mappings()) {
    if (cursor < region.start)
      break;
    if (cursor >= region.end)
      continue;
    if (!region.executable)
      break;
    cursor = std::min(end, region.end);
    if (cursor == end)
      return;
  }
  throw std::runtime_error("the target address is outside executable memory");
}
std::vector<uint8_t> Memory::read(uint64_t address, size_t size) const {
  tracee_.require_stopped();
  range(address, size);
  Descriptor fd(tracee_.pid(), O_RDONLY);
  std::vector<uint8_t> bytes(size);
  size_t done = 0;
  while (done < size) {
    ssize_t n = pread(fd.fd, bytes.data() + done, size - done, address + done);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0)
      throw std::runtime_error("memory read failed");
    done += static_cast<size_t>(n);
  }
  return bytes;
}
std::vector<uint8_t> Memory::code(uint64_t address, size_t maximum) const {
  for (const auto &region : mappings()) {
    if (region.executable && address >= region.start && address < region.end)
      return read(address, std::min<uint64_t>(maximum, region.end - address));
  }
  throw std::runtime_error("the target address is outside executable memory");
}
void Memory::write(uint64_t address, const std::vector<uint8_t> &bytes) const {
  auto original = read(address, bytes.size());
  Descriptor fd(tracee_.pid(), O_RDWR);
  size_t written = 0;
  try {
    write_all(fd.fd, address, bytes, written);
  } catch (...) {
    // Restore only what changed; a refused write left the target intact.
    original.resize(written);
    try {
      size_t restored = 0;
      write_all(fd.fd, address, original, restored);
    } catch (...) {
      throw MemoryCorruption("memory rollback failed; session must terminate");
    }
    throw;
  }
}
void Memory::write_copy(pid_t child, uint64_t address, uint8_t byte) {
  Descriptor fd(child, O_RDWR);
  size_t written = 0;
  write_all(fd.fd, address, {byte}, written);
}
} // namespace sdb
