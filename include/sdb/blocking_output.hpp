#pragma once
#include <array>
#include <ostream>
#include <streambuf>

namespace sdb {
// Routes a stream to a descriptor for this object's lifetime, waiting whenever
// it would block. The target shares our terminal or pipe and may have set
// O_NONBLOCK, which would otherwise put the stream in a permanent error state.
class BlockingOutput : public std::streambuf {
public:
  BlockingOutput(std::ostream &stream, int fd);
  ~BlockingOutput() override;
  BlockingOutput(const BlockingOutput &) = delete;
  BlockingOutput &operator=(const BlockingOutput &) = delete;

protected:
  int_type overflow(int_type value) override;
  int sync() override;

private:
  std::ostream &stream_;
  std::streambuf *previous_;
  int fd_;
  std::array<char, 4096> buffer_;
};
} // namespace sdb
