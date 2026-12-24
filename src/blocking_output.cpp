#include "sdb/blocking_output.hpp"
#include <cerrno>
#include <poll.h>
#include <unistd.h>

namespace sdb {
BlockingOutput::BlockingOutput(std::ostream &stream, int fd)
    : stream_(stream), previous_(nullptr), fd_(fd) {
  setp(buffer_.data(), buffer_.data() + buffer_.size());
  stream_.flush();
  previous_ = stream_.rdbuf(this);
}
BlockingOutput::~BlockingOutput() {
  sync();
  stream_.rdbuf(previous_);
}
BlockingOutput::int_type BlockingOutput::overflow(int_type value) {
  if (sync() < 0)
    return traits_type::eof();
  if (!traits_type::eq_int_type(value, traits_type::eof())) {
    *pptr() = traits_type::to_char_type(value);
    pbump(1);
  }
  return traits_type::not_eof(value);
}
int BlockingOutput::sync() {
  const char *next = pbase();
  int result = 0;
  while (next < pptr()) {
    const ssize_t count =
        write(fd_, next, static_cast<size_t>(pptr() - next));
    if (count >= 0) {
      next += count;
      continue;
    }
    if (errno == EINTR)
      continue;
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      pollfd ready{fd_, POLLOUT, 0};
      if (poll(&ready, 1, -1) >= 0 || errno == EINTR)
        continue;
    }
    result = -1;
    break;
  }
  setp(buffer_.data(), buffer_.data() + buffer_.size());
  return result;
}
} // namespace sdb
