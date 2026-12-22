require 'socket'
require 'timeout'

# Connect with a deadline and report the real error. macOS 27 answers EISCONN
# to a second connect() on a refused non-blocking socket, which Ruby 2.6's
# Socket.tcp(connect_timeout:) takes for success. A blocking connect does not.
def guest_tcp(host, port, seconds)
  socket = Timeout.timeout(seconds, Errno::ETIMEDOUT) { TCPSocket.new(host, port) }
  return socket unless block_given?

  begin
    yield socket
  ensure
    socket.close unless socket.closed?
  end
end
