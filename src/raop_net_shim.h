// SPDX-License-Identifier: Apache-2.0
#pragma once
//
// raop_net_shim.h -- the few lines that differ between bsd sockets and winsock.
// ----------------------------------------------------------------------------
// private to raop_loop.cpp and raop_mdns.cpp; never included by a public
// header, so no system socket header leaks into a user of the library.

#ifdef _WIN32
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #ifndef NOMINMAX
    #define NOMINMAX
  #endif
  #include <winsock2.h>
  #include <ws2tcpip.h>
#else
  #include <arpa/inet.h>
  #include <errno.h>
  #include <fcntl.h>
  #include <netdb.h>
  #include <netinet/in.h>
  #include <netinet/tcp.h>
  #include <poll.h>
  #include <sys/socket.h>
  #include <unistd.h>
#endif

#include <cstdint>
#include <cstring>
#include <string>

namespace fxchain::raop_net {

#ifdef _WIN32
using sock_t   = SOCKET;
using pollfd_t = WSAPOLLFD;
using buflen_t = int;
constexpr sock_t kBadSock   = INVALID_SOCKET;
constexpr short  kPollIn    = POLLRDNORM;
constexpr short  kPollOut   = POLLWRNORM;
constexpr int    kSendFlags = 0;
constexpr int    kShutWrite = SD_SEND;
inline int  lastError()              { return WSAGetLastError(); }
inline bool wouldBlock(int e)        { return e == WSAEWOULDBLOCK; }
inline bool connectInProgress(int e) { return e == WSAEWOULDBLOCK || e == WSAEINPROGRESS; }
inline void closeSocket(sock_t s)    { ::closesocket(s); }
inline bool setNonBlocking(sock_t s) { u_long one = 1; return ::ioctlsocket(s, FIONBIO, &one) == 0; }
inline int  pollSockets(pollfd_t* p, size_t n, int ms) { return ::WSAPoll(p, ULONG(n), ms); }
inline std::string errorText(int e)  { return "winsock error " + std::to_string(e); }
// winsock needs one WSAStartup per user; the calls are reference counted.
struct WinsockInit {
    WinsockInit()  { WSADATA wsa; ::WSAStartup(MAKEWORD(2, 2), &wsa); }
    ~WinsockInit() { ::WSACleanup(); }
};
#else
using sock_t   = int;
using pollfd_t = pollfd;
using buflen_t = size_t;
constexpr sock_t kBadSock   = -1;
constexpr short  kPollIn    = POLLIN;
constexpr short  kPollOut   = POLLOUT;
#ifdef MSG_NOSIGNAL
constexpr int    kSendFlags = MSG_NOSIGNAL;
#else
constexpr int    kSendFlags = 0;
#endif
constexpr int    kShutWrite = SHUT_WR;
inline int  lastError()              { return errno; }
inline bool wouldBlock(int e)        { return e == EAGAIN || e == EWOULDBLOCK; }
inline bool connectInProgress(int e) { return e == EINPROGRESS || e == EAGAIN || e == EWOULDBLOCK; }
inline void closeSocket(sock_t s)    { ::close(s); }
inline bool setNonBlocking(sock_t s) {
    const int f = ::fcntl(s, F_GETFL, 0);
    return f >= 0 && ::fcntl(s, F_SETFL, f | O_NONBLOCK) == 0;
}
inline int  pollSockets(pollfd_t* p, size_t n, int ms) { return ::poll(p, nfds_t(n), ms); }
inline std::string errorText(int e)  { return std::strerror(e); }
struct WinsockInit {};   // nothing to do on posix
#endif

// macOS has no MSG_NOSIGNAL; SO_NOSIGPIPE on the socket does the same job.
inline void disableSigpipe(sock_t s) {
#ifdef SO_NOSIGPIPE
    int one = 1;
    ::setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, reinterpret_cast<const char*>(&one), sizeof(one));
#else
    (void)s;
#endif
}

inline bool toSockAddr(const std::string& ip, uint16_t port, sockaddr_in& out) {
    std::memset(&out, 0, sizeof(out));
    out.sin_family = AF_INET;
    out.sin_port   = htons(port);
    return ::inet_pton(AF_INET, ip.c_str(), &out.sin_addr) == 1;
}

inline std::string ipText(const in_addr& a) {
    char buf[INET_ADDRSTRLEN] = {0};
    ::inet_ntop(AF_INET, const_cast<in_addr*>(&a), buf, sizeof(buf));
    return buf;
}

} // namespace fxchain::raop_net
