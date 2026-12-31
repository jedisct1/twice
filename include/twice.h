#ifndef TWICE_H
#define TWICE_H 1

#ifdef __APPLE__
#define __APPLE_USE_RFC_3542 // for IPV6_DONTFRAG
#endif

#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/if_tun.h>
#endif

#ifdef __APPLE__
#include <net/if_utun.h>
#include <sys/kern_control.h>
#include <sys/sys_domain.h>
#endif

#define VERSION_STRING "0.3.0"

#define HIAE_KEYBYTES 32
#define HIAE_NONCEBYTES 16
#define HIAE_MACBYTES 16

#ifdef __NetBSD__
#define DEFAULT_MTU 1420
#else
#define DEFAULT_MTU 1420
#endif
#define TUN_MTU DEFAULT_MTU
#define RECONNECT_ATTEMPTS 100
#define MAX_PACKET_LEN 65536
#define TIMEOUT (60 * 1000)
#define ACCEPT_TIMEOUT (10 * 1000)
#define DEFAULT_CLIENT_IP "192.168.193.1"
#define DEFAULT_SERVER_IP "192.168.193.254"
#define DEFAULT_PORT "41194"

#define MTU_PROBE_MAGIC 0xFFFFFFFFFFFFFFFEULL // Even, like the sessions of the client
#define MTU_MIN 576
#define MTU_MAX 9000
#define MTU_PROBE_TIMEOUT_MS 500
#define MTU_PROBE_RETRIES 2
#define MTU_OVERHEAD 46 // UDP + IP + encapsulation overhead
#define MTU_MIN_IPV6 1280

#define REPLAY_WORDS 128     // Enough to remember the last 8128 packets
#define NEW_SESSION_AFTER 15 // Seconds without receiving anything

#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && \
    __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__ && !defined(NATIVE_BIG_ENDIAN)
#define NATIVE_BIG_ENDIAN
#endif

#ifdef NATIVE_BIG_ENDIAN
#define endian_swap16(x) __builtin_bswap16(x)
#define endian_swap32(x) __builtin_bswap32(x)
#define endian_swap64(x) __builtin_bswap64(x)
#else
#define endian_swap16(x) (x)
#define endian_swap32(x) (x)
#define endian_swap64(x) (x)
#endif

extern volatile sig_atomic_t exit_signal_received;

// Also used as the nonce
typedef struct __attribute__((packed)) PacketHeader_ {
    uint64_t session; // Time when the session started
    uint64_t counter;
} PacketHeader;

typedef struct __attribute__((aligned(16))) UdpBuf_ {
    PacketHeader  header;
    unsigned char data[MAX_PACKET_LEN];
    unsigned char tag[HIAE_MACBYTES];
    size_t        pos;
} UdpBuf;

typedef struct ReplayWindow_ {
    uint64_t session;
    uint64_t max_counter;
    uint64_t received[REPLAY_WORDS]; // One bit per packet
} ReplayWindow;

#endif