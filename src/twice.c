#include "twice.h"
#include "os.h"
#include <sys/stat.h>

// HiAE function declarations
int HiAE_encrypt(const uint8_t *key, const uint8_t *nonce, const uint8_t *msg, uint8_t *ct,
                 size_t msg_len, const uint8_t *ad, size_t ad_len, uint8_t *tag);
int HiAE_decrypt(const uint8_t *key, const uint8_t *nonce, uint8_t *msg, const uint8_t *ct,
                 size_t ct_len, const uint8_t *ad, size_t ad_len, const uint8_t *tag);
int HiAE_mac(const uint8_t *key, const uint8_t *nonce, const uint8_t *data, size_t data_len,
             uint8_t *tag);

static const int POLLFD_TUN = 0, POLLFD_UDP = 1, POLLFD_COUNT = 2;

#define MAX_CMDS 32
#define CMD_BIT(i) ((uint32_t) 1U << (i))

typedef struct Context_ {
    const char *wanted_if_name;
    const char *local_tun_ip;
    const char *remote_tun_ip;
    const char *server_ip_or_name;
    const char *server_port;
    const char *wanted_ext_gw_ip;
    const char *(*substs)[2];
    const char             *key_file; // Path to key file
    char                    local_tun_ip6[INET6_ADDRSTRLEN];
    char                    remote_tun_ip6[INET6_ADDRSTRLEN];
    char                    ext_if_name[64];
    char                    ext_if_name6[64];
    char                    client_ip[NI_MAXHOST];
    char                    ext_gw_ip[64];
    char                    server_ip[64];
    char                    if_name[IFNAMSIZ];
    int                     is_server;
    int                     wanted_ipv6;
    int                     ipv6;
    int                     ipv6_available;
    int                     server_is_ipv6;
    int                     tun_fd;
    int                     udp_fd;
    int                     firewall_rules_set;
    uint32_t                applied_gw;
    uint32_t                applied_base;
    uint32_t                applied_ipv6;
    int                     tun_mtu;
    int                     mtu_discovery; // Enable MTU discovery
    struct sockaddr_storage client_addr;
    socklen_t               client_addr_len;
    int                     client_connected;
    unsigned int            reconnect_attempts;
    uint64_t                packet_random;      // Random value for packet header
    uint64_t                packet_counter;     // Counter for packet header
    uint8_t                 key[HIAE_KEYBYTES]; // Encryption key (all-zero if no key file)
    int                     key_loaded;         // Whether encryption key has been loaded
    ReorderState            reorder;            // Packet reordering state
    struct timespec         last_reorder_check; // Last time we checked for timeouts
    UdpBuf                  udp_buf;
    struct pollfd           fds[2];
} Context;

volatile sig_atomic_t exit_signal_received;

// Forward declarations
static void reorder_init(ReorderState *state);
static void reorder_cleanup(ReorderState *state);
static void reorder_check_timeouts(Context *context);
static int  reorder_deliver_buffered(Context *context);
static int  reorder_process_packet(Context *context, uint64_t random_value, uint64_t counter,
                                   const unsigned char *data, size_t len);
static int  discover_mtu(Context *context);
static int  get_effective_tun_mtu(int base_mtu, int key_loaded);

// Read secure random bytes from /dev/urandom
static int get_random_bytes(void *buf, size_t len)
{
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) {
        return -1;
    }

    size_t total = 0;
    while (total < len) {
        ssize_t n = read(fd, (uint8_t *) buf + total, len - total);
        if (n <= 0) {
            close(fd);
            return -1;
        }
        total += n;
    }

    close(fd);
    return 0;
}

// Load encryption key from file
static int load_key(Context *context)
{
    // Initialize with all-zero key for authentication-only mode
    memset(context->key, 0, HIAE_KEYBYTES);

    if (!context->key_file) {
        // No key file specified - use all-zero key for MAC only
        printf("Running in authentication-only mode (no encryption)\n");
        return 0;
    }

    FILE *fp = fopen(context->key_file, "rb");
    if (!fp) {
        fprintf(stderr, "Failed to open key file: %s\n", context->key_file);
        return -1;
    }

    size_t n = fread(context->key, 1, HIAE_KEYBYTES, fp);
    fclose(fp);

    if (n != HIAE_KEYBYTES) {
        fprintf(stderr, "Key file must contain exactly %d bytes\n", HIAE_KEYBYTES);
        return -1;
    }

    context->key_loaded = 1;
    printf("Running in encrypted mode with authentication\n");
    return 0;
}

// Cleanup sensitive data before exit
static void cleanup_context(Context *context)
{
    if (context) {
        // Clear sensitive key material
        if (context->key_loaded) {
            memset(context->key, 0, HIAE_KEYBYTES);
        }

        // Cleanup reordering state
        reorder_cleanup(&context->reorder);
    }
}

static void signal_handler(int sig)
{
    signal(sig, SIG_DFL);
    exit_signal_received = 1;
}

static int apply_cmds(const char *substs[][2], Cmds cmds, uint32_t *applied)
{
    size_t i;
    int    ret;

    if (cmds.set == NULL) {
        return 0;
    }
    for (i = 0; cmds.set[i] != NULL; i++) {
        if (i >= MAX_CMDS) {
            fprintf(stderr, "Too many routing commands\n");
            return -1;
        }
        if ((ret = shell_cmd(substs, cmds.set[i], 0)) < 0) {
            return -1;
        }
        if (ret == 0) {
            *applied |= CMD_BIT(i);
        }
    }
    return 0;
}

static int undo_cmds(const char *substs[][2], Cmds cmds, uint32_t *applied, int silent)
{
    size_t n      = 0;
    int    failed = 0;

    if (cmds.set == NULL || cmds.unset == NULL) {
        *applied = 0;
        return 0;
    }
    while (n < MAX_CMDS && cmds.set[n] != NULL) {
        n++;
    }
    while (n-- > 0) {
        if ((*applied & CMD_BIT(n)) == 0) {
            continue;
        }
        if (cmds.unset[n] != NULL && shell_cmd(substs, cmds.unset[n], silent) < 0) {
            failed = 1;
            continue;
        }
        *applied &= ~CMD_BIT(n);
    }
    return failed ? -1 : 0;
}

static void cleanup_stale_rules(const Context *context)
{
    const Cmds tables[] = { firewall_ipv6_cmds(0, 0), firewall_ipv6_cmds(0, 1),
                            firewall_rules_cmds(0), firewall_gw_cmds(0) };
    uint32_t   all;
    size_t     i;

    for (i = 0; i < sizeof tables / sizeof tables[0]; i++) {
        all = ~(uint32_t) 0;
        (void) undo_cmds(context->substs, tables[i], &all, 1);
    }
}

static int apply_ipv6_rules(Context *context)
{
    Cmds ipv6_cmds;

    /* Never switch while IPv6 rules are in place, since that could briefly leak IPv6 */
    if (context->applied_ipv6 == 0) {
        context->ipv6 = context->wanted_ipv6 && context->ipv6_available;
    }
    ipv6_cmds = firewall_ipv6_cmds(context->is_server, context->ipv6);
    if (apply_cmds(context->substs, ipv6_cmds, &context->applied_ipv6) == 0 &&
        (!context->is_server || server_forwarding_setup(1, context->ext_if_name6) == 0)) {
        return 0;
    }
    if (!context->ipv6 || (context->is_server && context->ext_if_name[0] == 0) ||
        undo_cmds(context->substs, ipv6_cmds, &context->applied_ipv6, 0) != 0) {
        return -1;
    }
    context->ipv6 = 0;
    if (apply_cmds(context->substs, firewall_ipv6_cmds(context->is_server, 0),
                   &context->applied_ipv6) != 0) {
        return -1;
    }
    fprintf(stderr, "Unable to set up IPv6, continuing with IPv4 only\n");
    return 0;
}

static int firewall_rules(Context *context, int set)
{
    const Cmds gw_cmds   = firewall_gw_cmds(context->is_server);
    const Cmds base_cmds = firewall_rules_cmds(context->is_server);
    int        failed    = 0;

    if (set ? context->firewall_rules_set == 1
            : (context->firewall_rules_set == 0 && context->applied_gw == 0 &&
               context->applied_base == 0 && context->applied_ipv6 == 0)) {
        return 0;
    }
    if (set) {
        if (base_cmds.set == NULL) {
            fprintf(stderr,
                    "Routing commands for that operating system have not been "
                    "added yet.\n");
            return 0;
        }
        if ((!context->is_server || server_forwarding_setup(0, context->ext_if_name) == 0) &&
            apply_cmds(context->substs, gw_cmds, &context->applied_gw) == 0 &&
            apply_cmds(context->substs, base_cmds, &context->applied_base) == 0 &&
            apply_ipv6_rules(context) == 0) {
            context->firewall_rules_set = 1;
            return 0;
        }
    }
    failed |= undo_cmds(context->substs, firewall_ipv6_cmds(context->is_server, context->ipv6),
                        &context->applied_ipv6, 0) != 0;
    failed |= undo_cmds(context->substs, base_cmds, &context->applied_base, 0) != 0;
    failed |= undo_cmds(context->substs, gw_cmds, &context->applied_gw, 0) != 0;
    context->firewall_rules_set = 0;
    return (set || failed) ? -1 : 0;
}

static int set_route_mark(int fd)
{
#if defined(SO_MARK) && !defined(NO_DEFAULT_ROUTES)
    return setsockopt(fd, SOL_SOCKET, SO_MARK, (char *) (unsigned int[]) { 42069U },
                      sizeof(unsigned int));
#else
    (void) fd;
    return 0;
#endif
}

static int udp_server_socket(const char *address, const char *port)
{
    struct addrinfo hints, *res;
    int             eai;
    int             server_fd;
    int             err;

    memset(&hints, 0, sizeof hints);
    hints.ai_flags    = AI_PASSIVE;
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_addr     = NULL;
#if defined(__OpenBSD__) || defined(__DragonFly__)
    if (address == NULL) {
        hints.ai_family = AF_INET;
    }
#endif
    if ((eai = getaddrinfo(address, port, &hints, &res)) != 0 ||
        (res->ai_family != AF_INET && res->ai_family != AF_INET6)) {
        fprintf(stderr, "Unable to create the UDP server socket: [%s]\n", gai_strerror(eai));
        errno = EINVAL;
        return -1;
    }
    if ((server_fd = socket(res->ai_family, SOCK_DGRAM, IPPROTO_UDP)) == -1 ||
        setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, (char *) (int[]) { 1 }, sizeof(int)) != 0) {
        err = errno;
        if (server_fd != -1) {
            (void) close(server_fd);
        }
        freeaddrinfo(res);
        errno = err;
        return -1;
    }

    // Set larger socket buffers to handle burst traffic
    int rcvbuf = 4 * 1024 * 1024; // 4MB receive buffer
    int sndbuf = 4 * 1024 * 1024; // 4MB send buffer
    setsockopt(server_fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    setsockopt(server_fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
#if defined(IPPROTO_IPV6) && defined(IPV6_V6ONLY)
    (void) setsockopt(server_fd, IPPROTO_IPV6, IPV6_V6ONLY, (char *) (int[]) { 0 }, sizeof(int));
#endif
    printf("Listening on UDP %s:%s\n", address == NULL ? "*" : address, port);
    if (bind(server_fd, (struct sockaddr *) res->ai_addr, (socklen_t) res->ai_addrlen) != 0) {
        freeaddrinfo(res);
        return -1;
    }
    freeaddrinfo(res);

    return server_fd;
}

static int udp_client_socket(const char *address, const char *port)
{
    struct addrinfo hints, *res;
    int             eai;
    int             client_fd;
    int             err;

    printf("Connecting to UDP %s:%s...\n", address, port);
    memset(&hints, 0, sizeof hints);
    hints.ai_flags    = 0;
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_addr     = NULL;
    if ((eai = getaddrinfo(address, port, &hints, &res)) != 0 ||
        (res->ai_family != AF_INET && res->ai_family != AF_INET6)) {
        fprintf(stderr, "Unable to create the UDP client socket: [%s]\n", gai_strerror(eai));
        errno = EINVAL;
        return -1;
    }
    if ((client_fd = socket(res->ai_family, SOCK_DGRAM, IPPROTO_UDP)) == -1 ||
        set_route_mark(client_fd) != 0 ||
        connect(client_fd, (const struct sockaddr *) res->ai_addr, res->ai_addrlen) != 0) {
        err = errno;
        freeaddrinfo(res);
        if (client_fd != -1) {
            (void) close(client_fd);
        }
        errno = err;
        return -1;
    }

    // Set larger socket buffers to handle burst traffic
    int rcvbuf = 4 * 1024 * 1024; // 4MB receive buffer
    int sndbuf = 4 * 1024 * 1024; // 4MB send buffer
    setsockopt(client_fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    setsockopt(client_fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));

    freeaddrinfo(res);
    return client_fd;
}

static void client_disconnect(Context *context)
{
    context->client_connected = 0;
    memset(&context->client_addr, 0, sizeof context->client_addr);
    context->client_addr_len = 0;
}

#if !defined(NO_DEFAULT_ROUTES) && !defined(__linux__)
static int init_ext_gw(Context *context)
{
    int ep;

    if (context->wanted_ext_gw_ip != NULL) {
        if (strlen(context->wanted_ext_gw_ip) >= sizeof context->ext_gw_ip) {
            fprintf(stderr, "Gateway IP is too long\n");
            return -1;
        }
        snprintf(context->ext_gw_ip, sizeof context->ext_gw_ip, "%s", context->wanted_ext_gw_ip);
        return 0;
    }
    ep = get_endpoint_gw_ip(context->server_ip, context->server_is_ipv6, NULL, context->ext_gw_ip,
                            sizeof context->ext_gw_ip);
    if (ep < 0) {
        fprintf(stderr, "Unable to automatically determine the gateway IP\n");
        return -1;
    }
    return 0;
}

/*
 * Runs before each connection, while nothing uses the route to the server.
 * Our own route would hide how the server is reached now, so it's removed before looking again.
 * A failed removal almost always means the system already dropped it, after a network change.
 */
static int refresh_ext_gw(Context *context)
{
    const Cmds gw_cmds = firewall_gw_cmds(0);
    char       ext_gw_ip[64];
    int        ep;

    if (context->wanted_ext_gw_ip != NULL) {
        return 0;
    }
    if (undo_cmds(context->substs, gw_cmds, &context->applied_gw, 1) != 0) {
        context->applied_gw = 0;
    }
    ep = get_endpoint_gw_ip(context->server_ip, context->server_is_ipv6, context->if_name,
                            ext_gw_ip, sizeof ext_gw_ip);
    if (ep == 2 && get_default_gw_ip(ext_gw_ip, sizeof ext_gw_ip, context->server_is_ipv6) != 0) {
        char gw_check[64];
        int  gw_ep;

        if (context->ext_gw_ip[0] == 0) {
            return -1;
        }
        gw_ep = get_endpoint_gw_ip(context->ext_gw_ip, context->server_is_ipv6, context->if_name,
                                   gw_check, sizeof gw_check);
        if (gw_ep < 0 || gw_ep == 2) {
            return -1;
        }
        snprintf(ext_gw_ip, sizeof ext_gw_ip, "%s", context->ext_gw_ip);
    }
    if (ep < 0 || (ep == 2 && ext_gw_ip[0] == 0)) {
        return -1;
    }
    if (strcmp(ext_gw_ip, context->ext_gw_ip) != 0) {
        printf("Gateway changed from [%s] to [%s]\n", context->ext_gw_ip, ext_gw_ip);
        snprintf(context->ext_gw_ip, sizeof context->ext_gw_ip, "%s", ext_gw_ip);
    }
    if (context->firewall_rules_set == 1 &&
        apply_cmds(context->substs, gw_cmds, &context->applied_gw) != 0) {
        return -1;
    }
    return 0;
}
#endif

static int client_connect(Context *context)
{
    context->udp_buf.pos = 0;
    memset(context->udp_buf.data, 0, sizeof context->udp_buf.data);
#if !defined(NO_DEFAULT_ROUTES) && !defined(__linux__)
    if (refresh_ext_gw(context) != 0) {
        return -1;
    }
#endif
    context->udp_fd = udp_client_socket(context->server_ip, context->server_port);
    if (context->udp_fd == -1) {
        perror("UDP client connection failed");
        return -1;
    }
    fcntl(context->udp_fd, F_SETFL, fcntl(context->udp_fd, F_GETFL, 0) | O_NONBLOCK);

    if (firewall_rules(context, 1) != 0) {
        (void) close(context->udp_fd);
        context->udp_fd = -1;
        return -1;
    }
    context->fds[POLLFD_UDP] =
        (struct pollfd) { .fd = context->udp_fd, .events = POLLIN, .revents = 0 };
    puts("Connected");

    // Perform MTU discovery if enabled
    if (context->mtu_discovery) {
        int discovered_mtu = discover_mtu(context);
        // IPv6 needs an MTU of at least 1280.
        // Below that, Linux removes the tunnel's IPv6 routes and IPv6 would go around the VPN.
        if (context->ipv6 && discovered_mtu < MTU_MIN_IPV6 + HIAE_MACBYTES) {
            discovered_mtu = MTU_MIN_IPV6 + HIAE_MACBYTES;
        }
        if (discovered_mtu > 0 && discovered_mtu != context->tun_mtu) {
            context->tun_mtu  = discovered_mtu;
            int effective_mtu = get_effective_tun_mtu(context->tun_mtu, context->key_loaded);
            printf(
                "Setting TUN MTU to discovered value: %d bytes (effective: %d bytes, with "
                "authentication)\n",
                context->tun_mtu, effective_mtu);
            if (tun_set_mtu(context->if_name, effective_mtu) != 0) {
                perror("Failed to set discovered MTU");
            }
        }
    }

    return 0;
}

static int client_reconnect(Context *context)
{
    client_disconnect(context);
    if (context->udp_fd != -1) {
        close(context->udp_fd);
        context->udp_fd          = -1;
        context->fds[POLLFD_UDP] = (struct pollfd) { .fd = -1, .events = 0 };
    }

    // Reset reorder state on reconnect
    reorder_cleanup(&context->reorder);
    reorder_init(&context->reorder);

    if (context->is_server) {
        return 0;
    }
    while (exit_signal_received == 0 && context->reconnect_attempts < RECONNECT_ATTEMPTS) {
        unsigned int delay;

        context->reconnect_attempts++;
        delay = context->reconnect_attempts > 3 ? 3 : context->reconnect_attempts;
        sleep(delay);
        if (exit_signal_received != 0) {
            return -2;
        }
        puts("Trying to reconnect");
        if (client_connect(context) == 0) {
            return 0;
        }
    }
    return exit_signal_received != 0 ? -2 : -1;
}

static int valid_ip_packet(const unsigned char *data, size_t len, int allow_ipv6)
{
    if (len < 20) {
        return 0;
    }
    switch (data[0] >> 4) {
    case 4:
        return 1;
    case 6:
        return allow_ipv6 && len >= 40;
    default:
        return 0;
    }
}

static void tun_deliver(Context *context, const unsigned char *data, size_t len)
{
    if (valid_ip_packet(data, len, context->ipv6) &&
        tun_write(context->tun_fd, data, len) != (ssize_t) len) {
        perror("tun_write");
    }
}

// Initialize reorder state
static void reorder_init(ReorderState *state)
{
    state->expected_counter   = 1; // Start expecting counter 1 (first packet has ++counter = 1)
    state->highest_processed  = 0;
    state->random_value       = 0;
    state->random_initialized = 0;
    state->window_base        = 1;
    state->packets_received   = 0;
    state->packets_duplicated = 0;
    state->packets_reordered  = 0;
    state->packets_lost       = 0;

    // Mark all buffer slots as unoccupied. A slot's data buffer is never read
    // while it is unoccupied, so the megabytes of per-slot payload storage do
    // not need to be cleared here.
    for (int i = 0; i < REORDER_WINDOW_SIZE; i++) {
        state->buffer[i].occupied = 0;
    }
}

// Clean up reorder state
static void reorder_cleanup(ReorderState *state)
{
    // Just mark all slots as unoccupied - no need to free since it's preallocated
    for (int i = 0; i < REORDER_WINDOW_SIZE; i++) {
        state->buffer[i].occupied = 0;
    }
}

// Get current time in milliseconds
static uint64_t get_time_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

// Check if we should process buffered packets due to timeout
static void reorder_check_timeouts(Context *context)
{
    ReorderState *state       = &context->reorder;
    uint64_t      now_ms      = get_time_ms();
    uint64_t      min_counter = 0;
    int           have_min    = 0;
    int           have_old    = 0;

    for (int i = 0; i < REORDER_WINDOW_SIZE; i++) {
        BufferedPacket *pkt = &state->buffer[i];
        if (!pkt->occupied) {
            continue;
        }
        if (!have_min || pkt->counter < min_counter) {
            min_counter = pkt->counter;
            have_min    = 1;
        }
        uint64_t pkt_age_ms =
            now_ms - (pkt->timestamp.tv_sec * 1000 + pkt->timestamp.tv_nsec / 1000000);
        if (pkt_age_ms > REORDER_TIMEOUT_MS) {
            have_old = 1;
        }
    }

    // Once a buffered packet has waited past the timeout, stop waiting for the
    // gap and resume from the lowest buffered counter. Skipping to the lowest
    // counter (rather than to whichever timed-out slot is found first) keeps
    // deliveries ordered and never strands a lower-numbered buffered packet.
    if (have_old && have_min && min_counter > state->expected_counter) {
        state->packets_lost += (min_counter - state->expected_counter);
        state->expected_counter = min_counter;
        state->window_base      = min_counter;
        reorder_deliver_buffered(context);
    }
}

// Buffer a packet for later delivery
static int reorder_buffer_packet(ReorderState *state, uint64_t counter, const unsigned char *data,
                                 size_t len)
{
    int             slot = counter % REORDER_WINDOW_SIZE;
    BufferedPacket *pkt  = &state->buffer[slot];

    // Check if slot is already occupied with same counter (duplicate)
    if (pkt->occupied && pkt->counter == counter) {
        state->packets_duplicated++;
        return -1;
    }

    // Check if slot is occupied by a different packet (collision)
    if (pkt->occupied && pkt->counter != counter) {
        // This shouldn't happen if window size is enforced correctly
        fprintf(stderr, "Buffer slot collision: slot %d has counter %llu, trying to store %llu\n",
                slot, (unsigned long long) pkt->counter, (unsigned long long) counter);
        return -1; // Drop the packet rather than overwrite
    }

    // Store packet in preallocated slot
    pkt->occupied = 1;
    pkt->counter  = counter;
    pkt->len      = len;
    memcpy(pkt->data, data, len);
    clock_gettime(CLOCK_MONOTONIC, &pkt->timestamp);

    state->packets_reordered++;

    return 0;
}

// Try to deliver buffered packets that are now in sequence
static int reorder_deliver_buffered(Context *context)
{
    ReorderState *state     = &context->reorder;
    int           delivered = 0;

    while (1) {
        int             slot = state->expected_counter % REORDER_WINDOW_SIZE;
        BufferedPacket *pkt  = &state->buffer[slot];

        if (!pkt->occupied || pkt->counter != state->expected_counter) {
            break;
        }

        tun_deliver(context, pkt->data, pkt->len);

        // Mark slot as unoccupied
        pkt->occupied = 0;

        state->expected_counter++;
        state->highest_processed = state->expected_counter - 1;
        delivered++;
    }

    return delivered;
}

// Process a received packet through the reordering system
// Returns: 1 if packet should be delivered immediately, 0 if buffered, -1 if dropped
static int reorder_process_packet(Context *context, uint64_t random_value, uint64_t counter,
                                  const unsigned char *data, size_t len)
{
    ReorderState *state = &context->reorder;

    state->packets_received++;

    // First packet - initialize random value
    if (!state->random_initialized) {
        state->random_value       = random_value;
        state->random_initialized = 1;
        state->expected_counter   = counter;
        state->window_base        = counter;
    }

    // Check random value (detect peer restart)
    if (random_value != state->random_value) {
        fprintf(stderr, "Random value mismatch - peer restarted. Resetting reorder state.\n");
        reorder_cleanup(state);
        reorder_init(state);
        state->random_value       = random_value;
        state->random_initialized = 1;
        state->expected_counter   = counter;
        state->window_base        = counter;
    }

    // Check for duplicate
    if (counter < state->expected_counter) {
        state->packets_duplicated++;
        return -1; // Drop duplicate/old packet
    }

    // Check if this is the expected packet
    if (counter == state->expected_counter) {
        state->expected_counter++;
        state->highest_processed = counter;

        tun_deliver(context, data, len);

        // Try to deliver any buffered packets that are now in sequence
        reorder_deliver_buffered(context);

        // Update window base
        state->window_base = state->expected_counter;

        return 1; // Delivered
    }

    // Packet is in the future
    if (counter >= state->expected_counter + REORDER_WINDOW_SIZE) {
        // Too far ahead - we've likely lost many packets
        state->packets_lost += (counter - state->expected_counter);

        // Advance window
        state->expected_counter = counter;
        state->window_base      = counter;

        // Clear old buffer entries
        reorder_cleanup(state);
        reorder_init(state);
        state->random_value       = random_value;
        state->random_initialized = 1;
        state->expected_counter   = counter + 1;
        state->highest_processed  = counter;

        tun_deliver(context, data, len);

        return 1;
    }

    // Packet is within window but out of order - buffer it
    reorder_buffer_packet(state, counter, data, len);

    return 0; // Buffered
}

// Get effective TUN MTU accounting for authentication tag overhead
static int get_effective_tun_mtu(int base_mtu, int key_loaded)
{
    (void) key_loaded; // No longer used - always account for auth tag
    // Always account for authentication tag (used even without encryption)
    return base_mtu - HIAE_MACBYTES;
}

// Check if packet size would cause fragmentation after UDP encapsulation
static int check_packet_size(size_t packet_len, int tun_mtu, int key_loaded)
{
    (void) key_loaded; // No longer used - always account for auth tag
    // UDP encapsulation adds: 2 bytes length + 16 bytes header + UDP header (8) + IP header (20) =
    // 46 bytes minimum. Always add 16 bytes for authentication tag. Add some safety margin
    // for IPv6 or other headers
    size_t overhead      = 46 + HIAE_MACBYTES;
    size_t max_safe_size = tun_mtu + overhead;

    if (packet_len > max_safe_size) {
        fprintf(stderr, "Dropping oversized packet (%zu bytes)\n", packet_len);
        return -1; // Drop packet
    }
    return 0; // Packet size OK
}

// Send an MTU probe packet of specified size
static int send_mtu_probe(Context *context, int probe_size)
{
    unsigned char probe_data[MAX_PACKET_LEN];
    unsigned char encrypted_data[MAX_PACKET_LEN];
    unsigned char auth_tag[HIAE_MACBYTES];
    PacketHeader  probe_header;

    // Set magic values to identify as MTU probe
    probe_header.random_value = endian_swap64(MTU_PROBE_MAGIC);
    probe_header.counter      = endian_swap64(MTU_PROBE_MAGIC);

    // Fill probe data with pattern
    memset(probe_data, 0xAA, probe_size);

    // Process data based on encryption mode
    void  *data_to_send = probe_data;
    size_t data_len     = probe_size;

    if (context->key_loaded) {
        // Full encryption with authentication
        if (HiAE_encrypt(context->key, (uint8_t *) &probe_header, probe_data, encrypted_data,
                         probe_size, NULL, 0, auth_tag) != 0) {
            fprintf(stderr, "MTU probe encryption failed\n");
            return -1;
        }
        data_to_send = encrypted_data;
    } else {
        // Authentication only (no encryption) with all-zero key
        if (HiAE_mac(context->key, (uint8_t *) &probe_header, probe_data, probe_size, auth_tag) !=
            0) {
            fprintf(stderr, "MTU probe MAC generation failed\n");
            return -1;
        }
    }

    // Always send header, data, and tag (just like normal packets)
    struct iovec iov[3] = { { .iov_base = &probe_header, .iov_len = sizeof(PacketHeader) },
                            { .iov_base = data_to_send, .iov_len = data_len },
                            { .iov_base = auth_tag, .iov_len = HIAE_MACBYTES } };

    if (writev(context->udp_fd, iov, 3) < 0) {
        return -1;
    }

    return 0;
}

// Wait for MTU probe response
static int recv_mtu_probe(Context *context, int expected_size, int timeout_ms)
{
    struct pollfd pfd = { .fd = context->udp_fd, .events = POLLIN };
    unsigned char packet_buf[sizeof(PacketHeader) + MAX_PACKET_LEN + HIAE_MACBYTES];

    int ret = poll(&pfd, 1, timeout_ms);
    if (ret <= 0) {
        return 0; // Timeout or error
    }

    ssize_t recvlen = recv(context->udp_fd, packet_buf, sizeof(packet_buf), 0);
    if (recvlen < (ssize_t) (sizeof(PacketHeader) + HIAE_MACBYTES)) {
        return 0; // Too small to be a valid authenticated packet
    }

    PacketHeader header;
    memcpy(&header, packet_buf, sizeof(PacketHeader));

    // Check if this is an MTU probe response
    if (endian_swap64(header.random_value) == MTU_PROBE_MAGIC &&
        endian_swap64(header.counter) == MTU_PROBE_MAGIC) {
        // Calculate data length (excluding header and auth tag)
        size_t data_len = recvlen - sizeof(PacketHeader) - HIAE_MACBYTES;

        // Verify the authentication tag
        unsigned char *data_ptr = packet_buf + sizeof(PacketHeader);
        unsigned char *tag_ptr  = packet_buf + sizeof(PacketHeader) + data_len;
        unsigned char  decrypted_data[MAX_PACKET_LEN];

        if (context->key_loaded) {
            // Full decryption with authentication verification
            if (HiAE_decrypt(context->key, (uint8_t *) &header, decrypted_data, data_ptr, data_len,
                             NULL, 0, tag_ptr) != 0) {
                return 0; // Authentication failed
            }
        } else {
            // Verify MAC only (no decryption)
            unsigned char computed_tag[HIAE_MACBYTES];
            if (HiAE_mac(context->key, (uint8_t *) &header, data_ptr, data_len, computed_tag) !=
                0) {
                return 0; // MAC computation failed
            }
            // Compare tags
            if (memcmp(tag_ptr, computed_tag, HIAE_MACBYTES) != 0) {
                return 0; // Authentication failed
            }
        }

        // Check if data length matches expected size
        if (data_len == (size_t) expected_size) {
            context->reconnect_attempts = 0;
            return 1; // Success
        }
    }

    return 0;
}

// Test if a specific MTU size works
static int test_mtu_size(Context *context, int test_size)
{
    for (int retry = 0; retry < MTU_PROBE_RETRIES; retry++) {
        if (send_mtu_probe(context, test_size) < 0) {
            continue;
        }

        if (recv_mtu_probe(context, test_size, MTU_PROBE_TIMEOUT_MS)) {
            return 1; // Size works
        }
    }

    return 0; // Size doesn't work
}

// Perform MTU discovery using binary search
static int discover_mtu(Context *context)
{
    if (context->is_server) {
        return DEFAULT_MTU; // Server doesn't initiate MTU discovery
    }

    printf("Starting MTU discovery...\n");

    int min_mtu  = MTU_MIN;
    int max_mtu  = MTU_MAX;
    int best_mtu = MTU_MIN;

    // Binary search for optimal MTU
    while (min_mtu <= max_mtu) {
        int test_mtu = (min_mtu + max_mtu) / 2;

        printf("Testing MTU %d... ", test_mtu);
        fflush(stdout);

        // Calculate probe data size: test_mtu minus all overheads
        // MTU_OVERHEAD (46) = UDP(8) + IP(20) + packet header(16) + 2 bytes for length
        // Also subtract HIAE_MACBYTES (16) since auth tag is always added
        int probe_data_size = test_mtu - MTU_OVERHEAD - HIAE_MACBYTES;

        if (probe_data_size > 0 && test_mtu_size(context, probe_data_size)) {
            printf("OK\n");
            best_mtu = test_mtu;
            min_mtu  = test_mtu + 1;
        } else {
            printf("Failed\n");
            max_mtu = test_mtu - 1;
        }
    }

    // Calculate TUN MTU from best discovered MTU
    // best_mtu includes: UDP + IP + packet header + auth tag
    // TUN MTU = best_mtu - MTU_OVERHEAD - HIAE_MACBYTES
    int tun_mtu = best_mtu - MTU_OVERHEAD - HIAE_MACBYTES;

    // Ensure it's at least the minimum
    if (tun_mtu < MTU_MIN) {
        tun_mtu = MTU_MIN;
    }

    printf("MTU discovery complete: %d bytes (TUN MTU: %d)\n", best_mtu, tun_mtu);

    return tun_mtu;
}

static int event_loop(Context *context)
{
    struct pollfd *const fds = context->fds;
    UdpBuf               tun_buf;
    ssize_t              len;
    int                  found_fds;

    if (exit_signal_received != 0) {
        return -2;
    }

    // Check for timeout on buffered packets periodically
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    uint64_t ms_since_check = (now.tv_sec - context->last_reorder_check.tv_sec) * 1000 +
                              (now.tv_nsec - context->last_reorder_check.tv_nsec) / 1000000;
    if (ms_since_check >= REORDER_CHECK_INTERVAL_MS) {
        reorder_check_timeouts(context);
        context->last_reorder_check = now;
    }

    if ((found_fds = poll(fds, POLLFD_COUNT, REORDER_CHECK_INTERVAL_MS)) == -1) {
        return errno == EINTR ? 0 : -1;
    }

    // Handle TUN interface events
    if ((fds[POLLFD_TUN].revents & POLLERR) || (fds[POLLFD_TUN].revents & POLLHUP)) {
        puts("HUP (tun)");
        return -1;
    }
    if (fds[POLLFD_TUN].revents & POLLIN) {
        len = tun_read(context->tun_fd, tun_buf.data, sizeof tun_buf.data);
        if (len <= 0) {
            if (exit_signal_received != 0) {
                return -2;
            }
            perror("tun_read");
            return -1;
        }

        // Check packet size before transmission
        if (check_packet_size((size_t) len, context->tun_mtu, context->key_loaded) != 0) {
            return 0; // Drop oversized packet
        }
        if (!valid_ip_packet(tun_buf.data, (size_t) len, context->ipv6)) {
            return 0;
        }

        // Send TUN data over UDP with 128-bit header
        if (context->is_server && context->client_connected) {
            // Check for counter wrap and increment random value
            if (context->packet_counter == UINT64_MAX) {
                context->packet_random++;
                context->packet_counter = 0;
            } else {
                context->packet_counter++;
            }

            // Set up packet header with random value and counter
            tun_buf.header.random_value = endian_swap64(context->packet_random);
            tun_buf.header.counter      = endian_swap64(context->packet_counter);

            // Process data based on encryption mode
            unsigned char encrypted_data[MAX_PACKET_LEN];
            void         *data_to_send = tun_buf.data;
            size_t        data_len     = (size_t) len;

            if (context->key_loaded) {
                // Full encryption with authentication
                if (HiAE_encrypt(context->key, (uint8_t *) &tun_buf.header, tun_buf.data,
                                 encrypted_data, len, NULL, 0, tun_buf.tag) != 0) {
                    fprintf(stderr, "Encryption failed\n");
                    return -1;
                }
                data_to_send = encrypted_data;
            } else {
                // Authentication only (no encryption) with all-zero key
                if (HiAE_mac(context->key, (uint8_t *) &tun_buf.header, tun_buf.data, len,
                             tun_buf.tag) != 0) {
                    fprintf(stderr, "MAC generation failed\n");
                    return -1;
                }
            }

            // Always send header, data, and tag
            struct iovec iov[3] = { { .iov_base = &tun_buf.header,
                                      .iov_len  = sizeof(PacketHeader) },
                                    { .iov_base = data_to_send, .iov_len = data_len },
                                    { .iov_base = tun_buf.tag, .iov_len = HIAE_MACBYTES } };

            struct msghdr msg = { .msg_name       = &context->client_addr,
                                  .msg_namelen    = context->client_addr_len,
                                  .msg_iov        = iov,
                                  .msg_iovlen     = 3,
                                  .msg_control    = NULL,
                                  .msg_controllen = 0,
                                  .msg_flags      = 0 };

            if (sendmsg(context->udp_fd, &msg, 0) < 0) {
                if (errno != EAGAIN && errno != EWOULDBLOCK) {
                    // A server send error must not tear down the listening socket.
                    perror("Unable to send UDP packet to client");
                }
            }
        } else if (!context->is_server && context->udp_fd != -1) {
            // Check for counter wrap and increment random value
            if (context->packet_counter == UINT64_MAX) {
                context->packet_random++;
                context->packet_counter = 0;
            } else {
                context->packet_counter++;
            }

            // Set up packet header with random value and counter
            tun_buf.header.random_value = endian_swap64(context->packet_random);
            tun_buf.header.counter      = endian_swap64(context->packet_counter);

            // Process data based on encryption mode
            unsigned char encrypted_data[MAX_PACKET_LEN];
            void         *data_to_send = tun_buf.data;
            size_t        data_len     = (size_t) len;

            if (context->key_loaded) {
                // Full encryption with authentication
                if (HiAE_encrypt(context->key, (uint8_t *) &tun_buf.header, tun_buf.data,
                                 encrypted_data, len, NULL, 0, tun_buf.tag) != 0) {
                    fprintf(stderr, "Encryption failed\n");
                    return -1;
                }
                data_to_send = encrypted_data;
            } else {
                // Authentication only (no encryption) with all-zero key
                if (HiAE_mac(context->key, (uint8_t *) &tun_buf.header, tun_buf.data, len,
                             tun_buf.tag) != 0) {
                    fprintf(stderr, "MAC generation failed\n");
                    return -1;
                }
            }

            // Always send header, data, and tag
            struct iovec iov[3] = { { .iov_base = &tun_buf.header,
                                      .iov_len  = sizeof(PacketHeader) },
                                    { .iov_base = data_to_send, .iov_len = data_len },
                                    { .iov_base = tun_buf.tag, .iov_len = HIAE_MACBYTES } };

            if (writev(context->udp_fd, iov, 3) < 0) {
                if (errno != EAGAIN && errno != EWOULDBLOCK) {
                    perror("Unable to send UDP packet to server");
                    return client_reconnect(context);
                }
            }
        }
    }

    // Handle UDP socket events
    if ((fds[POLLFD_UDP].revents & POLLERR) || (fds[POLLFD_UDP].revents & POLLHUP)) {
        // Only the client reconnects; the server keeps its listening socket and
        // drains the error through recvfrom below.
        if (!context->is_server) {
            puts("UDP socket error");
            return client_reconnect(context);
        }
    }
    if (fds[POLLFD_UDP].revents & (POLLIN | POLLERR | POLLHUP)) {
        if (context->is_server) {
            // Server: receive from any client and track the latest one
            struct sockaddr_storage from_addr;
            socklen_t               from_addr_len = sizeof(from_addr);
            unsigned char packet_buf[sizeof(PacketHeader) + MAX_PACKET_LEN + HIAE_MACBYTES];

            ssize_t recvlen = recvfrom(context->udp_fd, packet_buf, sizeof(packet_buf), 0,
                                       (struct sockaddr *) &from_addr, &from_addr_len);
            if (recvlen < (ssize_t) sizeof(PacketHeader)) {
                if (recvlen < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                    perror("UDP recvfrom failed");
                }
                return 0;
            }

            // Extract header
            PacketHeader header;
            memcpy(&header, packet_buf, sizeof(PacketHeader));

            // Extract header values for MTU probe check
            uint64_t recv_random  = endian_swap64(header.random_value);
            uint64_t recv_counter = endian_swap64(header.counter);

            // Check if this is an MTU probe packet (not encrypted)
            if (recv_random == MTU_PROBE_MAGIC && recv_counter == MTU_PROBE_MAGIC) {
                // Echo the probe packet back to the client
                if (sendto(context->udp_fd, packet_buf, recvlen, 0, (struct sockaddr *) &from_addr,
                           from_addr_len) < 0) {
                    perror("Failed to echo MTU probe");
                }
                return 0; // Don't process probe packets as normal data
            }

            // Calculate data and tag positions (tag is always present)
            if (recvlen < (ssize_t) (sizeof(PacketHeader) + HIAE_MACBYTES)) {
                fprintf(stderr, "Packet too small (missing authentication tag)\n");
                return 0;
            }

            unsigned char *encrypted_data = packet_buf + sizeof(PacketHeader);
            size_t         data_len       = recvlen - sizeof(PacketHeader) - HIAE_MACBYTES;
            unsigned char *tag            = packet_buf + sizeof(PacketHeader) + data_len;
            unsigned char  decrypted_data[MAX_PACKET_LEN];
            unsigned char *final_data = encrypted_data;

            if (context->key_loaded) {
                // Decrypt and verify with encryption key
                if (HiAE_decrypt(context->key, (uint8_t *) &header, decrypted_data, encrypted_data,
                                 data_len, NULL, 0, tag) != 0) {
                    fprintf(stderr, "Decryption or authentication failed\n");
                    return 0;
                }
                final_data = decrypted_data;
            } else {
                // Verify MAC only (no decryption) with all-zero key
                unsigned char expected_tag[HIAE_MACBYTES];
                if (HiAE_mac(context->key, (uint8_t *) &header, encrypted_data, data_len,
                             expected_tag) != 0) {
                    fprintf(stderr, "MAC verification failed\n");
                    return 0;
                }
                // Compare tags
                if (memcmp(tag, expected_tag, HIAE_MACBYTES) != 0) {
                    fprintf(stderr, "Authentication tag mismatch - packet rejected\n");
                    return 0;
                }
                // Data is not encrypted, use as-is
                final_data = encrypted_data;
            }

            // Update client address only after successful authentication
            memcpy(&context->client_addr, &from_addr, from_addr_len);
            context->client_addr_len = from_addr_len;
            if (!context->client_connected) {
                char client_ip[NI_MAXHOST];
                getnameinfo((const struct sockaddr *) &from_addr, from_addr_len, client_ip,
                            sizeof client_ip, NULL, 0, NI_NUMERICHOST | NI_NUMERICSERV);
                printf("Client connected from [%s]\n", client_ip);
                strcpy(context->client_ip, client_ip);
                context->client_connected = 1;
            }

            if (data_len > MAX_PACKET_LEN) {
                fprintf(stderr, "Invalid packet size received\n");
                return 0;
            }

            // Process packet through reordering system
            reorder_process_packet(context, recv_random, recv_counter, final_data, data_len);
        } else {
            // Client: receive from server
            unsigned char packet_buf[sizeof(PacketHeader) + MAX_PACKET_LEN + HIAE_MACBYTES];

            ssize_t recvlen = recv(context->udp_fd, packet_buf, sizeof(packet_buf), 0);
            if (recvlen < (ssize_t) sizeof(PacketHeader)) {
                if (recvlen < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                    perror("UDP recv failed");
                    return client_reconnect(context);
                }
                return 0;
            }

            // Extract header
            PacketHeader header;
            memcpy(&header, packet_buf, sizeof(PacketHeader));

            // Extract header values
            uint64_t recv_random  = endian_swap64(header.random_value);
            uint64_t recv_counter = endian_swap64(header.counter);

            // Calculate data and tag positions (tag is always present)
            if (recvlen < (ssize_t) (sizeof(PacketHeader) + HIAE_MACBYTES)) {
                fprintf(stderr, "Packet too small (missing authentication tag)\n");
                return client_reconnect(context);
            }

            unsigned char *encrypted_data = packet_buf + sizeof(PacketHeader);
            size_t         data_len       = recvlen - sizeof(PacketHeader) - HIAE_MACBYTES;
            unsigned char *tag            = packet_buf + sizeof(PacketHeader) + data_len;
            unsigned char  decrypted_data[MAX_PACKET_LEN];
            unsigned char *final_data = encrypted_data;

            if (context->key_loaded) {
                // Decrypt and verify with encryption key
                if (HiAE_decrypt(context->key, (uint8_t *) &header, decrypted_data, encrypted_data,
                                 data_len, NULL, 0, tag) != 0) {
                    fprintf(stderr, "Decryption or authentication failed\n");
                    return client_reconnect(context);
                }
                final_data = decrypted_data;
            } else {
                // Verify MAC only (no decryption) with all-zero key
                unsigned char expected_tag[HIAE_MACBYTES];
                if (HiAE_mac(context->key, (uint8_t *) &header, encrypted_data, data_len,
                             expected_tag) != 0) {
                    fprintf(stderr, "MAC verification failed\n");
                    return client_reconnect(context);
                }
                // Compare tags
                if (memcmp(tag, expected_tag, HIAE_MACBYTES) != 0) {
                    fprintf(stderr, "Authentication tag mismatch - packet rejected\n");
                    return client_reconnect(context);
                }
                // Data is not encrypted, use as-is
                final_data = encrypted_data;
            }

            if (data_len > MAX_PACKET_LEN) {
                fprintf(stderr, "Invalid packet size received\n");
                return client_reconnect(context);
            }

            context->reconnect_attempts = 0;

            // Process packet through reordering system
            reorder_process_packet(context, recv_random, recv_counter, final_data, data_len);
        }
    }
    return 0;
}

static int doit(Context *context)
{
    int ret;

    context->udp_fd           = -1;
    context->client_connected = 0;
    memset(context->fds, 0, sizeof context->fds);
    context->fds[POLLFD_TUN] =
        (struct pollfd) { .fd = context->tun_fd, .events = POLLIN, .revents = 0 };

    // Initialize reorder state
    reorder_init(&context->reorder);
    clock_gettime(CLOCK_MONOTONIC, &context->last_reorder_check);

    if (context->is_server) {
        if ((context->udp_fd =
                 udp_server_socket(context->server_ip_or_name, context->server_port)) == -1) {
            perror("Unable to set up UDP server");
            return -1;
        }
        fcntl(context->udp_fd, F_SETFL, fcntl(context->udp_fd, F_GETFL, 0) | O_NONBLOCK);
        context->fds[POLLFD_UDP] = (struct pollfd) {
            .fd     = context->udp_fd,
            .events = POLLIN,
        };
    }
    if (!context->is_server && client_connect(context) != 0 &&
        (ret = client_reconnect(context)) != 0) {
        if (ret == -2) {
            return 0;
        }
        fprintf(stderr, "Unable to connect to server: [%s]\n", strerror(errno));
        return -1;
    }
    while ((ret = event_loop(context)) == 0)
        ;

    // Clean up reorder state
    reorder_cleanup(&context->reorder);

    return ret == -2 ? 0 : -1;
}

static void print_usage(FILE *out)
{
    fputs("twice " VERSION_STRING
          " usage:\n"
          "\n"
          "twice genkey [keyfile]   # Generate encryption key (default: vpn.key)\n"
          "twice --help|--version   # Show this help or the version\n"
          "\n"
          "twice \"server\"\n"
          "  <vpn server ip or name>|\"auto\"\n"
          "  <vpn server port>|\"auto\"\n"
          "  <tun interface>|\"auto\"\n"
          "  <local tun ip>|\"auto\"\n"
          "  <remote tun ip>|\"auto\"\n"
          "  <external ip>|\"auto\"\n"
          "  \"noipv6\"|\"auto\"\n\n"
          "twice \"client\"\n"
          "  <vpn server ip or name>\n"
          "  <vpn server port>|\"auto\"\n"
          "  <tun interface>|\"auto\"\n"
          "  <local tun ip>|\"auto\"\n"
          "  <remote tun ip>|\"auto\"\n"
          "  <gateway ip>|\"auto\"\n"
          "  \"noipv6\"|\"auto\"\n\n"
          "Options:\n"
          "  -k, --key <file>      Path to 256-bit key file for encryption\n"
          "  -m, --mtu <mtu>       Set TUN interface MTU (default: 1420)\n"
          "  -d, --discover-mtu    Automatically discover optimal MTU (client only)\n"
          "  -h, --help            Show this help\n"
          "  --version             Show the version\n\n"
          "Example:\n\n[server]\n"
          "  sudo ./twice server auto                      # listen on UDP port 41194\n"
          "  sudo ./twice -k vpn.key server auto           # with encryption\n"
          "  sudo ./twice -m 1380 server auto              # with custom MTU\n\n[client]\n"
          "  sudo ./twice client 34.216.127.34\n"
          "  sudo ./twice -k vpn.key client 34.216.127.34  # with encryption\n"
          "  sudo ./twice -d client 34.216.127.34          # with MTU discovery\n"
          "  sudo ./twice --mtu 1380 client 34.216.127.34\n\n"
          "Generate encryption key:\n"
          "  ./twice genkey            # creates vpn.key\n"
          "  ./twice genkey mykey.key  # creates mykey.key\n",
          out);
}

__attribute__((noreturn)) static void usage(void)
{
    print_usage(stderr);
    exit(254);
}

static int make_tun6_address(char out[INET6_ADDRSTRLEN], const char *ipv4)
{
    struct in_addr  in4;
    struct in6_addr in6 = {
        .s6_addr = { 0xfd, 0x54, 0x57, 0x49, 0x43, 0x45, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    };

    if (inet_pton(AF_INET, ipv4, &in4) != 1) {
        return -1;
    }
    memcpy(&in6.s6_addr[12], &in4, 4);
    return inet_ntop(AF_INET6, &in6, out, INET6_ADDRSTRLEN) == NULL ? -1 : 0;
}

static int get_tun6_addresses(Context *context)
{
    if (make_tun6_address(context->local_tun_ip6, context->local_tun_ip) != 0 ||
        make_tun6_address(context->remote_tun_ip6, context->remote_tun_ip) != 0) {
        return -1;
    }
    return 0;
}

static int resolve_ip(char *ip, size_t sizeof_ip, const char *ip_or_name)
{
    struct addrinfo hints, *res = NULL;
    int             eai;

    memset(&hints, 0, sizeof hints);
    hints.ai_flags    = 0;
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_addr     = NULL;
    if ((eai = getaddrinfo(ip_or_name, NULL, &hints, &res)) != 0 ||
        (res->ai_family != AF_INET && res->ai_family != AF_INET6) ||
        (eai = getnameinfo(res->ai_addr, res->ai_addrlen, ip, (socklen_t) sizeof_ip, NULL, 0,
                           NI_NUMERICHOST | NI_NUMERICSERV)) != 0) {
        fprintf(stderr, "Unable to resolve [%s]: [%s]\n", ip_or_name, gai_strerror(eai));
        if (res != NULL) {
            freeaddrinfo(res);
        }
        return -1;
    }
    freeaddrinfo(res);
    return 0;
}

int main(int argc, char *argv[])
{
    Context    *context;
    const char *pos[8];
    int         pos_count = 0;
    int         end_opts  = 0;
    int         i         = 1;
    int         ret;

    if (argc < 2) {
        usage();
    }

    // Handle key generation command
    if (strcmp(argv[1], "genkey") == 0 || strcmp(argv[1], "generate-key") == 0) {
        const char *keyfile = (argc > 2) ? argv[2] : "vpn.key";

        // Check if file already exists
        if (access(keyfile, F_OK) == 0) {
            fprintf(stderr, "Error: Key file '%s' already exists\n", keyfile);
            fprintf(stderr, "Please specify a different filename or remove the existing file\n");
            return 1;
        }

        // Generate 32 random bytes
        uint8_t keybuf[HIAE_KEYBYTES];
        if (get_random_bytes(keybuf, HIAE_KEYBYTES) < 0) {
            fprintf(stderr, "Error: Failed to generate random key\n");
            return 1;
        }

        // Write to file
        FILE *fp = fopen(keyfile, "wb");
        if (!fp) {
            fprintf(stderr, "Error: Failed to create key file '%s'\n", keyfile);
            return 1;
        }

        if (fwrite(keybuf, 1, HIAE_KEYBYTES, fp) != HIAE_KEYBYTES) {
            fprintf(stderr, "Error: Failed to write key file\n");
            fclose(fp);
            unlink(keyfile);
            return 1;
        }

        fclose(fp);

        // Set restrictive permissions (owner read/write only)
        if (chmod(keyfile, 0600) != 0) {
            fprintf(stderr, "Warning: Failed to set restrictive permissions on key file\n");
        }

        // Clear key from memory
        memset(keybuf, 0, HIAE_KEYBYTES);

        printf("Successfully generated 256-bit key file: %s\n\n", keyfile);
        printf("Usage:\n");
        printf("  Server: sudo ./twice -k %s server auto\n", keyfile);
        printf("  Client: sudo ./twice -k %s client <server-ip>\n\n", keyfile);
        printf("Important: Copy this key file securely to both server and client\n");

        return 0;
    }

    // Allocate Context on heap to avoid stack overflow
    context = calloc(1, sizeof(Context));
    if (context == NULL) {
        perror("malloc");
        return 1;
    }
    context->tun_mtu       = TUN_MTU; // Set default MTU
    context->mtu_discovery = 0;       // MTU discovery disabled by default

    // Initialize packet counter
    context->packet_counter = 0;

    while (i < argc) {
        if (!end_opts && argv[i][0] == '-' && argv[i][1] != '\0') {
            if (strcmp(argv[i], "--") == 0) {
                end_opts = 1;
                i++;
            } else if (strcmp(argv[i], "-k") == 0 || strcmp(argv[i], "--key") == 0) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "Key option requires a file path\n");
                    cleanup_context(context);
                    free(context);
                    return 1;
                }
                context->key_file = argv[i + 1];
                i += 2;
            } else if (strcmp(argv[i], "-m") == 0 || strcmp(argv[i], "--mtu") == 0) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "MTU option requires a value\n");
                    cleanup_context(context);
                    free(context);
                    return 1;
                }
                context->tun_mtu = atoi(argv[i + 1]);
                if (context->tun_mtu < 68 || context->tun_mtu > 9000) {
                    fprintf(stderr, "Invalid MTU value: %d (must be between 68 and 9000)\n",
                            context->tun_mtu);
                    cleanup_context(context);
                    free(context);
                    return 1;
                }
                context->mtu_discovery = 0;
                i += 2;
            } else if (strcmp(argv[i], "-d") == 0 || strcmp(argv[i], "--discover-mtu") == 0) {
                context->mtu_discovery = 1;
                i++;
            } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
                print_usage(stdout);
                cleanup_context(context);
                free(context);
                return 0;
            } else if (strcmp(argv[i], "--version") == 0) {
                puts("twice " VERSION_STRING);
                cleanup_context(context);
                free(context);
                return 0;
            } else {
                fprintf(stderr, "Unknown option: %s\n", argv[i]);
                cleanup_context(context);
                free(context);
                usage();
            }
        } else {
            if (pos_count >= (int) (sizeof pos / sizeof pos[0])) {
                cleanup_context(context);
                free(context);
                usage();
            }
            pos[pos_count++] = argv[i++];
        }
    }

    if (pos_count < 1 || (strcmp(pos[0], "server") != 0 && strcmp(pos[0], "client") != 0)) {
        cleanup_context(context);
        free(context);
        usage();
    }

    context->is_server = strcmp(pos[0], "server") == 0;

    context->server_ip_or_name = (pos_count <= 1 || strcmp(pos[1], "auto") == 0) ? NULL : pos[1];
    if (context->server_ip_or_name == NULL && !context->is_server) {
        cleanup_context(context);
        free(context);
        usage();
    }
    context->server_port = (pos_count <= 2 || strcmp(pos[2], "auto") == 0) ? DEFAULT_PORT : pos[2];
    context->wanted_if_name   = (pos_count <= 3 || strcmp(pos[3], "auto") == 0) ? NULL : pos[3];
    context->local_tun_ip     = (pos_count <= 4 || strcmp(pos[4], "auto") == 0)
                                    ? (context->is_server ? DEFAULT_SERVER_IP : DEFAULT_CLIENT_IP)
                                    : pos[4];
    context->remote_tun_ip    = (pos_count <= 5 || strcmp(pos[5], "auto") == 0)
                                    ? (context->is_server ? DEFAULT_CLIENT_IP : DEFAULT_SERVER_IP)
                                    : pos[5];
    context->wanted_ext_gw_ip = (pos_count <= 6 || strcmp(pos[6], "auto") == 0) ? NULL : pos[6];
    context->wanted_ipv6      = 1;
    if (pos_count > 7) {
        if (strcmp(pos[7], "noipv6") == 0) {
            context->wanted_ipv6 = 0;
        } else if (strcmp(pos[7], "auto") != 0) {
            cleanup_context(context);
            free(context);
            usage();
        }
    }
    if (context->is_server) {
        (void) get_default_ext_if_name(context->ext_if_name, sizeof context->ext_if_name, 0);
        if (context->wanted_ipv6) {
            (void) get_default_ext_if_name(context->ext_if_name6, sizeof context->ext_if_name6, 1);
        }
        if (context->ext_if_name[0] == 0 && context->ext_if_name6[0] == 0) {
            fprintf(stderr, "Unable to automatically determine the external interface\n");
            cleanup_context(context);
            free(context);
            return 1;
        }
        if (context->ext_if_name[0] == 0) {
            fprintf(stderr, "No IPv4 default route found, continuing with IPv6 only\n");
        }
        if (context->wanted_ipv6 && context->ext_if_name6[0] == 0) {
            fprintf(stderr, "No IPv6 default route found, continuing with IPv4 only\n");
        }
        context->ipv6_available = context->ext_if_name6[0] != 0;
    } else {
        /*
         * Without a handshake, the client can't know whether the server forwards IPv6.
         * So it always tunnels IPv6, and a server that can't forward it drops it.
         */
        context->ipv6_available = 1;
    }
    if (get_tun6_addresses(context) != 0) {
        fprintf(stderr, "Invalid local or remote tunnel IPv4 address\n");
        cleanup_context(context);
        free(context);
        return 1;
    }

    // Load encryption key if provided
    if (load_key(context) < 0) {
        cleanup_context(context);
        free(context);
        return 1;
    }

    // Initialize random value for packet header using /dev/urandom
    if (get_random_bytes(&context->packet_random, sizeof(context->packet_random)) < 0) {
        perror("Failed to read from /dev/urandom");
        cleanup_context(context);
        free(context);
        return 1;
    }

    context->tun_fd = tun_create(context->if_name, context->wanted_if_name);
    if (context->tun_fd == -1) {
        if (context->wanted_if_name != NULL) {
            fprintf(stderr, "Unable to create tun device [%s]: %s\n", context->wanted_if_name,
                    strerror(errno));
        } else {
            perror("tun device creation");
        }
        cleanup_context(context);
        free(context);
        return 1;
    }
    printf("Interface: [%s]\n", context->if_name);
    if (tun_ips_in_use(context->if_name, context->local_tun_ip, context->remote_tun_ip) != 0) {
        cleanup_context(context);
        free(context);
        return 1;
    }

    // Adjust MTU for encryption overhead
    int effective_mtu = get_effective_tun_mtu(context->tun_mtu, context->key_loaded);
    printf("MTU: %d bytes (effective: %d bytes, with authentication)\n", context->tun_mtu,
           effective_mtu);

    if (tun_set_mtu(context->if_name, effective_mtu) != 0) {
        perror("mtu");
    }
#ifdef __OpenBSD__
    pledge("stdio proc exec dns inet pf error", NULL);
#endif
    if (context->server_ip_or_name != NULL &&
        resolve_ip(context->server_ip, sizeof context->server_ip, context->server_ip_or_name) !=
            0) {
        cleanup_context(context);
        free(context);
        return 1;
    }
    context->server_is_ipv6 = (strchr(context->server_ip, ':') != NULL);

    const char *substs[][2] = { { "$LOCAL_TUN_IP6", context->local_tun_ip6 },
                                { "$REMOTE_TUN_IP6", context->remote_tun_ip6 },
                                { "$LOCAL_TUN_IP", context->local_tun_ip },
                                { "$REMOTE_TUN_IP", context->remote_tun_ip },
                                { "$EXT_IP_AF", context->server_is_ipv6 ? "-inet6" : "-inet" },
                                { "$EXT_IP", context->server_ip },
                                { "$EXT_PORT", context->server_port },
                                { "$EXT_IF_NAME6", context->ext_if_name6 },
                                { "$EXT_IF_NAME", context->ext_if_name },
                                { "$EXT_GW_IP", context->ext_gw_ip },
                                { "$IF_NAME", context->if_name },
                                { NULL, NULL } };
    context->substs         = substs;

    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    if (context->is_server) {
        if (firewall_rules(context, 1) != 0) {
            cleanup_context(context);
            free(context);
            return 1;
        }
#ifdef __OpenBSD__
        if (context->ipv6) {
            printf("\nAdd the following rules to /etc/pf.conf (adjusted to your policy):\n");
            if (context->ext_if_name[0] != 0) {
                printf("pass out from %s nat-to egress\n", context->remote_tun_ip);
            }
            printf("pass out on %s inet6 from %s/128 nat-to (%s:0)\n\n", context->ext_if_name6,
                   context->remote_tun_ip6, context->ext_if_name6);
        } else {
            printf("\nAdd the following rule to /etc/pf.conf:\npass out from %s nat-to egress\n\n",
                   context->remote_tun_ip);
        }
#endif
    } else {
        cleanup_stale_rules(context);
#if !defined(__linux__) && !defined(NO_DEFAULT_ROUTES)
        if (init_ext_gw(context) != 0) {
            cleanup_context(context);
            free(context);
            return 1;
        }
#endif
    }
    ret = doit(context);
    if (firewall_rules(context, 0) != 0) {
        ret = -1;
    }
    cleanup_context(context);
    free(context);
    if (ret != 0) {
        return 1;
    }
    puts("Done.");

    return 0;
}