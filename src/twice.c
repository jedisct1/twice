#include "twice.h"
#include "os.h"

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
    const char             *key_file;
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
    int                     mtu_discovery;
    struct sockaddr_storage client_addr;
    socklen_t               client_addr_len;
    int                     client_connected;
    unsigned int            reconnect_attempts;
    uint64_t                packet_session;
    uint64_t                packet_counter;
    uint8_t                 key[HIAE_KEYBYTES]; // all zero without a key file
    int                     key_loaded;
    ReplayWindow            replay;
    time_t                  last_check;
    time_t                  last_received;
    UdpBuf                  udp_buf;
    struct pollfd           fds[2];
} Context;

volatile sig_atomic_t exit_signal_received;

static int discover_mtu(Context *context);
static int get_effective_tun_mtu(int base_mtu, int key_loaded);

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

static int load_key(Context *context)
{
    memset(context->key, 0, HIAE_KEYBYTES);

    if (!context->key_file) {
        printf("Running in authentication-only mode (no encryption)\n");
        return 0;
    }

    FILE *fp = fopen(context->key_file, "rb");
    if (!fp) {
        fprintf(stderr, "Failed to open key file: %s\n", context->key_file);
        return -1;
    }

    size_t n     = fread(context->key, 1, HIAE_KEYBYTES, fp);
    int    extra = fgetc(fp);
    fclose(fp);

    if (n != HIAE_KEYBYTES || extra != EOF) {
        fprintf(stderr, "Key file must contain exactly %d bytes\n", HIAE_KEYBYTES);
        return -1;
    }

    context->key_loaded = 1;
    printf("Running in encrypted mode with authentication\n");
    return 0;
}

static void cleanup_context(Context *context)
{
    if (context) {
        if (context->key_loaded) {
            memset(context->key, 0, HIAE_KEYBYTES);
        }
    }
}

static void signal_handler(int sig)
{
    signal(sig, SIG_DFL);
    signal(SIGHUP, SIG_IGN); // closing the terminal must not stop the cleanup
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
        if ((*applied & CMD_BIT(i)) != 0) {
            continue;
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

    int rcvbuf = 4 * 1024 * 1024;
    int sndbuf = 4 * 1024 * 1024;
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

    int rcvbuf = 4 * 1024 * 1024;
    int sndbuf = 4 * 1024 * 1024;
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
    printf("Connecting to UDP %s:%s...\n", context->server_ip, context->server_port);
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

// The socket keeps its address, even after switching to another network
static int client_moved(const Context *context)
{
    struct sockaddr_in6 addr, new_addr;
    socklen_t           len   = sizeof addr;
    int                 moved = 0;
    int                 fd;

    if (getsockname(context->udp_fd, (struct sockaddr *) &addr, &len) != 0 ||
        (fd = udp_client_socket(context->server_ip, context->server_port)) == -1) {
        return 0;
    }
    if (getsockname(fd, (struct sockaddr *) &new_addr, &len) == 0) {
        new_addr.sin6_port = addr.sin6_port; // at the same place in IPv4 addresses
        moved              = memcmp(&new_addr, &addr, len) != 0;
    }
    close(fd);
    return moved;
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

// New sessions have larger numbers, so that copies of old packets can be ignored.
// They are odd for the server and even for the client, so that nobody accepts their own packets.
static void start_session(Context *context)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    uint64_t session =
        ((uint64_t) ts.tv_sec * 1000000 + ts.tv_nsec / 1000) * 2 + context->is_server;

    if (session > context->packet_session) {
        context->packet_session = session;
    }
}

static int replay_check(Context *context, uint64_t session, uint64_t counter)
{
    ReplayWindow  *window = &context->replay;
    const uint64_t word   = counter / 64;
    const uint64_t bit    = (uint64_t) 1 << (counter % 64);

    if ((session & 1) == (context->packet_session & 1) || session < window->session) {
        return -1;
    }
    if (session > window->session) {
        // Packets sent before this one count as already received
        memset(window->received, 0xff, sizeof window->received);
        window->received[word % REPLAY_WORDS] = bit - 1;
        window->session                       = session;
        window->max_counter                   = counter;
    }
    const uint64_t max_word = window->max_counter / 64;
    if (word + REPLAY_WORDS <= max_word) {
        return -1;
    }
    for (uint64_t i = max_word + 1; i <= word && i <= max_word + REPLAY_WORDS; i++) {
        window->received[i % REPLAY_WORDS] = 0;
    }
    if ((window->received[word % REPLAY_WORDS] & bit) != 0) {
        return -1;
    }
    window->received[word % REPLAY_WORDS] |= bit;
    if (counter > window->max_counter) {
        window->max_counter = counter;
    }
    return 0;
}

static int get_effective_tun_mtu(int base_mtu, int key_loaded)
{
    (void) key_loaded;
    return base_mtu - HIAE_MACBYTES;
}

static int check_packet_size(size_t packet_len, int tun_mtu, int key_loaded)
{
    (void) key_loaded;
    size_t overhead      = 46 + HIAE_MACBYTES; // IP, UDP, packet header and tag
    size_t max_safe_size = tun_mtu + overhead;

    if (packet_len > max_safe_size) {
        fprintf(stderr, "Dropping oversized packet (%zu bytes)\n", packet_len);
        return -1;
    }
    return 0;
}

static int send_mtu_probe(Context *context, int probe_size)
{
    unsigned char probe_data[MAX_PACKET_LEN];
    unsigned char encrypted_data[MAX_PACKET_LEN];
    unsigned char auth_tag[HIAE_MACBYTES];
    PacketHeader  probe_header;

    probe_header.session = endian_swap64(MTU_PROBE_MAGIC);
    probe_header.counter = endian_swap64((uint64_t) probe_size); // different nonce for each size

    memset(probe_data, 0xAA, probe_size);

    void  *data_to_send = probe_data;
    size_t data_len     = probe_size;

    if (context->key_loaded) {
        if (HiAE_encrypt(context->key, (uint8_t *) &probe_header, probe_data, encrypted_data,
                         probe_size, NULL, 0, auth_tag) != 0) {
            fprintf(stderr, "MTU probe encryption failed\n");
            return -1;
        }
        data_to_send = encrypted_data;
    } else {
        if (HiAE_mac(context->key, (uint8_t *) &probe_header, probe_data, probe_size, auth_tag) !=
            0) {
            fprintf(stderr, "MTU probe MAC generation failed\n");
            return -1;
        }
    }

    struct iovec iov[3] = { { .iov_base = &probe_header, .iov_len = sizeof(PacketHeader) },
                            { .iov_base = data_to_send, .iov_len = data_len },
                            { .iov_base = auth_tag, .iov_len = HIAE_MACBYTES } };

    if (writev(context->udp_fd, iov, 3) < 0) {
        return -1;
    }

    return 0;
}

static int recv_mtu_probe(Context *context, int expected_size, int timeout_ms)
{
    struct pollfd pfd = { .fd = context->udp_fd, .events = POLLIN };
    unsigned char packet_buf[sizeof(PacketHeader) + MAX_PACKET_LEN + HIAE_MACBYTES];

    int ret = poll(&pfd, 1, timeout_ms);
    if (ret <= 0) {
        return 0;
    }

    ssize_t recvlen = recv(context->udp_fd, packet_buf, sizeof(packet_buf), 0);
    if (recvlen < (ssize_t) (sizeof(PacketHeader) + HIAE_MACBYTES)) {
        return 0;
    }

    PacketHeader header;
    memcpy(&header, packet_buf, sizeof(PacketHeader));

    if (endian_swap64(header.session) == MTU_PROBE_MAGIC) {
        size_t data_len = recvlen - sizeof(PacketHeader) - HIAE_MACBYTES;

        unsigned char *data_ptr = packet_buf + sizeof(PacketHeader);
        unsigned char *tag_ptr  = packet_buf + sizeof(PacketHeader) + data_len;
        unsigned char  decrypted_data[MAX_PACKET_LEN];

        if (context->key_loaded) {
            if (HiAE_decrypt(context->key, (uint8_t *) &header, decrypted_data, data_ptr, data_len,
                             NULL, 0, tag_ptr) != 0) {
                return 0;
            }
        } else {
            unsigned char computed_tag[HIAE_MACBYTES];
            if (HiAE_mac(context->key, (uint8_t *) &header, data_ptr, data_len, computed_tag) !=
                0) {
                return 0;
            }
            if (memcmp(tag_ptr, computed_tag, HIAE_MACBYTES) != 0) {
                return 0;
            }
        }

        if (data_len == (size_t) expected_size) {
            context->reconnect_attempts = 0;
            return 1;
        }
    }

    return 0;
}

static int test_mtu_size(Context *context, int test_size)
{
    for (int retry = 0; retry < MTU_PROBE_RETRIES; retry++) {
        if (send_mtu_probe(context, test_size) < 0) {
            continue;
        }

        if (recv_mtu_probe(context, test_size, MTU_PROBE_TIMEOUT_MS)) {
            return 1;
        }
    }

    return 0;
}

static int discover_mtu(Context *context)
{
    if (context->is_server) {
        return DEFAULT_MTU;
    }

    if (socket_dont_fragment(context->udp_fd, 1) != 0) {
        fprintf(stderr, "MTU discovery isn't supported on this system\n");
        return context->tun_mtu;
    }

    printf("Starting MTU discovery...\n");

    int min_mtu  = MTU_MIN;
    int max_mtu  = MTU_MAX;
    int best_mtu = MTU_MIN;

    while (min_mtu <= max_mtu) {
        int test_mtu = (min_mtu + max_mtu) / 2;

        printf("Testing MTU %d... ", test_mtu);
        fflush(stdout);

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

    (void) socket_dont_fragment(context->udp_fd, 0);

    int tun_mtu = best_mtu - MTU_OVERHEAD - HIAE_MACBYTES;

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

    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    if (!context->is_server && now.tv_sec != context->last_check) {
        context->last_check = now.tv_sec;
        if (client_moved(context)) {
            puts("The network has changed");
            return client_reconnect(context);
        }
        // Another client may have taken our place, or our clock may have been wrong
        if (now.tv_sec - context->last_received >= NEW_SESSION_AFTER) {
            context->last_received = now.tv_sec;
            start_session(context);
        }
    }

    if ((found_fds = poll(fds, POLLFD_COUNT, 1000)) == -1) {
        return errno == EINTR ? 0 : -1;
    }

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

        if (check_packet_size((size_t) len, context->tun_mtu, context->key_loaded) != 0) {
            return 0;
        }
        if (!valid_ip_packet(tun_buf.data, (size_t) len, context->ipv6)) {
            return 0;
        }

        tun_buf.header.session = endian_swap64(context->packet_session);
        tun_buf.header.counter = endian_swap64(++context->packet_counter);
        if (context->is_server && context->client_connected) {
            unsigned char encrypted_data[MAX_PACKET_LEN];
            void         *data_to_send = tun_buf.data;
            size_t        data_len     = (size_t) len;

            if (context->key_loaded) {
                if (HiAE_encrypt(context->key, (uint8_t *) &tun_buf.header, tun_buf.data,
                                 encrypted_data, len, NULL, 0, tun_buf.tag) != 0) {
                    fprintf(stderr, "Encryption failed\n");
                    return -1;
                }
                data_to_send = encrypted_data;
            } else {
                if (HiAE_mac(context->key, (uint8_t *) &tun_buf.header, tun_buf.data, len,
                             tun_buf.tag) != 0) {
                    fprintf(stderr, "MAC generation failed\n");
                    return -1;
                }
            }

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
            unsigned char encrypted_data[MAX_PACKET_LEN];
            void         *data_to_send = tun_buf.data;
            size_t        data_len     = (size_t) len;

            if (context->key_loaded) {
                if (HiAE_encrypt(context->key, (uint8_t *) &tun_buf.header, tun_buf.data,
                                 encrypted_data, len, NULL, 0, tun_buf.tag) != 0) {
                    fprintf(stderr, "Encryption failed\n");
                    return -1;
                }
                data_to_send = encrypted_data;
            } else {
                if (HiAE_mac(context->key, (uint8_t *) &tun_buf.header, tun_buf.data, len,
                             tun_buf.tag) != 0) {
                    fprintf(stderr, "MAC generation failed\n");
                    return -1;
                }
            }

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

    if ((fds[POLLFD_UDP].revents & POLLERR) || (fds[POLLFD_UDP].revents & POLLHUP)) {
        // The server keeps its socket, and recvfrom() below reads the error
        if (!context->is_server) {
            puts("UDP socket error");
            return client_reconnect(context);
        }
    }
    if (fds[POLLFD_UDP].revents & (POLLIN | POLLERR | POLLHUP)) {
        if (context->is_server) {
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

            PacketHeader header;
            memcpy(&header, packet_buf, sizeof(PacketHeader));

            uint64_t recv_session = endian_swap64(header.session);
            uint64_t recv_counter = endian_swap64(header.counter);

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
                if (HiAE_decrypt(context->key, (uint8_t *) &header, decrypted_data, encrypted_data,
                                 data_len, NULL, 0, tag) != 0) {
                    fprintf(stderr, "Decryption or authentication failed\n");
                    return 0;
                }
                final_data = decrypted_data;
            } else {
                unsigned char expected_tag[HIAE_MACBYTES];
                if (HiAE_mac(context->key, (uint8_t *) &header, encrypted_data, data_len,
                             expected_tag) != 0) {
                    fprintf(stderr, "MAC verification failed\n");
                    return 0;
                }
                if (memcmp(tag, expected_tag, HIAE_MACBYTES) != 0) {
                    fprintf(stderr, "Authentication tag mismatch - packet rejected\n");
                    return 0;
                }
                final_data = encrypted_data;
            }

            if (recv_session == MTU_PROBE_MAGIC) {
                (void) socket_dont_fragment(context->udp_fd, 1);
                if (sendto(context->udp_fd, packet_buf, recvlen, 0, (struct sockaddr *) &from_addr,
                           from_addr_len) < 0) {
                    perror("Failed to echo MTU probe");
                }
                (void) socket_dont_fragment(context->udp_fd, 0);
                return 0;
            }

            if (replay_check(context, recv_session, recv_counter) != 0) {
                return 0;
            }

            // A late packet can come from an address that the client doesn't use any more
            if (recv_counter == context->replay.max_counter) {
                memcpy(&context->client_addr, &from_addr, from_addr_len);
                context->client_addr_len = from_addr_len;
            }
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

            tun_deliver(context, final_data, data_len);
        } else {
            unsigned char packet_buf[sizeof(PacketHeader) + MAX_PACKET_LEN + HIAE_MACBYTES];

            ssize_t recvlen = recv(context->udp_fd, packet_buf, sizeof(packet_buf), 0);
            if (recvlen < (ssize_t) sizeof(PacketHeader)) {
                if (recvlen < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                    perror("UDP recv failed");
                    return client_reconnect(context);
                }
                return 0;
            }

            PacketHeader header;
            memcpy(&header, packet_buf, sizeof(PacketHeader));

            uint64_t recv_session = endian_swap64(header.session);
            uint64_t recv_counter = endian_swap64(header.counter);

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
                if (HiAE_decrypt(context->key, (uint8_t *) &header, decrypted_data, encrypted_data,
                                 data_len, NULL, 0, tag) != 0) {
                    fprintf(stderr, "Decryption or authentication failed\n");
                    return 0;
                }
                final_data = decrypted_data;
            } else {
                unsigned char expected_tag[HIAE_MACBYTES];
                if (HiAE_mac(context->key, (uint8_t *) &header, encrypted_data, data_len,
                             expected_tag) != 0) {
                    fprintf(stderr, "MAC verification failed\n");
                    return 0;
                }
                if (memcmp(tag, expected_tag, HIAE_MACBYTES) != 0) {
                    fprintf(stderr, "Authentication tag mismatch - packet rejected\n");
                    return 0;
                }
                final_data = encrypted_data;
            }

            if (data_len > MAX_PACKET_LEN) {
                fprintf(stderr, "Invalid packet size received\n");
                return 0;
            }

            if (replay_check(context, recv_session, recv_counter) != 0) {
                return 0;
            }
            context->reconnect_attempts = 0;
            context->last_received      = now.tv_sec;

            tun_deliver(context, final_data, data_len);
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

    signal(SIGPIPE, SIG_IGN); // losing the reader of the messages must not stop the VPN
    setvbuf(stdout, NULL, _IOLBF, 0);

    if (argc < 2) {
        usage();
    }

    if (strcmp(argv[1], "genkey") == 0 || strcmp(argv[1], "generate-key") == 0) {
        const char *keyfile = (argc > 2) ? argv[2] : "vpn.key";

        uint8_t keybuf[HIAE_KEYBYTES];
        if (get_random_bytes(keybuf, HIAE_KEYBYTES) < 0) {
            fprintf(stderr, "Error: Failed to generate random key\n");
            return 1;
        }

        int fd = open(keyfile, O_WRONLY | O_CREAT | O_EXCL, 0600);
        if (fd == -1) {
            fprintf(stderr, "Error: Failed to create key file '%s': %s\n", keyfile,
                    strerror(errno));
            return 1;
        }

        ssize_t len = safe_write(fd, keybuf, HIAE_KEYBYTES, TIMEOUT);
        if (close(fd) != 0 || len != HIAE_KEYBYTES) {
            fprintf(stderr, "Error: Failed to write key file\n");
            unlink(keyfile);
            return 1;
        }

        memset(keybuf, 0, HIAE_KEYBYTES);

        printf("Successfully generated 256-bit key file: %s\n\n", keyfile);
        printf("Usage:\n");
        printf("  Server: sudo ./twice -k %s server auto\n", keyfile);
        printf("  Client: sudo ./twice -k %s client <server-ip>\n\n", keyfile);
        printf("Important: Copy this key file securely to both server and client\n");

        return 0;
    }

    context = calloc(1, sizeof(Context));
    if (context == NULL) {
        perror("malloc");
        return 1;
    }
    context->tun_mtu       = TUN_MTU;
    context->mtu_discovery = 0;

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

    if (load_key(context) < 0) {
        cleanup_context(context);
        free(context);
        return 1;
    }

    start_session(context);

    // Random, so that nonces are never used twice, even if the clock goes back
    if (get_random_bytes(&context->packet_counter, sizeof(context->packet_counter)) < 0) {
        perror("Failed to read from /dev/urandom");
        cleanup_context(context);
        free(context);
        return 1;
    }

    context->packet_counter /= 2; // never wraps around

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

    int effective_mtu = get_effective_tun_mtu(context->tun_mtu, context->key_loaded);
    printf("MTU: %d bytes (effective: %d bytes, with authentication)\n", context->tun_mtu,
           effective_mtu);

    if (tun_set_mtu(context->if_name, effective_mtu) != 0) {
        perror("mtu");
    }
#ifdef __OpenBSD__
    pledge("stdio proc exec dns inet pf wroute error", NULL);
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
    struct sigaction sighup;
    (void) sigaction(SIGHUP, NULL, &sighup);
    if (sighup.sa_handler != SIG_IGN) { // nohup ignores it
        signal(SIGHUP, signal_handler);
    }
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