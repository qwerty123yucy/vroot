/* src/netlink.c — Minimal NETLINK_ROUTE fallback when Android SELinux blocks
 * bind()/sendto(RTM_GETLINK / RTM_GETADDR) on AF_NETLINK sockets.
 *
 * Node.js os.networkInterfaces(), Go net.Interfaces(), Rust/uv, and Chromium
 * issue RTM_GETLINK + RTM_GETADDR dumps at startup. On normal Linux hosts where
 * real NETLINK_ROUTE bind() succeeds, zero emulation engages; on Android app
 * domains where SELinux returns -EACCES, a socketpair stands in and replies
 * with a clean `lo` (127.0.0.1/8 + ::1/128) interface table.
 */
#include "vroot.h"

#define RTM_NEWLINK 16
#define RTM_GETLINK 18
#define RTM_NEWADDR 20
#define RTM_GETADDR 22

#define NLMSG_DONE  3
#define NLMSG_ERROR 2
#define NLM_F_MULTI 0x0002
#define NLM_F_REQUEST 0x0001
#define NLM_F_DUMP  0x0300

#define IFLA_IFNAME 3
#define IFLA_MTU    4
#define IFA_ADDRESS 1
#define IFA_LOCAL   2
#define IFA_LABEL   3

#define ARPHRD_LOOPBACK 772
#define IFF_UP          0x1
#define IFF_LOOPBACK    0x8
#define IFF_RUNNING     0x40
#define IFF_LOWER_UP    0x10000

struct nlmsghdr_t {
    uint32_t nlmsg_len;
    uint16_t nlmsg_type;
    uint16_t nlmsg_flags;
    uint32_t nlmsg_seq;
    uint32_t nlmsg_pid;
};

struct ifinfomsg_t {
    uint8_t  ifi_family;
    uint8_t  __ifi_pad;
    uint16_t ifi_type;
    int32_t  ifi_index;
    uint32_t ifi_flags;
    uint32_t ifi_change;
};

struct ifaddrmsg_t {
    uint8_t  ifa_family;
    uint8_t  ifa_prefixlen;
    uint8_t  ifa_flags;
    uint8_t  ifa_scope;
    uint32_t ifa_index;
};

struct rtattr_t {
    uint16_t rta_len;
    uint16_t rta_type;
};

struct fake_nl_slot {
    int      guest_fd;
    int      peer_fd;
    uint64_t guest_dev;
    uint64_t guest_ino;
};

struct sockaddr_nl_t {
    uint16_t nl_family;
    uint16_t nl_pad;
    uint32_t nl_pid;
    uint32_t nl_groups;
};

static struct fake_nl_slot g_nl_slots[16];
static vr_spinlock_t       g_nl_lock;
static int                 g_host_nl_blocked = -1; /* -1 unknown, 0 allowed, 1 blocked */

void vr_netlink_init(void) {
    memset(g_nl_slots, 0, sizeof(g_nl_slots));
    for (int i = 0; i < 16; i++) {
        g_nl_slots[i].guest_fd = -1;
        g_nl_slots[i].peer_fd  = -1;
    }
    g_nl_lock.locked = 0;
}

static bool probe_host_netlink_blocked(void) {
    if (g_cfg.force_fake_netlink)
        return true;
    if (g_host_nl_blocked >= 0)
        return g_host_nl_blocked == 1;

    long s = VR_SYS3(__NR_socket, AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (s < 0) {
        g_host_nl_blocked = 1;
        return true;
    }
    struct sockaddr_nl_t sa = { AF_NETLINK, 0, 0, 0 };

    long b = VR_SYS3(__NR_bind, (int)s, &sa, sizeof(sa));
    sys_close((int)s);
    g_host_nl_blocked = (b < 0) ? 1 : 0;
    return g_host_nl_blocked == 1;
}

/* Reap any slot whose guest_fd was closed or reused via untrapped close() */
static void reap_stale_slots_locked(int dead_peers[16], int *ndead) {
    *ndead = 0;
    for (int i = 0; i < 16; i++) {
        int gfd = g_nl_slots[i].guest_fd;
        if (gfd < 0)
            continue;
        struct vr_stat st;
        if (sys_fstat(gfd, &st) < 0 ||
            st.st_ino != g_nl_slots[i].guest_ino ||
            st.st_dev != g_nl_slots[i].guest_dev) {
            if (g_nl_slots[i].peer_fd >= 0)
                dead_peers[(*ndead)++] = g_nl_slots[i].peer_fd;
            g_nl_slots[i].guest_fd  = -1;
            g_nl_slots[i].peer_fd   = -1;
            g_nl_slots[i].guest_dev = 0;
            g_nl_slots[i].guest_ino = 0;
        }
    }
}

long vr_netlink_socket(int domain, int type, int protocol) {
    int base_type = type & ~(SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (domain != AF_NETLINK || protocol != NETLINK_ROUTE ||
        (base_type != SOCK_RAW && base_type != SOCK_DGRAM)) {
        return VR_SYS3(__NR_socket, domain, type, protocol);
    }

    if (!probe_host_netlink_blocked())
        return VR_SYS3(__NR_socket, domain, type, protocol);

    int sv[2] = { -1, -1 };
    int sp_type = SOCK_DGRAM | (type & (SOCK_NONBLOCK | SOCK_CLOEXEC));
    long r = VR_SYS4(__NR_socketpair, AF_UNIX, sp_type, 0, sv);
    if (r < 0)
        return r;
    VR_SYS3(__NR_fcntl, sv[1], F_SETFD, FD_CLOEXEC);

    struct vr_stat gst;
    if (sys_fstat(sv[0], &gst) < 0) {
        sys_close(sv[0]);
        sys_close(sv[1]);
        return -EINVAL;
    }

    int dead_peers[16], ndead = 0;
    vr_sigset_t saved_mask = vr_spin_lock_irqsave(&g_nl_lock);
    reap_stale_slots_locked(dead_peers, &ndead);
    int placed = 0;
    for (int i = 0; i < 16; i++) {
        if (g_nl_slots[i].guest_fd < 0) {
            g_nl_slots[i].guest_fd  = sv[0];
            g_nl_slots[i].peer_fd   = sv[1];
            g_nl_slots[i].guest_dev = gst.st_dev;
            g_nl_slots[i].guest_ino = gst.st_ino;
            placed = 1;
            break;
        }
    }
    vr_spin_unlock_irqrestore(&g_nl_lock, saved_mask);

    for (int i = 0; i < ndead; i++)
        sys_close(dead_peers[i]);

    if (!placed) {
        sys_close(sv[0]);
        sys_close(sv[1]);
        return VR_SYS3(__NR_socket, domain, type, protocol);
    }
    return sv[0];
}

static int find_verified_peer_fd(int fd) {
    if (fd < 0)
        return -1;
    bool cand = false;
    for (int i = 0; i < 16; i++) {
        if (__atomic_load_n(&g_nl_slots[i].guest_fd, __ATOMIC_RELAXED) == fd) {
            cand = true;
            break;
        }
    }
    if (!cand)
        return -1;

    struct vr_stat st;
    bool fstat_ok = (sys_fstat(fd, &st) == 0);
    int peer = -1;
    int stale_peer = -1;

    vr_sigset_t saved_mask = vr_spin_lock_irqsave(&g_nl_lock);
    for (int i = 0; i < 16; i++) {
        if (g_nl_slots[i].guest_fd == fd) {
            if (fstat_ok &&
                st.st_ino == g_nl_slots[i].guest_ino &&
                st.st_dev == g_nl_slots[i].guest_dev) {
                peer = g_nl_slots[i].peer_fd;
            } else {
                stale_peer = g_nl_slots[i].peer_fd;
                g_nl_slots[i].guest_fd  = -1;
                g_nl_slots[i].peer_fd   = -1;
                g_nl_slots[i].guest_dev = 0;
                g_nl_slots[i].guest_ino = 0;
            }
            break;
        }
    }
    vr_spin_unlock_irqrestore(&g_nl_lock, saved_mask);

    if (stale_peer >= 0)
        sys_close(stale_peer);
    return peer;
}

bool vr_netlink_is_fake(int fd) {
    return find_verified_peer_fd(fd) >= 0;
}

long vr_netlink_bind(int fd, const void *addr, socklen_t addrlen) {
    (void)fd; (void)addr; (void)addrlen;
    return 0;
}

long vr_netlink_getsockname(int fd, void *addr, socklen_t *addrlen) {
    (void)fd;
    if (!addr || !addrlen)
        return -EFAULT;
    struct sockaddr_nl_t nl = { AF_NETLINK, 0, (uint32_t)sys_getpid(), 0 };
    socklen_t copy = *addrlen < sizeof(nl) ? *addrlen : (socklen_t)sizeof(nl);
    memcpy(addr, &nl, copy);
    *addrlen = sizeof(nl);
    return 0;
}

void vr_netlink_fix_recvfrom(int fd, void *addr, socklen_t *addrlen) {
    (void)fd;
    if (!addr || !addrlen)
        return;
    struct sockaddr_nl_t nl = { AF_NETLINK, 0, 0, 0 };
    socklen_t copy = *addrlen < sizeof(nl) ? *addrlen : (socklen_t)sizeof(nl);
    memcpy(addr, &nl, copy);
    *addrlen = sizeof(nl);
}

static size_t append_rta(uint8_t *buf, uint16_t type, const void *payload, size_t plen) {
    size_t rta_len = sizeof(struct rtattr_t) + plen;
    size_t aligned = (rta_len + 3U) & ~3U;
    memset(buf, 0, aligned);
    struct rtattr_t *rta = (struct rtattr_t *)buf;
    rta->rta_len  = (uint16_t)rta_len;
    rta->rta_type = type;
    memcpy(buf + sizeof(struct rtattr_t), payload, plen);
    return aligned;
}

static void send_nl_done(int peer_fd, uint32_t seq, uint32_t pid) {
    struct {
        struct nlmsghdr_t hdr;
        int32_t           zero;
    } done = {
        .hdr = { sizeof(done), NLMSG_DONE, NLM_F_MULTI, seq, pid },
        .zero = 0,
    };
    VR_SYS6(__NR_sendto, peer_fd, &done, sizeof(done), 0, NULL, 0);
}

static long synthesize_nl_reply(int peer_fd, const void *req_buf, size_t len) {
    if (len < sizeof(struct nlmsghdr_t))
        return -EINVAL;
    const struct nlmsghdr_t *req = (const struct nlmsghdr_t *)req_buf;
    uint32_t seq = req->nlmsg_seq;
    uint32_t pid = (uint32_t)sys_getpid();

    if (req->nlmsg_type == RTM_GETLINK) {
        uint8_t pkt[128];
        memset(pkt, 0, sizeof(pkt));
        struct nlmsghdr_t *nh = (struct nlmsghdr_t *)pkt;
        struct ifinfomsg_t *ifi = (struct ifinfomsg_t *)(pkt + sizeof(*nh));
        ifi->ifi_family = 0;
        ifi->ifi_type   = ARPHRD_LOOPBACK;
        ifi->ifi_index  = 1;
        ifi->ifi_flags  = IFF_UP | IFF_LOOPBACK | IFF_RUNNING | IFF_LOWER_UP;
        ifi->ifi_change = 0xffffffffU;

        size_t off = sizeof(*nh) + sizeof(*ifi);
        off += append_rta(pkt + off, IFLA_IFNAME, "lo", 3);
        uint32_t mtu = 65536;
        off += append_rta(pkt + off, IFLA_MTU, &mtu, sizeof(mtu));

        nh->nlmsg_len   = (uint32_t)off;
        nh->nlmsg_type  = RTM_NEWLINK;
        nh->nlmsg_flags = NLM_F_MULTI;
        nh->nlmsg_seq   = seq;
        nh->nlmsg_pid   = pid;
        VR_SYS6(__NR_sendto, peer_fd, pkt, off, 0, NULL, 0);
        send_nl_done(peer_fd, seq, pid);
        return (long)len;
    }

    if (req->nlmsg_type == RTM_GETADDR) {
        /* 1. IPv4 127.0.0.1/8 on lo */
        {
            uint8_t pkt[128];
            memset(pkt, 0, sizeof(pkt));
            struct nlmsghdr_t *nh = (struct nlmsghdr_t *)pkt;
            struct ifaddrmsg_t *ifa = (struct ifaddrmsg_t *)(pkt + sizeof(*nh));
            ifa->ifa_family    = AF_INET;
            ifa->ifa_prefixlen = 8;
            ifa->ifa_flags     = 0x80; /* IFA_F_PERMANENT */
            ifa->ifa_scope     = 254;  /* RT_SCOPE_HOST */
            ifa->ifa_index     = 1;

            uint8_t ip4[4] = { 127, 0, 0, 1 };
            size_t off = sizeof(*nh) + sizeof(*ifa);
            off += append_rta(pkt + off, IFA_ADDRESS, ip4, 4);
            off += append_rta(pkt + off, IFA_LOCAL, ip4, 4);
            off += append_rta(pkt + off, IFA_LABEL, "lo", 3);

            nh->nlmsg_len   = (uint32_t)off;
            nh->nlmsg_type  = RTM_NEWADDR;
            nh->nlmsg_flags = NLM_F_MULTI;
            nh->nlmsg_seq   = seq;
            nh->nlmsg_pid   = pid;
            VR_SYS6(__NR_sendto, peer_fd, pkt, off, 0, NULL, 0);
        }
        /* 2. IPv6 ::1/128 on lo */
        {
            uint8_t pkt[128];
            memset(pkt, 0, sizeof(pkt));
            struct nlmsghdr_t *nh = (struct nlmsghdr_t *)pkt;
            struct ifaddrmsg_t *ifa = (struct ifaddrmsg_t *)(pkt + sizeof(*nh));
            ifa->ifa_family    = AF_INET6;
            ifa->ifa_prefixlen = 128;
            ifa->ifa_flags     = 0x80;
            ifa->ifa_scope     = 254;
            ifa->ifa_index     = 1;

            uint8_t ip6[16] = { 0 };
            ip6[15] = 1;
            size_t off = sizeof(*nh) + sizeof(*ifa);
            off += append_rta(pkt + off, IFA_ADDRESS, ip6, 16);

            nh->nlmsg_len   = (uint32_t)off;
            nh->nlmsg_type  = RTM_NEWADDR;
            nh->nlmsg_flags = NLM_F_MULTI;
            nh->nlmsg_seq   = seq;
            nh->nlmsg_pid   = pid;
            VR_SYS6(__NR_sendto, peer_fd, pkt, off, 0, NULL, 0);
        }
        send_nl_done(peer_fd, seq, pid);
        return (long)len;
    }

    struct {
        struct nlmsghdr_t hdr;
        int32_t           err;
        struct nlmsghdr_t orig;
    } errpkt = {
        .hdr  = { sizeof(errpkt), NLMSG_ERROR, 0, seq, pid },
        .err  = -EOPNOTSUPP,
        .orig = *req,
    };
    VR_SYS6(__NR_sendto, peer_fd, &errpkt, sizeof(errpkt), 0, NULL, 0);
    return (long)len;
}

long vr_netlink_sendto(int fd, const void *buf, size_t len, int flags,
                       const void *dest, socklen_t addrlen) {
    (void)flags; (void)dest; (void)addrlen;
    int peer = find_verified_peer_fd(fd);
    if (peer < 0)
        return -EBADF;
    return synthesize_nl_reply(peer, buf, len);
}

long vr_netlink_sendmsg(int fd, const struct vr_msghdr *msg, int flags) {
    (void)flags;
    int peer = find_verified_peer_fd(fd);
    if (peer < 0)
        return -EBADF;
    if (!msg || msg->msg_iovlen == 0 || !msg->msg_iov)
        return -EINVAL;
    return synthesize_nl_reply(peer, msg->msg_iov[0].iov_base, msg->msg_iov[0].iov_len);
}
