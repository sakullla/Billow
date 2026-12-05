// Linux UAPI supplies the record layout and multipart alignment for INET_DIAG.
#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <linux/inet_diag.h>
#include <linux/rtnetlink.h>
#include <linux/sock_diag.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

typedef void (*socket_visitor)(void *, int, const void *, const void *, uint16_t,
                               uint32_t, uint32_t, int);

static int scan(int fd, int family, int protocol, uint16_t port,
                socket_visitor visit, void *context) {
    struct {
        struct nlmsghdr header;
        struct inet_diag_req_v2 query;
    } request = {
        .header = {
            .nlmsg_len = NLMSG_LENGTH(sizeof(struct inet_diag_req_v2)),
            .nlmsg_type = SOCK_DIAG_BY_FAMILY,
            .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP,
            .nlmsg_seq = 1,
        },
        .query = {
            .sdiag_family = family,
            .sdiag_protocol = protocol,
            .idiag_states = UINT32_MAX,
            .id = {.idiag_sport = htons(port),
                   .idiag_cookie = {INET_DIAG_NOCOOKIE, INET_DIAG_NOCOOKIE}},
        },
    };
    struct sockaddr_nl kernel = {.nl_family = AF_NETLINK};
    if (sendto(fd, &request, request.header.nlmsg_len, 0,
               (struct sockaddr *)&kernel, sizeof(kernel)) < 0) return 0;

    union { struct nlmsghdr align; char bytes[32768]; } buffer;
    for (;;) {
        struct sockaddr_nl sender = {0};
        struct iovec iov = {.iov_base = buffer.bytes, .iov_len = sizeof(buffer.bytes)};
        struct msghdr msg = {.msg_name = &sender, .msg_namelen = sizeof(sender),
                             .msg_iov = &iov, .msg_iovlen = 1};
        ssize_t used = recvmsg(fd, &msg, 0);
        if (used < 0 && errno == EINTR) continue;
        if (used <= 0 || msg.msg_flags & MSG_TRUNC || sender.nl_pid != 0) return 0;
        for (struct nlmsghdr *h = &buffer.align; NLMSG_OK(h, used); h = NLMSG_NEXT(h, used)) {
            if (h->nlmsg_seq != 1 || h->nlmsg_flags & NLM_F_DUMP_INTR) return 0;
            if (h->nlmsg_type == NLMSG_DONE) {
                int status = 0;
                if (NLMSG_PAYLOAD(h, 0) >= sizeof(status)) memcpy(&status, NLMSG_DATA(h), sizeof(status));
                return status == 0;
            }
            if (h->nlmsg_type == NLMSG_ERROR) {
                // IPv6 may be disabled in this network namespace.
                if (h->nlmsg_len < NLMSG_LENGTH(sizeof(struct nlmsgerr))) return 0;
                int error = ((struct nlmsgerr *)NLMSG_DATA(h))->error;
                return error == -EAFNOSUPPORT || error == -ENOENT;
            }
            if (h->nlmsg_type != SOCK_DIAG_BY_FAMILY ||
                h->nlmsg_len < NLMSG_LENGTH(sizeof(struct inet_diag_msg))) return 0;
            const struct inet_diag_msg *row = NLMSG_DATA(h);
            if (row->idiag_family != family || !row->idiag_inode ||
                row->id.idiag_sport != htons(port)) continue;

            // The kernel reports SKV6ONLY on unconnected IPv6 UDP sockets.
            int v6only = -1;
            int left = NLMSG_PAYLOAD(h, sizeof(*row));
            struct rtattr *a = (struct rtattr *)((char *)row + NLMSG_ALIGN(sizeof(*row)));
            for (; RTA_OK(a, left); a = RTA_NEXT(a, left)) {
                if (a->rta_type == INET_DIAG_SKV6ONLY && RTA_PAYLOAD(a) >= 1)
                    v6only = *(unsigned char *)RTA_DATA(a);
            }
            visit(context, family, row->id.idiag_src, row->id.idiag_dst,
                  ntohs(row->id.idiag_dport), row->idiag_uid, row->idiag_inode, v6only);
        }
        if (used != 0) return 0;
    }
}

int billow_linux_sockets(int family, int protocol, uint16_t port,
                         socket_visitor visit, void *context) {
    int fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_SOCK_DIAG);
    if (fd < 0) return 0;
    struct timeval timeout = {.tv_usec = 150000};
    int ok = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0 &&
             scan(fd, family, protocol, port, visit, context);
    close(fd);
    return ok;
}

int billow_linux_local_address(int family, const void *ip) {
    struct ifaddrs *list = NULL;
    if (getifaddrs(&list) != 0) return 0;
    int found = 0;
    for (struct ifaddrs *i = list; i && !found; i = i->ifa_next) {
        if (!i->ifa_addr || i->ifa_addr->sa_family != family) continue;
        if (family == AF_INET)
            found = !memcmp(&((struct sockaddr_in *)i->ifa_addr)->sin_addr, ip, 4);
        else
            found = !memcmp(&((struct sockaddr_in6 *)i->ifa_addr)->sin6_addr, ip, 16);
    }
    freeifaddrs(list);
    return found;
}
