// Use the SDK's struct socket_fdinfo layout. libproc may deny access to a
// process or a descriptor may close during enumeration; skip that entry.
#include <arpa/inet.h>
#include <libproc.h>
#include <stdlib.h>

typedef void (*socket_visitor)(void *, int, int, int, const void *, uint16_t,
                               const void *, uint16_t);

static void visit_process(int pid, socket_visitor visit, void *context) {
    int bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
    if (bytes <= 0 || bytes > 32 * 1024 * 1024) return;
    bytes += 32 * sizeof(struct proc_fdinfo);
    struct proc_fdinfo *fds = malloc(bytes);
    if (!fds) return;
    int used = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, bytes);
    for (int i = 0; i < used / (int)sizeof(*fds); i++) {
        if (fds[i].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
        struct socket_fdinfo info;
        if (proc_pidfdinfo(pid, fds[i].proc_fd, PROC_PIDFDSOCKETINFO,
                           &info, sizeof(info)) != sizeof(info)) continue;
        const struct socket_info *socket = &info.psi;
        if (socket->soi_family != AF_INET && socket->soi_family != AF_INET6) continue;
        const struct in_sockinfo *ip;
        if (socket->soi_kind == SOCKINFO_TCP) {
            if (socket->soi_proto.pri_tcp.tcpsi_state == TSI_S_LISTEN) continue;
            ip = &socket->soi_proto.pri_tcp.tcpsi_ini;
        } else if (socket->soi_kind == SOCKINFO_IN && socket->soi_protocol == IPPROTO_UDP) {
            ip = &socket->soi_proto.pri_in;
        } else {
            continue;
        }
        if (ip->insi_lport == 0) continue;
        visit(context, pid, socket->soi_kind == SOCKINFO_TCP, ip->insi_vflag,
              &ip->insi_laddr.ina_6, ntohs(ip->insi_lport),
              &ip->insi_faddr.ina_6, ntohs(ip->insi_fport));
    }
    free(fds);
}

void billow_visit_macos_sockets(socket_visitor visit, void *context) {
    int count = proc_listallpids(NULL, 0);
    if (count <= 0 || count > 1000000) return;
    count += 64;
    pid_t *pids = malloc(count * sizeof(*pids));
    if (!pids) return;
    int used = proc_listallpids(pids, count * sizeof(*pids));
    for (int i = 0; i < used && i < count; i++) {
        if (pids[i] > 0) visit_process(pids[i], visit, context);
    }
    free(pids);
}
