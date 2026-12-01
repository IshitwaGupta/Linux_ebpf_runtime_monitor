// network_monitor.bpf.c - outbound connection attempts
//
// Hook: tracepoint/syscalls/sys_enter_connect
//
// What this PROVES: a process called connect() toward this address/port.
// It does NOT prove the connection was established, and it says nothing about
// the protocol (TCP vs UDP) because connect() entry only sees the sockaddr.
//
// Scope in v1:
//   - AF_INET and AF_INET6 are emitted.
//   - Everything else (AF_UNIX, AF_NETLINK, ...) is counted in
//     MON_STAT_UNSUPPORTED and NOT emitted. Unix-socket connects are very
//     frequent (display server, dbus) and useless for this detection goal.
//   - addrlen is validated before any sockaddr read, using the minimums the
//     kernel itself enforces: >= 2 to hold sa_family at all, >= 16 for AF_INET
//     (sizeof(struct sockaddr_in)), >= 24 for AF_INET6 (SIN6_LEN_RFC2133, i.e.
//     sockaddr_in6 without scope_id, which we do not use).
//       addrlen < 2            : counted in MON_STAT_UNSUPPORTED, not emitted.
//       AF_INET/6 but too short: emitted with MON_FLAG_READ_FAILED and a zero
//                                address (the kernel will reject the call).
//   - Source address/port are unknown at connect() entry and are not reported.
//   - A later socket-state hook (e.g. tcp_v4_connect fexit or
//     sock:inet_sock_set_state) can add MON_NET_SEM_ESTABLISHED. Not v1.
//   - accept()/bind()/sendto() are not hooked.

#include "common.bpf.h"

// Minimum caller-supplied addrlen for each family (what the kernel enforces).
#define MON_SOCKADDR_FAMILY_LEN  2    // sizeof(sa_family_t)
#define MON_SOCKADDR_IN_LEN      16   // sizeof(struct sockaddr_in)
#define MON_SOCKADDR_IN6_LEN     24   // SIN6_LEN_RFC2133 (no scope_id)

// Local layouts of the uapi sockaddr structs (avoid relying on BTF having them).
// Each is exactly the number of bytes we are allowed to read for that family.
struct mon_sockaddr_in {
	__u16 family;
	__u16 port;        // network byte order
	__u8  addr[4];
	__u8  zero[8];
};
_Static_assert(sizeof(struct mon_sockaddr_in) == MON_SOCKADDR_IN_LEN, "sockaddr_in size");

// uapi sockaddr_in6 is 28 bytes (trailing __u32 scope_id). scope_id is not
// needed and the kernel only guarantees the first 24, so it is left out.
struct mon_sockaddr_in6 {
	__u16 family;
	__u16 port;        // network byte order
	__u32 flowinfo;
	__u8  addr[16];
};
_Static_assert(sizeof(struct mon_sockaddr_in6) == MON_SOCKADDR_IN6_LEN, "sockaddr_in6 size");

// int connect(int fd, struct sockaddr *uservaddr, int addrlen)
SEC("tracepoint/syscalls/sys_enter_connect")
int handle_sys_enter_connect(struct trace_event_raw_sys_enter *ctx)
{
	struct mon_net_connect_event *e;
	const void *uaddr = (const void *)ctx->args[1];
	// addrlen is an `int` in the syscall ABI: take the low 32 bits as signed
	// so a negative value is rejected instead of being read as a huge length.
	int addrlen = (int)ctx->args[2];
	__u16 family = 0;

	if (mon_ignore_self())
		return 0;

	// Too short to hold even sa_family: the kernel rejects the call (EINVAL),
	// there is nothing to report and nothing safe to read.
	if (addrlen < MON_SOCKADDR_FAMILY_LEN) {
		mon_stat_inc(MON_EVENT_NET_CONNECT, MON_STAT_UNSUPPORTED);
		return 0;
	}

	if (bpf_probe_read_user(&family, sizeof(family), uaddr)) {
		mon_stat_inc(MON_EVENT_NET_CONNECT, MON_STAT_READ_FAILED);
		return 0;
	}

	if (family != MON_AF_INET && family != MON_AF_INET6) {
		mon_stat_inc(MON_EVENT_NET_CONNECT, MON_STAT_UNSUPPORTED);
		return 0;
	}

	e = mon_reserve(MON_EVENT_NET_CONNECT, sizeof(*e));
	if (!e)
		return 0;

	e->family = family;
	e->protocol = MON_PROTO_UNKNOWN;
	e->semantics = MON_NET_SEM_CONNECT_ATTEMPT;
	e->fd = (int)ctx->args[0];
	e->addr_len = (__u32)addrlen;

	if (family == MON_AF_INET) {
		struct mon_sockaddr_in sa = {};

		// The addrlen test short-circuits: no read when the caller's
		// buffer is too small to contain a whole sockaddr_in.
		if (addrlen < MON_SOCKADDR_IN_LEN ||
		    bpf_probe_read_user(&sa, sizeof(sa), uaddr) ||
		    sa.family != family) {
			e->hdr.flags |= MON_FLAG_READ_FAILED;
		} else {
			e->dst_port = bpf_ntohs(sa.port);
			__builtin_memcpy(e->dst_addr, sa.addr, 4);
			e->hdr.flags |= MON_FLAG_ENDPOINT_VALID;
		}
	} else {
		struct mon_sockaddr_in6 sa6 = {};

		if (addrlen < MON_SOCKADDR_IN6_LEN ||
		    bpf_probe_read_user(&sa6, sizeof(sa6), uaddr) ||
		    sa6.family != family) {
			e->hdr.flags |= MON_FLAG_READ_FAILED;
		} else {
			e->dst_port = bpf_ntohs(sa6.port);
			__builtin_memcpy(e->dst_addr, sa6.addr, 16);
			e->hdr.flags |= MON_FLAG_ENDPOINT_VALID;
		}
	}

	mon_submit(e, MON_EVENT_NET_CONNECT);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
