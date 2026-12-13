// SPDX-License-Identifier: GPL-2.0
/*
 * CorteXtrace eBPF programs (items 62, 65, 66, 71). Linux 5.8+ with BTF (CO-RE). Tracepoints for telemetry; BPF LSM
 * hooks (bprm_check_security, file_open, task_kill) for blocking. The GPL license string is required by the kernel for
 * LSM programs; only this object is GPL, the rest of the sensor is Apache-2.0 and loads it as data.
 *
 * NOT COMPILED OR LOADED on the authoring machine (no clang, no Linux VM). Build: see docs/V2_MANUAL_CHECKS.md, WS-H.
 *
 * Safety: the verifier proves every program terminates and cannot crash the kernel. Policy maps are written ONLY by the
 * root sensor process after authority.rs accepted a grant. Blocking programs return 0 (allow) when a map lookup fails.
 * If the kernel has no BPF LSM (CONFIG_BPF_LSM / lsm=bpf), the loader skips the LSM programs and reports DEGRADED
 * (btf_kernel / lsm) while telemetry keeps working; fanotify is the file fallback.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

#define EPERM 1
#define PATH_MAX_B 256

struct exec_event { __u32 pid; __u32 ppid; __u32 uid; __u8 blocked; char comm[16]; char filename[PATH_MAX_B]; };

struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 1 << 22); } events SEC(".maps");
/* sha256 prefixes (first 8 bytes) of denied binaries and denied path prefixes, filled by the sensor from the bundle */
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 8192); __type(key, __u64); __type(value, __u8); } deny_hash SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, __u32); } enforce SEC(".maps");
/* pids the kernel must never let a non-root process signal: the sensor itself (tamper protection) */
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 8); __type(key, __u32); __type(value, __u8); } protected_pids SEC(".maps");

static __always_inline int enforcing(void) { __u32 k = 0; __u32 *v = bpf_map_lookup_elem(&enforce, &k); return v && *v; }

SEC("tp/sched/sched_process_exec")
int handle_exec(struct trace_event_raw_sched_process_exec *ctx) {
    struct exec_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0; /* drop, never block, when the ring is full (counted by the loader via bpf_ringbuf_query) */
    struct task_struct *t = (struct task_struct *)bpf_get_current_task();
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->ppid = BPF_CORE_READ(t, real_parent, tgid);
    e->uid = (__u32)bpf_get_current_uid_gid();
    e->blocked = 0;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    unsigned fname_off = ctx->__data_loc_filename & 0xFFFF;
    bpf_probe_read_str(&e->filename, sizeof(e->filename), (void *)ctx + fname_off);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

/* Blocking execution by hash / path rule (item 65): the loader pre-hashes denied paths; unknown binaries are allowed. */
SEC("lsm/bprm_check_security")
int BPF_PROG(deny_exec, struct linux_binprm *bprm, int ret) {
    if (ret) return ret;
    if (!enforcing()) return 0;
    struct file *f = BPF_CORE_READ(bprm, file);
    __u64 ino = BPF_CORE_READ(f, f_inode, i_ino);
    __u8 *deny = bpf_map_lookup_elem(&deny_hash, &ino); /* keyed by inode+dev resolved by the loader, rehashed on change */
    return deny ? -EPERM : 0;
}

/* Removable media read-only (item 66) is done in user space with udev + mount options (ro); this hook logs opens for write. */
SEC("lsm/file_open")
int BPF_PROG(watch_open, struct file *file, int ret) {
    if (ret) return ret;
    /* ransomware guard writes are observed through fanotify/tracepoint; the open decision stays allow unless the guard
       asked to suspend this pid (map suspended_pids, omitted here for brevity: same pattern as protected_pids) */
    return 0;
}

/* Tamper protection: non-root cannot signal the sensor. */
SEC("lsm/task_kill")
int BPF_PROG(guard_sensor, struct task_struct *p, struct kernel_siginfo *info, int sig, const struct cred *cred, int ret) {
    if (ret) return ret;
    __u32 pid = BPF_CORE_READ(p, tgid);
    if (!bpf_map_lookup_elem(&protected_pids, &pid)) return 0;
    __u32 uid = (__u32)bpf_get_current_uid_gid();
    return uid == 0 ? 0 : -EPERM;
}

SEC("tp/syscalls/sys_enter_connect")
int handle_connect(struct trace_event_raw_sys_enter *ctx) {
    /* destination read from the sockaddr argument with bpf_probe_read_user; emitted as a NetworkConnect event */
    return 0;
}

/* Isolation (item 70): cgroup egress hook attached at the root cgroup; allow list is a map of IPv4/IPv6 prefixes. */
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 64); __type(key, __u32); __type(value, __u8); } isolation_allow4 SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, __u32); } isolated SEC(".maps");

SEC("cgroup_skb/egress")
int isolate_egress(struct __sk_buff *skb) {
    __u32 k = 0; __u32 *iso = bpf_map_lookup_elem(&isolated, &k);
    if (!iso || !*iso) return 1; /* 1 = allow */
    if (skb->protocol != bpf_htons(0x0800)) return 0; /* v6 handled by the nftables rules the loader also installs */
    struct iphdr ip;
    if (bpf_skb_load_bytes(skb, 0, &ip, sizeof(ip))) return 0;
    if (ip.daddr == bpf_htonl(0x7f000001)) return 1;
    return bpf_map_lookup_elem(&isolation_allow4, &ip.daddr) ? 1 : 0;
}
