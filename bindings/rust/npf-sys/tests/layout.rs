//! npf-sys structures against the C compiler: csrc/layout.c lists the same
//! sizes and offsets in the same order. Every field is here: a structure's
//! pattern below names all its fields, so one added to src/lib.rs and not
//! here does not compile (and ../abi-check holds src/lib.rs and
//! csrc/layout.c to npf.h's structures and fields).
use core::mem::{offset_of, size_of};
use npf_sys::*;

extern "C" {
    static npf_sys_layout: usize; // the first of npf_sys_layout_count
    static npf_sys_layout_count: usize;
}

macro_rules! layout {
    ($($t:ident { $($f:ident),* $(,)? })*) => {{
        let mut v: Vec<(usize, &str)> = Vec::new();
        $(
            let _ = |s: &$t| {
                let $t { $($f: _),* } = s;
            };
            v.push((size_of::<$t>(), concat!("sizeof ", stringify!($t))));
            $(v.push((offset_of!($t, $f), concat!(stringify!($t), ".", stringify!($f))));)*
        )*
        v
    }};
}

#[test]
fn layout_matches_c() {
    let rust = layout! {
        npf_frame_info {
            frame_no, flags, lost_before,
        }
        npf_callbacks {
            size, user, log, event, session, data, media_open, media_frame,
            media_closed, media_dropped, channel_open, channel_data, channel_writable, channel_closed,
            service_request, service_cancel, service_wait,
        }
        npf_setup {
            size, roots, nroots, serverlist, serverlist_len, serverlist_file,
            serverlist_saved, server_url, server_pub, doh_servers, cred, password,
            model_cred, serial, hw_info, model, direct_host, direct_port, direct_psk,
            udp_port, no_portmap, relays_only, max_calls, punch_lead_ms, punch_sockets,
            no_host_report, no_hosted_trust, peer_idle_s, machine_peers,
        }
        npf_options {
            size, conf_dir, data_dir, conf_file, overrides, role, log_level, cb,
            app_name, app_ver, runtime, setup, flags,
        }
        npf_peer_opt {
            size, target, number, host, port, psk, password, connect, idle_ms, flags,
            name, nick, ctx,
        }
        npf_peer_info {
            target, number, host, port, name, nick, connect, flags, saved, state, needs,
            retry_in_ms, end_reason, why, session, nforwards, ctx, code, code_why,
            code_gen, code_session, ends,
        }
        npf_endpoint {
            host, port,
        }
        npf_forward_opt {
            size, kind, proto, listen, target, flags, title, ctx,
        }
        npf_forward_info {
            peer, kind, proto, flags, saved, listen_host, listen_port, target_host,
            target_port, state, why_code, why, conns, refused, refused_why, title, ctx,
        }
        npf_resource {
            size, type_, name, svc, service, rule, path, desc, flags, title, access,
            off, proto, nproto, up, caps, ncaps,
        }
        npf_resource_info {
            type_, flags, saved, name, svc, host, port, rule, path, desc, title, access,
            off, up, nproto, ncaps, proto, caps,
        }
        npf_scope_item {
            res, can, ncan,
        }
        npf_pairing {
            row, account, login, key, since, admin, scoped, label, until,
        }
        npf_share_info {
            locator, uses, expires, temp, label, member_ttl_s, nresources, resources,
        }
        npf_share_opt {
            size, uses, ttl_s, resources, nresources, temp, label, member_ttl_s,
        }
        npf_node_info {
            number, role, online, server, account_id, enrolling, nat, nat_filtering,
            public_addr, udp_port, started, peers, sessions, unsaved,
        }
        npf_session_info {
            peer, number, outgoing, path, call_id, temp, label, role, key, account, row,
        }
        npf_slot {
            tag, n,
        }
        npf_channel_opt {
            size, service, tag, prio,
        }
        npf_media_opt {
            size, service, tag, prio, max_age_ms, drop_until_key, fec, fec_ratio,
            latency_rtt, rcv_drop_until_key,
        }
        npf_media_stats {
            target_rate, srtt_ms, min_rtt_ms, frames_dropped, frames_skipped,
            fec_recovered, peer_frame_delay_avg_ms, peer_frame_delay_max_ms,
            peer_jitter_ms, capacity_short, bw_estimate, bw_app_limited, frames_sent, send_wait_ms,
            drop_runs, key_drops, path_rate,
        }
    };
    let c = unsafe {
        core::slice::from_raw_parts(core::ptr::addr_of!(npf_sys_layout), npf_sys_layout_count)
    };
    assert_eq!(
        c.len(),
        rust.len(),
        "csrc/layout.c and this list differ in length"
    );
    let bad: Vec<String> = rust
        .iter()
        .zip(c)
        .filter(|((r, _), c)| r != *c)
        .map(|((r, n), c)| format!("{n}: rust {r}, C {c}"))
        .collect();
    assert!(bad.is_empty(), "layout differs:\n{}", bad.join("\n"));
}
