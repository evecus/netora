//! iptables 后端：能力探测 + 按 comment 幂等清理 + ipset + 大陆 IP 绕过。
use crate::{config::Config, paths, util};

const C4: &str = "netora_intranet4";
const C6: &str = "netora_intranet6";
const CN4: &str = "netora_cn4";
const CN6: &str = "netora_cn6";

fn ipt(v6: bool) -> &'static str { if v6 { "ip6tables" } else { "iptables" } }

/// iptables -w 100 能力探测：临时链试加规则，成功即销毁。
fn probe(v6: bool, table: &str, rule: &[&str]) -> bool {
    let c = ipt(v6);
    util::run(c, &["-w", "100", "-t", table, "-N", "NETORA_CAP"]);
    let ok = util::run(c, &{
        let mut a = vec!["-w", "100", "-t", table, "-A", "NETORA_CAP"];
        a.extend_from_slice(rule); a
    }).2;
    util::run(c, &["-w", "100", "-t", table, "-F", "NETORA_CAP"]);
    util::run(c, &["-w", "100", "-t", table, "-X", "NETORA_CAP"]);
    ok
}

struct Caps { comment: bool, tproxy4: bool, tproxy6: bool, nat6: bool }
fn probe_caps(cfg: &Config) -> Caps {
    let comment = probe(false, "nat", &["-m", "comment", "--comment", &cfg.firewall.comment, "-j", "RETURN"]);
    let tproxy4 = probe(false, "mangle", &["-p", "udp", "-j", "TPROXY", "--on-port", "1", "--tproxy-mark", "1/1"]);
    let tproxy6 = probe(true, "mangle", &["-p", "udp", "-j", "TPROXY", "--on-port", "1", "--tproxy-mark", "1/1"]);
    let nat6 = util::run("ip6tables", &["-w", "100", "-t", "nat", "-L", "-n"]).2;
    util::log(util::Level::Info, &format!("能力探测: comment={} tproxy={}/{} nat6={}", comment, tproxy4, tproxy6, nat6));
    Caps { comment, tproxy4, tproxy6, nat6 }
}

fn cmt(cfg: &Config, caps: &Caps) -> Vec<String> {
    if caps.comment { vec!["-m".into(), "comment".into(), "--comment".into(), cfg.firewall.comment.clone()] }
    else { vec![] }
}

/// 按 comment 幂等清理：从 -S 输出找带 comment 的规则，去掉 -A 前缀后 -D。
fn delete_by_comment(v6: bool, cfg: &Config) {
    if !util::which_exists("iptables") { return; }
    let c = ipt(v6);
    for table in ["nat", "mangle", "filter"] {
        for chain in ["PREROUTING", "OUTPUT", "INPUT", "FORWARD"] {
            let (stdout, _, ok) = util::run(c, &["-w", "100", "-t", table, "-S", chain]);
            if !ok { continue; }
            for line in stdout.lines() {
                if !line.contains(&cfg.firewall.comment) { continue; }
                let args = line.trim_start_matches("-A ").split_once(' ').map(|x| x.1).unwrap_or("").replace('"', "");
                if args.is_empty() { continue; }
                let mut a = vec!["-w", "100", "-t", table, "-D", chain];
                a.extend(args.split_whitespace());
                util::run(c, &a);
            }
        }
    }
}

fn flush_chain(v6: bool, table: &str, chain: &str) {
    let c = ipt(v6);
    util::run(c, &["-w", "100", "-t", table, "-F", chain]);
    util::run(c, &["-w", "100", "-t", table, "-X", chain]);
}

fn new_chain(v6: bool, table: &str, chain: &str) {
    let c = ipt(v6);
    if !util::run(c, &["-w", "100", "-t", table, "-N", chain]).2 {
        util::run(c, &["-w", "100", "-t", table, "-F", chain]);
    }
}

/// ipset 原子替换：临时 set + restore + swap（避免重建空窗）
fn ipset_load(name: &str, ty: &str, family: &str, elems: &[String]) -> bool {
    if !util::which_exists("ipset") { return false; }
    let tmp = format!("{}_tmp", name);
    util::run("ipset", &["destroy", &tmp]);
    util::run("ipset", &["-exist", "create", &tmp, ty, "family", family, "maxelem", "65536"]);
    let mut restore = String::new();
    for e in elems { restore.push_str(&format!("add {} {} -exist\n", tmp, e)); }
    // 用 stdin 喂 ipset restore
    use std::io::Write;
    if let Ok(mut child) = std::process::Command::new("ipset").arg("restore").stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn() {
        if let Some(mut stdin) = child.stdin.take() { let _ = stdin.write_all(restore.as_bytes()); }
        if !child.wait().map(|s| s.success()).unwrap_or(false) {
            util::run("ipset", &["destroy", &tmp]); return false;
        }
    } else { return false; }
    util::run("ipset", &["-exist", "create", name, ty, "family", family, "maxelem", "65536"]);
    let ok = util::run("ipset", &["swap", &tmp, name]).2;
    util::run("ipset", &["destroy", &tmp]);
    ok
}

fn setup_ipsets(cfg: &Config, china4: &[String], china6: &[String]) {
    if !util::which_exists("ipset") { return; }
    let mut e4: Vec<String> = cfg.network.intranet4.iter()
        .filter(|s| s.as_str() != cfg.network.fake_ip_range_v4).cloned().collect();
    let mut e6: Vec<String> = cfg.network.intranet6.iter()
        .filter(|s| s.as_str() != cfg.network.fake_ip_range_v6).cloned().collect();
    // 本机地址（非 tun）
    let (o4, _, _) = util::run("ip", &["-4", "-o", "addr", "show"]);
    for line in o4.lines() {
        let mut it = line.split_whitespace(); let _ = it.next();
        let dev = it.next().unwrap_or(""); if dev == cfg.network.tun_device { continue; }
        let a = it.next().unwrap_or("").split('/').next().unwrap_or("");
        if !a.is_empty() && !a.starts_with("127.") { e4.push(a.to_string()); }
    }
    if cfg.proxy.ipv6 {
        let (o6, _, _) = util::run("ip", &["-6", "-o", "addr", "show"]);
        for line in o6.lines() {
            let mut it = line.split_whitespace(); let _ = it.next();
            let dev = it.next().unwrap_or(""); if dev == cfg.network.tun_device { continue; }
            let a = it.next().unwrap_or("").split('/').next().unwrap_or("");
            if !a.is_empty() && !a.starts_with("fe80") && a != "::1" { e6.push(a.to_string()); }
        }
    }
    ipset_load(C4, "hash:net", "inet", &e4);
    if cfg.proxy.ipv6 { ipset_load(C6, "hash:net", "inet6", &e6); }
    // 大陆 IP 集合
    if cfg.proxy.bypass_china_mainland_ip && !china4.is_empty() { ipset_load(CN4, "hash:net", "inet", china4); }
    if cfg.proxy.bypass_china_mainland_ip6 && !china6.is_empty() { ipset_load(CN6, "hash:net", "inet6", china6); }
}

fn intranet_return(v6: bool, cfg: &Config, c: &str, table: &str, chain: &str) {
    let set = if v6 { C6 } else { C4 };
    if util::which_exists("ipset") {
        util::run(c, &["-w", "100", "-t", table, "-A", chain, "-m", "set", "--match-set", set, "dst", "-j", "RETURN"]);
    } else {
        let list = if v6 { &cfg.network.intranet6 } else { &cfg.network.intranet4 };
        let fake = if v6 { &cfg.network.fake_ip_range_v6 } else { &cfg.network.fake_ip_range_v4 };
        for s in list {
            if s == fake { continue; }
            util::run(c, &["-w", "100", "-t", table, "-A", chain, "-d", s, "-j", "RETURN"]);
        }
    }
    // 大陆 IP 绕过
    let cn = if v6 { CN6 } else { CN4 };
    let enabled = if v6 { cfg.proxy.bypass_china_mainland_ip6 } else { cfg.proxy.bypass_china_mainland_ip };
    if enabled && util::which_exists("ipset") {
        util::run(c, &["-w", "100", "-t", table, "-A", chain, "-m", "set", "--match-set", cn, "dst", "-j", "RETURN"]);
    }
}

fn policy_target(cfg: &Config, method: &str, proto: &str, kind: &str) -> Vec<String> {
    if kind == "redir" {
        return if proto == "tcp" { vec!["-j".into(), "REDIRECT".into(), "--to-ports".into(), cfg.ports.redir.to_string()] } else { vec![] };
    }
    match method {
        "tproxy" => vec!["-j".into(), "MARK".into(), "--set-xmark".into(), cfg.firewall.mark_id.clone()],
        "tun" => vec!["-j".into(), "MARK".into(), "--set-xmark".into(), cfg.firewall.tun_mark_id.clone()],
        _ => vec![],
    }
}

/// 本机流量黑/白名单（iptables owner 匹配）。table 由调用方传入。
#[allow(clippy::too_many_arguments)]
fn policy(v6: bool, cfg: &Config, table: &str, chain: &str, protos: &[&str],
          kind: &str, tcp: &str, udp: &str) {
    let c = ipt(v6);
    // 解析包 UID（user*100000 + appUid）
    let mut uids: Vec<u32> = vec![];
    for s in &cfg.proxy.packages {
        if let Some((user_s, pkg)) = s.split_once(':') {
            let user: u32 = user_s.parse().unwrap_or(0);
            let (stdout, _, ok) = util::run("sh", &["-c", &format!(
                "awk -v p='{}' '$1==p {{print $2; exit}}' /data/system/packages.list 2>/dev/null", pkg)]);
            if ok { if let Ok(app) = stdout.trim().parse::<u32>() { uids.push(user * 100000 + app); } }
        }
    }
    match cfg.proxy.mode.as_str() {
        "blacklist" => {
            for u in &uids {
                util::run(c, &["-w", "100", "-t", table, "-A", chain, "-m", "owner", "--uid-owner", &u.to_string(), "-j", "RETURN"]);
            }
            for g in &cfg.proxy.gids {
                let gs = g.to_string();
                util::run(c, &["-w", "100", "-t", table, "-A", chain, "-m", "owner", "--gid-owner", &gs, "-j", "RETURN"]);
            }
            for proto in protos {
                let m = if *proto == "tcp" { tcp } else { udp };
                let tgt = policy_target(cfg, m, proto, kind);
                if tgt.is_empty() { continue; }
                let mut a = vec!["-w", "100", "-t", table, "-A", chain, "-p", proto];
                a.extend(tgt.iter().map(|x| x.as_str()));
                util::run(c, &a);
            }
        }
        "whitelist" => {
            for proto in protos {
                let m = if *proto == "tcp" { tcp } else { udp };
                let tgt = policy_target(cfg, m, proto, kind);
                if tgt.is_empty() { continue; }
                for u in &uids {
                    let us = u.to_string();
                    let mut a = vec!["-w", "100", "-t", table, "-A", chain, "-p", proto, "-m", "owner", "--uid-owner", &us];
                    a.extend(tgt.iter().map(|x| x.as_str()));
                    util::run(c, &a);
                }
                if !uids.is_empty() {
                    for sysuid in ["0", "1052"] {
                        let mut a = vec!["-w", "100", "-t", table, "-A", chain, "-p", proto, "-m", "owner", "--uid-owner", sysuid];
                        a.extend(tgt.iter().map(|x| x.as_str()));
                        util::run(c, &a);
                    }
                }
                for g in &cfg.proxy.gids {
                    let gs = g.to_string();
                    let mut a = vec!["-w", "100", "-t", table, "-A", chain, "-p", proto, "-m", "owner", "--gid-owner", &gs];
                    a.extend(tgt.iter().map(|x| x.as_str()));
                    util::run(c, &a);
                }
            }
        }
        _ => {
            for proto in protos {
                let m = if *proto == "tcp" { tcp } else { udp };
                let tgt = policy_target(cfg, m, proto, kind);
                if tgt.is_empty() { continue; }
                let mut a = vec!["-w", "100", "-t", table, "-A", chain, "-p", proto];
                a.extend(tgt.iter().map(|x| x.as_str()));
                util::run(c, &a);
            }
        }
    }
}

fn owner_args(_cfg: &Config, uid: u32, gid: u32) -> Vec<String> {
    vec!["-m".into(), "owner".into(), "--uid-owner".into(), uid.to_string(), "--gid-owner".into(), gid.to_string()]
}

pub fn apply(cfg: &Config, uid: u32, gid: u32) -> anyhow::Result<()> {
    let caps = probe_caps(cfg);
    let mut tcp = normalize(&cfg.proxy.tcp_method).to_string();
    let mut udp = normalize(&cfg.proxy.udp_method).to_string();
    if tcp == "tproxy" || udp == "tproxy" {
        let ok = if tcp == "tproxy" { caps.tproxy4 } else { caps.tproxy6 };
        if !ok {
            if tcp == "tproxy" { tcp = "redir".into(); }
            if udp == "tproxy" { udp = "null".into(); }
        }
    }
    if tcp == "redir" && cfg.proxy.ipv6 && !caps.nat6 { tcp = "null".into(); }

    // 大陆 IP 元素（从 geoip 提取）
    let cn4: Vec<String> = if cfg.proxy.bypass_china_mainland_ip {
        util::extract_geoip_elements(&paths::geoip4_path()).unwrap_or_default().split(", ").map(str::to_string).collect()
    } else { vec![] };
    let cn6: Vec<String> = if cfg.proxy.bypass_china_mainland_ip6 {
        util::extract_geoip_elements(&paths::geoip6_path()).unwrap_or_default().split(", ").map(str::to_string).collect()
    } else { vec![] };
    setup_ipsets(cfg, &cn4, &cn6);

    for v6 in [false, true] {
        if v6 && !cfg.proxy.ipv6 { continue; }
        let c = ipt(v6);
        let tproxy_port_s = cfg.ports.tproxy.to_string();
        let redir_port_s = cfg.ports.redir.to_string();
        let dns_port_s = cfg.ports.dns.to_string();
        let cap_tproxy = if v6 { caps.tproxy6 } else { caps.tproxy4 };
        let f_tcp = if tcp == "tproxy" && !cap_tproxy { "redir" } else { tcp.as_str() };
        let f_udp = if udp == "tproxy" && !cap_tproxy { "null" } else { udp.as_str() };
        let need_mangle = f_tcp == "tproxy" || f_tcp == "tun" || f_udp == "tproxy" || f_udp == "tun";

        if need_mangle {
            new_chain(v6, "mangle", "BOX_EXTERNAL");
            new_chain(v6, "mangle", "BOX_LOCAL");
            // EXTERNAL
            if f_tcp == "tun" || f_udp == "tun" {
                util::run(c, &["-w", "100", "-t", "mangle", "-A", "BOX_EXTERNAL", "-i", &cfg.network.tun_device, "-j", "RETURN"]);
            }
            if f_tcp == "tproxy" || f_udp == "tproxy" {
                let mut a = vec!["-w", "100", "-t", "mangle", "-A", "BOX_EXTERNAL", "-i", "lo", "-m", "mark", "!", "--mark", &cfg.firewall.mark_id, "-j", "RETURN"];
                util::run(c, &a); a.clear();
            }
            util::run(c, &["-w", "100", "-t", "mangle", "-A", "BOX_EXTERNAL", "-p", "tcp", "--dport", "53", "-j", "RETURN"]);
            util::run(c, &["-w", "100", "-t", "mangle", "-A", "BOX_EXTERNAL", "-p", "udp", "--dport", "53", "-j", "RETURN"]);
            intranet_return(v6, cfg, c, "mangle", "BOX_EXTERNAL");
            for (proto, m) in [("tcp", f_tcp), ("udp", f_udp)] {
                match m {
                    "tproxy" => {
                        util::run(c, &["-w", "100", "-t", "mangle", "-A", "BOX_EXTERNAL", "-p", proto, "-j", "TPROXY",
                            "--on-port", &tproxy_port_s, "--tproxy-mark", &cfg.firewall.mark_id]);
                    }
                    "tun" => {
                        util::run(c, &["-w", "100", "-t", "mangle", "-A", "BOX_EXTERNAL", "-p", proto, "-j", "MARK", "--set-xmark", &cfg.firewall.tun_mark_id]);
                    }
                    _ => {}
                }
            }
            let cm = cmt(cfg, &caps);
            let mut a = vec!["-w", "100", "-t", "mangle", "-A", "PREROUTING"];
            a.extend(cm.iter().map(|s| s.as_str())); a.extend(["-j", "BOX_EXTERNAL"]);
            util::run(c, &a);
            // LOCAL
            let oa = owner_args(cfg, uid, gid);
            let mut a = vec!["-w", "100", "-t", "mangle", "-A", "BOX_LOCAL"];
            a.extend(oa.iter().map(|s| s.as_str())); a.extend(["-j", "RETURN"]);
            util::run(c, &a);
            for ign in &cfg.proxy.ignore_out_list {
                util::run(c, &["-w", "100", "-t", "mangle", "-A", "BOX_LOCAL", "-o", ign, "-j", "RETURN"]);
            }
            util::run(c, &["-w", "100", "-t", "mangle", "-A", "BOX_LOCAL", "-p", "tcp", "--dport", "53", "-j", "RETURN"]);
            util::run(c, &["-w", "100", "-t", "mangle", "-A", "BOX_LOCAL", "-p", "udp", "--dport", "53", "-j", "RETURN"]);
            intranet_return(v6, cfg, c, "mangle", "BOX_LOCAL");
            policy(v6, cfg, "mangle", "BOX_LOCAL", &["tcp", "udp"], "mangle", f_tcp, f_udp);
            let mut a = vec!["-w", "100", "-t", "mangle", "-A", "OUTPUT"];
            a.extend(cm.iter().map(|s| s.as_str())); a.extend(["-j", "BOX_LOCAL"]);
            util::run(c, &a);
            // tproxy 防回环
            if f_tcp == "tproxy" || f_udp == "tproxy" {
                let lo = if v6 { "::1" } else { "127.0.0.1" };
                let oa = owner_args(cfg, uid, gid);
                for proto in ["tcp", "udp"] {
                    let mut a = vec!["-w", "100", "-A", "OUTPUT", "-d", lo, "-p", proto];
                    a.extend(oa.iter().map(|s| s.as_str()));
                    a.extend(["--dport", &tproxy_port_s, "-j", "REJECT"]);
                    util::run(c, &a);
                }
            }
        }
        if f_tcp == "redir" {
            new_chain(v6, "nat", "BOX_EXTERNAL");
            new_chain(v6, "nat", "BOX_LOCAL");
            intranet_return(v6, cfg, c, "nat", "BOX_EXTERNAL");
            util::run(c, &["-w", "100", "-t", "nat", "-A", "BOX_EXTERNAL", "-p", "tcp", "-i", "lo", "-j", "REDIRECT", "--to-ports", &redir_port_s]);
            for ap in &cfg.proxy.ap_list {
                util::run(c, &["-w", "100", "-t", "nat", "-A", "BOX_EXTERNAL", "-p", "tcp", "-i", ap, "-j", "REDIRECT", "--to-ports", &redir_port_s]);
            }
            let cm = cmt(cfg, &caps);
            let mut a = vec!["-w", "100", "-t", "nat", "-A", "PREROUTING"];
            a.extend(cm.iter().map(|s| s.as_str())); a.extend(["-j", "BOX_EXTERNAL"]);
            util::run(c, &a);
            // LOCAL
            let oa = owner_args(cfg, uid, gid);
            let mut a = vec!["-w", "100", "-t", "nat", "-A", "BOX_LOCAL"];
            a.extend(oa.iter().map(|s| s.as_str())); a.extend(["-j", "RETURN"]);
            util::run(c, &a);
            intranet_return(v6, cfg, c, "nat", "BOX_LOCAL");
            policy(v6, cfg, "nat", "BOX_LOCAL", &["tcp"], "redir", f_tcp, f_udp);
            let mut a = vec!["-w", "100", "-t", "nat", "-A", "OUTPUT"];
            a.extend(cm.iter().map(|s| s.as_str())); a.extend(["-j", "BOX_LOCAL"]);
            util::run(c, &a);
        }
        // DNS hijack
        new_chain(v6, "nat", "BOX_DNS_PRE");
        new_chain(v6, "nat", "BOX_DNS_OUT");
        intranet_return(v6, cfg, c, "nat", "BOX_DNS_PRE");
        for proto in ["udp", "tcp"] {
            util::run(c, &["-w", "100", "-t", "nat", "-A", "BOX_DNS_PRE", "-p", proto, "--dport", "53", "-j", "REDIRECT", "--to-ports", &dns_port_s]);
        }
        let oa = owner_args(cfg, uid, gid);
        for proto in ["udp", "tcp"] {
            let mut a = vec!["-w", "100", "-t", "nat", "-A", "BOX_DNS_OUT", "-p", proto, "--dport", "53"];
            a.extend(oa.iter().map(|s| s.as_str())); a.extend(["-j", "RETURN"]);
            util::run(c, &a);
        }
        intranet_return(v6, cfg, c, "nat", "BOX_DNS_OUT");
        for proto in ["udp", "tcp"] {
            util::run(c, &["-w", "100", "-t", "nat", "-A", "BOX_DNS_OUT", "-p", proto, "--dport", "53", "-j", "REDIRECT", "--to-ports", &dns_port_s]);
        }
        let cm = cmt(cfg, &caps);
        let mut a = vec!["-w", "100", "-t", "nat", "-A", "PREROUTING"];
        a.extend(cm.iter().map(|s| s.as_str())); a.extend(["-j", "BOX_DNS_PRE"]);
        util::run(c, &a);
        let mut a = vec!["-w", "100", "-t", "nat", "-A", "OUTPUT"];
        a.extend(cm.iter().map(|s| s.as_str())); a.extend(["-j", "BOX_DNS_OUT"]);
        util::run(c, &a);
    }

    // 路由
    create_routes(cfg);
    setup_fakeip6_dummy(cfg);
    util::log(util::Level::Info, "iptables 规则已下发（含大陆 IP 绕过）");
    Ok(())
}

fn normalize(s: &str) -> &str { match s { "redirect" => "redir", "none" | "" => "null", x => x } }

fn create_routes(cfg: &Config) {
    let (mv, mm) = cfg.firewall.mark_id.split_once('/').unwrap_or((&cfg.firewall.mark_id, "4294967295"));
    let mark = if mm.is_empty() { mv.to_string() } else { format!("{}/{}", mv, mm) };
    util::run("ip", &["rule", "add", "fwmark", &mark, "table", &cfg.firewall.table_id, "pref", "100"]);
    util::run("ip", &["route", "add", "local", "default", "dev", "lo", "table", &cfg.firewall.table_id]);
    if cfg.proxy.ipv6 {
        util::run("ip", &["-6", "rule", "add", "fwmark", &mark, "table", &cfg.firewall.table_id, "pref", "100"]);
        util::run("ip", &["-6", "route", "add", "local", "default", "dev", "lo", "table", &cfg.firewall.table_id]);
    }
    // sysctl：热点转发所需，记录原值以便恢复
    if cfg.advanced.restore_sysctl {
        let st = paths::sysctl_state();
        util::sysctl_set("/proc/sys/net/ipv4/ip_forward", "1", &st, true);
    }
}

pub fn destroy_routes(cfg: &Config) {
    util::run("ip", &["rule", "del", "table", &cfg.firewall.table_id]);
    util::run("ip", &["-6", "rule", "del", "table", &cfg.firewall.table_id]);
    util::run("ip", &["route", "flush", "table", &cfg.firewall.table_id]);
    util::run("ip", &["-6", "route", "flush", "table", &cfg.firewall.table_id]);
}

fn setup_fakeip6_dummy(cfg: &Config) {
    if !cfg.proxy.ipv6 || cfg.network.fake_ip_range_v6.is_empty() { return; }
    let dev = &cfg.network.dummy_device;
    if !util::run("ip", &["link", "show", "dev", dev]).2 {
        util::run("ip", &["link", "add", dev, "type", "dummy"]);
    }
    util::run("ip", &["link", "set", "dev", dev, "up"]);
    util::run("ip", &["-6", "route", "replace", &cfg.network.fake_ip_range_v6, "dev", dev]);
}

/// 全量清理：两种后端都清，避免切换后残留。
pub fn cleanup_all(cfg: &Config) {
    if !util::which_exists("iptables") { return; }
    for v6 in [false, true] {
        delete_by_comment(v6, cfg);
        let c = ipt(v6);
        for table in ["nat", "mangle"] {
            for chain in ["BOX_EXTERNAL", "BOX_LOCAL", "DIVERT", "BOX_DNS_PRE", "BOX_DNS_OUT", "BOX_PING_PRE", "BOX_PING_OUT"] {
                flush_chain(v6, table, chain);
            }
        }
        // 精确 -D 兜底（无 comment 的历史规则）
        util::run(c, &["-w", "100", "-t", "mangle", "-D", "PREROUTING", "-j", "BOX_EXTERNAL"]);
        util::run(c, &["-w", "100", "-t", "mangle", "-D", "OUTPUT", "-j", "BOX_LOCAL"]);
        util::run(c, &["-w", "100", "-t", "nat", "-D", "PREROUTING", "-j", "BOX_DNS_PRE"]);
        util::run(c, &["-w", "100", "-t", "nat", "-D", "OUTPUT", "-j", "BOX_DNS_OUT"]);
    }
    for s in [C4, C6, CN4, CN6, &format!("{}_tmp", C4), &format!("{}_tmp", C6), &format!("{}_tmp", CN4), &format!("{}_tmp", CN6)] {
        util::run("ipset", &["destroy", s]);
    }
    destroy_routes(cfg);
    if !cfg.network.fake_ip_range_v6.is_empty() {
        util::run("ip", &["-6", "route", "del", &cfg.network.fake_ip_range_v6, "dev", &cfg.network.dummy_device]);
    }
    util::run("ip", &["link", "del", &cfg.network.dummy_device]);
}
