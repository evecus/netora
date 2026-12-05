//! nftables 后端：单张 `table inet netora` 覆盖 v4/v6，含大陆 IP set。
use crate::{config::Config, paths, util};
use std::path::{Path, PathBuf};

pub fn resolve_nft(configured: &str) -> Option<PathBuf> {
    if !configured.is_empty() && Path::new(configured).exists() { return Some(PathBuf::from(configured)); }
    if let Some(p) = which("nft") { return Some(p); }
    let fallback = paths::bin_dir().join("nft");
    if fallback.exists() { Some(fallback) } else { None }
}

fn which(name: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var("PATH").unwrap_or_default())
        .map(|d| d.join(name))
        .find(|p| util::which_exists(&p.to_string_lossy()))
}

fn nft_bin(cfg: &Config) -> Option<PathBuf> { resolve_nft(&cfg.firewall.nft_path) }

/// 能力探测：写临时 probe 文件，成功后删表。
fn probe(cfg: &Config, family: &str, chain_def: &str, rule: &str) -> bool {
    let Some(nft) = nft_bin(cfg) else { return false; };
    let f = paths::nft_probe_path();
    let _ = std::fs::write(&f, format!(
        "add table {} netora_probe\nadd chain {} netora_probe c {{ {} }}\nadd rule {} netora_probe c {}\n",
        family, family, chain_def, family, rule
    ));
    let ok = std::process::Command::new(&nft).arg("-f").arg(&f).stdin(std::process::Stdio::null()).output()
        .map(|o| o.status.success()).unwrap_or(false);
    let _ = std::process::Command::new(&nft).args(["delete", "table", family, "netora_probe"])
        .stdin(std::process::Stdio::null()).output();
    let _ = std::fs::remove_file(&f);
    ok
}

pub fn has_inet(cfg: &Config) -> bool {
    probe(cfg, "inet", "type filter hook prerouting priority -150; policy accept;", "meta nfproto ipv4 counter accept")
}
fn has_tproxy(cfg: &Config) -> bool {
    probe(cfg, "inet", "type filter hook prerouting priority -150; policy accept;",
        "meta nfproto ipv4 meta l4proto udp tproxy ip to :1 meta mark set 1 accept")
}
fn has_socket(cfg: &Config) -> bool {
    probe(cfg, "inet", "type filter hook prerouting priority -150; policy accept;",
        "meta nfproto ipv4 meta l4proto tcp socket transparent 1 meta mark set 1 accept")
}
fn has_nat(cfg: &Config) -> bool {
    probe(cfg, "inet", "type nat hook prerouting priority -100; policy accept;",
        "meta nfproto ipv4 meta l4proto tcp redirect to :1")
}

/// mark 值/掩码解析（十进制 value/mask）
fn mark_parts(s: &str) -> (u32, u32) {
    match s.split_once('/') {
        Some((v, m)) => (v.parse().unwrap_or(0), m.parse().unwrap_or(0xffffffff)),
        None => (s.parse().unwrap_or(0), 0xffffffff),
    }
}
fn mark_set(s: &str) -> String {
    let (v, m) = mark_parts(s);
    if m == 0xffffffff { format!("meta mark set {}", v) }
    else { format!("meta mark set meta mark & {} | {}", 0xffffffffu32 - m, v) }
}
fn mark_match(s: &str, ne: bool) -> String {
    let (v, m) = mark_parts(s);
    format!("meta mark & {} {} {}", m, if ne { "!=" } else { "==" }, v)
}

fn ifname(name: &str) -> String { name.replace('+', "*") }

/// 内网集合元素（含 fake-ip 段，规则里排除）
fn elems(cfg: &Config, v6: bool) -> String {
    let mut out = if v6 { cfg.network.intranet6.clone() } else { cfg.network.intranet4.clone() };
    // 本机地址（非 tun、非 loopback/链路本地）——网络变化由 renew 重建
    let (cmd, family) = if v6 { ("ip", "-6") } else { ("ip", "-4") };
    let (stdout, _, ok) = util::run(cmd, &[family, "-o", "addr", "show"]);
    if ok {
        for line in stdout.lines() {
            let mut it = line.split_whitespace();
            let _ = it.next();
            let dev = it.next().unwrap_or("");
            if dev == cfg.network.tun_device { continue; }
            let addr = it.next().unwrap_or("").split('/').next().unwrap_or("");
            if v6 {
                if addr.starts_with("fe80") || addr == "::1" || addr.is_empty() { continue; }
            } else if addr.starts_with("127.") || addr.is_empty() { continue; }
            out.push(addr.to_string());
        }
    }
    out.join(", ")
}

fn set_block(out: &mut String, name: &str, ty: &str, elems: &str) {
    out.push_str(&format!("\tset {} {{\n\t\ttype {}\n\t\tflags interval\n", name, ty));
    if !elems.is_empty() { out.push_str(&format!("\t\telements = {{ {} }}\n", elems)); }
    out.push_str("\t}\n");
}

fn intranet_return(out: &mut String, cfg: &Config) {
    let f4 = &cfg.network.fake_ip_range_v4;
    let f6 = &cfg.network.fake_ip_range_v6;
    if !f4.is_empty() {
        out.push_str(&format!("\t\tip daddr @intranet4 ip daddr != {} counter return\n", f4));
    } else {
        out.push_str("\t\tip daddr @intranet4 counter return\n");
    }
    if !f6.is_empty() {
        out.push_str(&format!("\t\tip6 daddr @intranet6 ip6 daddr != {} counter return\n", f6));
    } else {
        out.push_str("\t\tip6 daddr @intranet6 counter return\n");
    }
    // 大陆 IP 绕过：紧跟内网绕过之后
    if cfg.proxy.bypass_china_mainland_ip { out.push_str("\t\tip daddr @china_ip counter return\n"); }
    if cfg.proxy.bypass_china_mainland_ip6 { out.push_str("\t\tip6 daddr @china_ip6 counter return\n"); }
}

fn guard(out: &mut String, cfg: &Config) {
    if !cfg.proxy.ipv6 { out.push_str("\t\tmeta nfproto ipv6 counter return\n"); }
}

fn dns_redirect(out: &mut String, cfg: &Config) {
    let p = cfg.ports.dns;
    out.push_str(&format!("\t\tmeta nfproto ipv4 udp dport 53 counter redirect to :{}\n", p));
    out.push_str(&format!("\t\tmeta nfproto ipv4 tcp dport 53 counter redirect to :{}\n", p));
    if cfg.proxy.ipv6 && cfg.network.dns_hijack_v6 {
        out.push_str(&format!("\t\tmeta nfproto ipv6 udp dport 53 counter redirect to :{}\n", p));
        out.push_str(&format!("\t\tmeta nfproto ipv6 tcp dport 53 counter redirect to :{}\n", p));
    }
}

fn uid_policy(out: &mut String, cfg: &Config, protos: &[&str], kind: &str, tcp_method: &str, udp_method: &str) {
    // 解析包的 uid（user*100000 + uid）
    let mut uids: Vec<u32> = vec![];
    for s in &cfg.proxy.packages {
        if let Some((user_s, pkg)) = s.split_once(':') {
            let user: u32 = user_s.parse().unwrap_or(0);
            let (stdout, _, ok) = util::run("sh", &["-c", &format!("awk -v p='{}' '$1==p {{print $2; exit}}' /data/system/packages.list 2>/dev/null", pkg)]);
            if ok {
                if let Ok(app) = stdout.trim().parse::<u32>() { uids.push(user * 100000 + app); }
            }
        }
    }
    match cfg.proxy.mode.as_str() {
        "blacklist" => {
            for u in &uids { out.push_str(&format!("\t\tmeta skuid {} counter return\n", u)); }
            for g in &cfg.proxy.gids { out.push_str(&format!("\t\tmeta skgid {} counter return\n", g)); }
            for proto in protos {
                let m = if *proto == "tcp" { tcp_method } else { udp_method };
                let tgt = policy_target(cfg, m, proto, kind);
                if !tgt.is_empty() { out.push_str(&format!("\t\tmeta l4proto {} {} counter\n", proto, tgt)); }
            }
        }
        "whitelist" => {
            for proto in protos {
                let m = if *proto == "tcp" { tcp_method } else { udp_method };
                let tgt = policy_target(cfg, m, proto, kind);
                if tgt.is_empty() { continue; }
                for u in &uids { out.push_str(&format!("\t\tmeta l4proto {} meta skuid {} {} counter\n", proto, u, tgt)); }
                if !uids.is_empty() {
                    out.push_str(&format!("\t\tmeta l4proto {} meta skuid 0 {} counter\n", proto, tgt));
                    out.push_str(&format!("\t\tmeta l4proto {} meta skuid 1052 {} counter\n", proto, tgt));
                }
                for g in &cfg.proxy.gids { out.push_str(&format!("\t\tmeta l4proto {} meta skgid {} {} counter\n", proto, g, tgt)); }
            }
        }
        _ => {
            for proto in protos {
                let m = if *proto == "tcp" { tcp_method } else { udp_method };
                let tgt = policy_target(cfg, m, proto, kind);
                if !tgt.is_empty() { out.push_str(&format!("\t\tmeta l4proto {} {} counter\n", proto, tgt)); }
            }
        }
    }
}

fn policy_target(cfg: &Config, method: &str, proto: &str, kind: &str) -> String {
    if kind == "redir" {
        return if proto == "tcp" { format!("redirect to :{}", cfg.ports.redir) } else { String::new() };
    }
    match method {
        "tproxy" => mark_set(&cfg.firewall.mark_id),
        "tun" => mark_set(&cfg.firewall.tun_mark_id),
        _ => String::new(),
    }
}

fn normalize_method(s: &str) -> &str {
    match s { "redirect" => "redir", "none" | "" => "null", other => other }
}

/// 生成整张 nft 规则（含大陆 IP 集合）。
pub fn render(cfg: &Config, uid: u32, gid: u32) -> String {
    let mut tcp = normalize_method(&cfg.proxy.tcp_method).to_string();
    let mut udp = normalize_method(&cfg.proxy.udp_method).to_string();
    let tproxy_ok = has_tproxy(cfg);
    let socket_ok = has_socket(cfg);
    let nat_ok = has_nat(cfg);
    if (tcp == "tproxy" || udp == "tproxy") && !tproxy_ok {
        if tcp == "tproxy" { tcp = "redir".into(); }
        if udp == "tproxy" { udp = "null".into(); }
    }
    if tcp == "redir" && !nat_ok { tcp = "null".into(); }
    let need_mangle = tcp == "tproxy" || tcp == "tun" || udp == "tproxy" || udp == "tun";

    let mut o = String::new();
    o.push_str("add table inet netora\ndelete table inet netora\n table inet netora {\n");
    set_block(&mut o, "intranet4", "ipv4_addr", &elems(cfg, false));
    set_block(&mut o, "intranet6", "ipv6_addr", &elems(cfg, true));
    let cn4 = if cfg.proxy.bypass_china_mainland_ip {
        util::extract_geoip_elements(&paths::geoip4_path()).unwrap_or_default()
    } else { String::new() };
    let cn6 = if cfg.proxy.bypass_china_mainland_ip6 {
        util::extract_geoip_elements(&paths::geoip6_path()).unwrap_or_default()
    } else { String::new() };
    set_block(&mut o, "china_ip", "ipv4_addr", &cn4);
    set_block(&mut o, "china_ip6", "ipv6_addr", &cn6);

    if need_mangle {
        // EXTERNAL (PREROUTING)
        o.push_str("\tchain mangle_pre {\n\t\ttype filter hook prerouting priority -150; policy accept;\n");
        guard(&mut o, cfg);
        if tcp == "tproxy" && socket_ok {
            o.push_str(&format!("\t\tmeta l4proto tcp socket transparent 1 {} counter accept\n", mark_set(&cfg.firewall.mark_id)));
        }
        if tcp == "tun" || udp == "tun" { o.push_str(&format!("\t\tiifname \"{}\" counter return\n", cfg.network.tun_device)); }
        if tcp == "tproxy" || udp == "tproxy" {
            o.push_str(&format!("\t\tiifname \"lo\" {} counter return\n", mark_match(&cfg.firewall.mark_id, true)));
        }
        o.push_str("\t\ttcp dport 53 counter return\n\t\tudp dport 53 counter return\n");
        intranet_return(&mut o, cfg);
        for proto in ["tcp", "udp"] {
            let m = if proto == "tcp" { tcp.as_str() } else { udp.as_str() };
            match m {
                "tproxy" => {
                    o.push_str(&format!("\t\tmeta nfproto ipv4 meta l4proto {} tproxy ip to :{} {} counter accept\n", proto, cfg.ports.tproxy, mark_set(&cfg.firewall.mark_id)));
                    if cfg.proxy.ipv6 {
                        o.push_str(&format!("\t\tmeta nfproto ipv6 meta l4proto {} tproxy ip6 to :{} {} counter accept\n", proto, cfg.ports.tproxy, mark_set(&cfg.firewall.mark_id)));
                    }
                }
                "tun" => o.push_str(&format!("\t\tmeta l4proto {} {} counter\n", proto, mark_set(&cfg.firewall.tun_mark_id))),
                _ => {}
            }
        }
        o.push_str("\t}\n");
        // LOCAL (OUTPUT)
        o.push_str("\tchain mangle_out {\n\t\ttype route hook output priority -150; policy accept;\n");
        guard(&mut o, cfg);
        o.push_str(&format!("\t\tmeta skuid {} meta skgid {} counter return\n", uid, gid));
        for ign in &cfg.proxy.ignore_out_list { o.push_str(&format!("\t\toifname \"{}\" counter return\n", ifname(ign))); }
        o.push_str("\t\ttcp dport 53 counter return\n\t\tudp dport 53 counter return\n");
        intranet_return(&mut o, cfg);
        uid_policy(&mut o, cfg, &["tcp", "udp"], "mangle", &tcp, &udp);
        o.push_str("\t}\n");
    }

    if nat_ok {
        // NAT PREROUTING
        o.push_str("\tchain nat_pre {\n\t\ttype nat hook prerouting priority -100; policy accept;\n");
        guard(&mut o, cfg);
        if cfg.network.fake_ip_ping_hijack && !cfg.network.fake_ip_range_v4.is_empty() {
            o.push_str(&format!("\t\tmeta nfproto ipv4 icmp type echo-request ip daddr {} counter redirect\n", cfg.network.fake_ip_range_v4));
        }
        intranet_return(&mut o, cfg);
        dns_redirect(&mut o, cfg);
        if tcp == "redir" {
            o.push_str(&format!("\t\tiifname \"lo\" meta l4proto tcp counter redirect to :{}\n", cfg.ports.redir));
            for ap in &cfg.proxy.ap_list {
                o.push_str(&format!("\t\tiifname \"{}\" meta l4proto tcp counter redirect to :{}\n", ifname(ap), cfg.ports.redir));
            }
        }
        o.push_str("\t}\n");
        // NAT OUTPUT
        o.push_str("\tchain nat_out {\n\t\ttype nat hook output priority -100; policy accept;\n");
        guard(&mut o, cfg);
        o.push_str(&format!("\t\tmeta skuid {} meta skgid {} udp dport 53 counter return\n", uid, gid));
        o.push_str(&format!("\t\tmeta skuid {} meta skgid {} tcp dport 53 counter return\n", uid, gid));
        if cfg.network.fake_ip_ping_hijack && !cfg.network.fake_ip_range_v4.is_empty() {
            o.push_str(&format!("\t\tmeta nfproto ipv4 icmp type echo-request ip daddr {} counter redirect\n", cfg.network.fake_ip_range_v4));
        }
        intranet_return(&mut o, cfg);
        dns_redirect(&mut o, cfg);
        if tcp == "redir" {
            uid_policy(&mut o, cfg, &["tcp"], "redir", &tcp, &udp);
        }
        o.push_str("\t}\n");
    }

    // filter_out：防止核心自己连 tproxy 端口
    if tcp == "tproxy" || udp == "tproxy" {
        o.push_str("\tchain filter_out {\n\t\ttype filter hook output priority 0; policy accept;\n");
        guard(&mut o, cfg);
        for (lo, fam) in [("127.0.0.1", "ip"), ("::1", "ip6")] {
            for proto in ["tcp", "udp"] {
                let daddr = if fam == "ip" { format!("ip daddr {}", lo) } else { format!("ip6 daddr {}", lo) };
                o.push_str(&format!("\t\t{} {} dport {} meta skuid {} meta skgid {} counter reject\n",
                    daddr, proto, cfg.ports.tproxy, uid, gid));
            }
        }
        o.push_str("\t}\n");
    }
    o.push_str("}\n");
    o
}

pub fn apply(cfg: &Config, uid: u32, gid: u32) -> anyhow::Result<()> {
    let Some(nft) = nft_bin(cfg) else { anyhow::bail!("nft 二进制不可用"); };
    let rules = render(cfg, uid, gid);
    let f = paths::nft_rules_path();
    std::fs::write(&f, &rules)?;
    // 分级降级：完整 → 去 nat（本实现已在 render 里按 nat_ok 裁掉），失败即报错
    let output = std::process::Command::new(&nft).arg("-f").arg(&f)
        .stdin(std::process::Stdio::null()).output()?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("nft 规则下发失败: {}", err.trim());
    }
    util::log(util::Level::Info, "nftables 规则已下发（含大陆 IP 绕过）");
    Ok(())
}

pub fn disable(cfg: &Config) {
    let Some(nft) = nft_bin(cfg) else { return; };
    for fam in ["inet", "ip", "ip6"] {
        let _ = std::process::Command::new(&nft).args(["delete", "table", fam, "netora"])
            .stdin(std::process::Stdio::null()).output();
        let _ = std::process::Command::new(&nft).args(["delete", "table", fam, "netora_probe"])
            .stdin(std::process::Stdio::null()).output();
    }
    let _ = std::fs::remove_file(paths::nft_rules_path());
}
