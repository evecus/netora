//! 透明代理防火墙：nftables / iptables 双后端，含能力探测、幂等清理、大陆 IP 绕过。
pub mod nft;
pub mod iptables;

use crate::config::Config;
use crate::util;

pub fn resolve_backend(cfg: &Config) -> String {
    let t = cfg.firewall.r#type.to_ascii_lowercase();
    match t.as_str() {
        "nftables" | "nft" => {
            if nft::resolve_nft(&cfg.firewall.nft_path).is_some() && nft::has_inet(cfg) {
                "nftables".into()
            } else {
                util::log(util::Level::Warn, "nftables 不可用（缺 nft 或内核不支持 inet），回退 iptables");
                "iptables".into()
            }
        }
        "auto" => {
            if nft::resolve_nft(&cfg.firewall.nft_path).is_some() && nft::has_inet(cfg) {
                "nftables".into()
            } else {
                "iptables".into()
            }
        }
        _ => "iptables".into(),
    }
}

/// 下发规则。调用前核心必须已启动（probe_owner_gid 用）。
pub fn enable(cfg: &Config, backend: &str) -> anyhow::Result<()> {
    let (uid, gid) = crate::core::probe_owner_gid(cfg)?;
    // 两种后端都先清理，避免切换 firewall.type 后残留
    nft::disable(cfg);
    iptables::cleanup_all(cfg);

    match backend {
        "nftables" => nft::apply(cfg, uid, gid),
        _ => iptables::apply(cfg, uid, gid),
    }
}

pub fn disable(cfg: &Config) {
    nft::disable(cfg);
    iptables::cleanup_all(cfg);
    util::sysctl_restore(&crate::paths::sysctl_state());
    // fake-ip6 dummy / 路由清理放在各后端
    iptables::destroy_routes(cfg);
    let dev = &cfg.network.dummy_device;
    let _ = std::process::Command::new("ip").args(["link", "del", dev]).stdin(std::process::Stdio::null()).output();
}
