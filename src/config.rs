//! 配置模型：对齐 nexa 的可配置核心 + box4 的透明代理语义。
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub core: CoreSection,
    #[serde(default)]
    pub firewall: FirewallSection,
    #[serde(default)]
    pub proxy: ProxySection,
    #[serde(default)]
    pub ports: PortsSection,
    #[serde(default)]
    pub network: NetworkSection,
    #[serde(default)]
    pub advanced: AdvancedSection,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreSection {
    /// 选中的 profile 文件名（profiles/ 目录下）
    #[serde(default)]
    pub profile: String,
    /// 可执行文件：绝对路径或 PATH 中的名字（不假设核心类型）
    #[serde(default)]
    pub run_binary: String,
    /// 启动参数字符串，用 shell-words 解析（支持引号）
    #[serde(default)]
    pub run_args: String,
    /// 防回环身份：user:group，spawn 时 setgid/setgroups/setuid
    #[serde(default = "default_user_group")]
    pub run_user_group: String,
    /// 核心工作目录，空 = 默认 run 目录
    #[serde(default)]
    pub run_dir: String,
    /// 配置检查命令参数（如 "check -c ..."），空 = 跳过
    #[serde(default)]
    pub check_args: String,
    /// 可执行文件路径候选池；None = 用户从未改（前端用默认值），Some(空) = 用户清空
    #[serde(default)]
    pub binary_list: Option<Vec<String>>,
    #[serde(default)]
    pub args_list: Option<Vec<String>>,
    #[serde(default)]
    pub start_delay: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallSection {
    /// iptables | nftables | auto
    #[serde(default = "default_firewall")]
    pub r#type: String,
    #[serde(default = "default_comment")]
    pub comment: String,
    #[serde(default = "default_mark")]
    pub mark_id: String,
    #[serde(default = "default_table")]
    pub table_id: String,
    #[serde(default = "default_tun_mark")]
    pub tun_mark_id: String,
    #[serde(default = "default_tun_table")]
    pub tun_table_id: String,
    /// nft 可执行文件路径，空 = PATH 查找
    #[serde(default)]
    pub nft_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxySection {
    #[serde(default = "default_tcp")]
    pub tcp_method: String,
    #[serde(default = "default_udp")]
    pub udp_method: String,
    /// blacklist | whitelist | core
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default)]
    pub packages: Vec<String>,
    #[serde(default)]
    pub gids: Vec<u32>,
    #[serde(default)]
    pub ipv6: bool,
    /// 绕过中国大陆 IPv4 / IPv6（nexa 语义）
    #[serde(default)]
    pub bypass_china_mainland_ip: bool,
    #[serde(default)]
    pub bypass_china_mainland_ip6: bool,
    #[serde(default)]
    pub ap_list: Vec<String>,
    #[serde(default)]
    pub ignore_out_list: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortsSection {
    #[serde(default = "default_redir")]
    pub redir: u16,
    #[serde(default = "default_tproxy")]
    pub tproxy: u16,
    #[serde(default = "default_dns")]
    pub dns: u16,
}
impl Default for PortsSection {
    fn default() -> Self { Self { redir: default_redir(), tproxy: default_tproxy(), dns: default_dns() } }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkSection {
    #[serde(default = "default_fake4")]
    pub fake_ip_range_v4: String,
    #[serde(default = "default_fake6")]
    pub fake_ip_range_v6: String,
    #[serde(default = "default_true")]
    pub fake_ip_ping_hijack: bool,
    #[serde(default)]
    pub dns_hijack_v6: bool,
    #[serde(default)]
    pub intranet4: Vec<String>,
    #[serde(default)]
    pub intranet6: Vec<String>,
    #[serde(default = "default_tun_device")]
    pub tun_device: String,
    #[serde(default = "default_dummy")]
    pub dummy_device: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdvancedSection {
    #[serde(default)]
    pub restore_sysctl: bool,
    #[serde(default)]
    pub manage_ipv6_sysctl: bool,
    #[serde(default = "default_tun_timeout")]
    pub tun_timeout: u64,
    #[serde(default = "default_one")]
    pub tun_interval: u64,
    #[serde(default)]
    pub run_log: bool,
    #[serde(default)]
    pub log_level: String,
}
impl Default for AdvancedSection {
    fn default() -> Self {
        Self { restore_sysctl: true, manage_ipv6_sysctl: false, tun_timeout: default_tun_timeout(),
               tun_interval: default_one(), run_log: true, log_level: "info".into() }
    }
}

impl Default for CoreSection { fn default() -> Self { Config::default().core } }
impl Default for FirewallSection { fn default() -> Self { Config::default().firewall } }
impl Default for ProxySection { fn default() -> Self { Config::default().proxy } }
impl Default for NetworkSection { fn default() -> Self { Config::default().network } }

fn default_user_group() -> String { "root:net_admin".into() }
fn default_firewall() -> String { "iptables".into() }
fn default_comment() -> String { "netora".into() }
fn default_mark() -> String { "16777216/16777216".into() }
fn default_table() -> String { "2024".into() }
fn default_tun_mark() -> String { "33554432/33554432".into() }
fn default_tun_table() -> String { "2025".into() }
fn default_tcp() -> String { "tproxy".into() }
fn default_udp() -> String { "tproxy".into() }
fn default_mode() -> String { "blacklist".into() }
fn default_redir() -> u16 { 7891 }
fn default_tproxy() -> u16 { 7892 }
fn default_dns() -> u16 { 1053 }
fn default_fake4() -> String { "198.18.0.0/15".into() }
fn default_fake6() -> String { "fc00::/18".into() }
fn default_true() -> bool { true }
fn default_tun_device() -> String { "tun0".into() }
fn default_dummy() -> String { "netora-dummy".into() }
fn default_tun_timeout() -> u64 { 30 }
fn default_one() -> u64 { 1 }

impl Default for Config {
    fn default() -> Self {
        Self {
            core: CoreSection {
                profile: String::new(), run_binary: String::new(), run_args: String::new(),
                run_user_group: default_user_group(), run_dir: String::new(), check_args: String::new(),
                binary_list: None, args_list: None, start_delay: 0,
            },
            firewall: FirewallSection {
                r#type: default_firewall(), comment: default_comment(), mark_id: default_mark(),
                table_id: default_table(), tun_mark_id: default_tun_mark(), tun_table_id: default_tun_table(),
                nft_path: String::new(),
            },
            proxy: ProxySection {
                tcp_method: default_tcp(), udp_method: default_udp(), mode: default_mode(),
                packages: vec![], gids: vec![], ipv6: true,
                bypass_china_mainland_ip: false, bypass_china_mainland_ip6: false,
                ap_list: vec!["wlan+".into(), "ap+".into(), "rndis+".into(), "ncm+".into(), "eth+".into()],
                ignore_out_list: vec![],
            },
            ports: PortsSection { redir: default_redir(), tproxy: default_tproxy(), dns: default_dns() },
            network: NetworkSection {
                fake_ip_range_v4: default_fake4(), fake_ip_range_v6: default_fake6(),
                fake_ip_ping_hijack: true, dns_hijack_v6: false,
                intranet4: vec![
                    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
                    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
                    "192.168.0.0/16", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4",
                    "240.0.0.0/4", "255.255.255.255/32",
                ].into_iter().map(str::to_string).collect(),
                intranet6: vec![
                    "::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "100::/64",
                    "2001::/32", "2001:10::/28", "2001:20::/28", "2001:db8::/32", "2002::/16",
                    "fe80::/10", "ff00::/8",
                ].into_iter().map(str::to_string).collect(),
                tun_device: default_tun_device(), dummy_device: default_dummy(),
            },
            advanced: AdvancedSection {
                restore_sysctl: true, manage_ipv6_sysctl: false,
                tun_timeout: default_tun_timeout(), tun_interval: default_one(),
                run_log: true, log_level: "info".into(),
            },
        }
    }
}

/// fail-fast 校验：配置错误直接返回，不静默降级。
pub fn validate(cfg: &Config) -> anyhow::Result<()> {
    let c = &cfg.core;
    if c.run_binary.trim().is_empty() { anyhow::bail!("core.run_binary 不能为空"); }
    if !crate::util::which_exists(&c.run_binary) {
        anyhow::bail!("core.run_binary 不存在或无执行权限: {}", c.run_binary);
    }
    if c.profile.trim().is_empty() { anyhow::bail!("core.profile 不能为空"); }
    let profile_path = crate::paths::profiles_dir().join(&c.profile);
    if !profile_path.is_file() { anyhow::bail!("profile 不存在: {}", profile_path.display()); }
    if !c.run_dir.is_empty() && !Path::new(&c.run_dir).is_absolute() {
        anyhow::bail!("core.run_dir 必须为绝对路径: {}", c.run_dir);
    }
    if !c.check_args.is_empty() {
        shell_words::split(&c.check_args).map_err(|e| anyhow::anyhow!("core.check_args 解析失败: {}", e))?;
    }
    shell_words::split(&c.run_args).map_err(|e| anyhow::anyhow!("core.run_args 解析失败: {}", e))?;
    // run_args 中引用的 config.<ext> 必须会被 profile 复制产生
    let ext = Path::new(&c.profile).extension().and_then(|s| s.to_str()).unwrap_or("");
    let run_cfg = crate::paths::run_config(ext);
    if !cfg.proxy.packages.iter().all(|s| s.contains(':')) {
        anyhow::bail!("proxy.packages 格式必须为 userId:package.name");
    }
    match cfg.firewall.r#type.as_str() {
        "iptables" | "nftables" | "auto" => {}
        other => anyhow::bail!("firewall.type 非法: {} (iptables|nftables|auto)", other),
    }
    for m in [&cfg.proxy.tcp_method, &cfg.proxy.udp_method] {
        match m.as_str() {
            "tproxy" | "tun" | "redir" | "redirect" | "null" | "none" => {}
            other => anyhow::bail!("proxy 方法非法: {} (tproxy|tun|redir|null)", other),
        }
    }
    match cfg.proxy.mode.as_str() {
        "blacklist" | "whitelist" | "core" => {}
        other => anyhow::bail!("proxy.mode 非法: {} (blacklist|whitelist|core)", other),
    }
    let _ = run_cfg; // 由 core::start 在复制后实际使用
    Ok(())
}
