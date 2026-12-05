//! 全局路径常量。模块 id / 数据目录统一为 netora。
use std::path::PathBuf;

pub const HOME_DIR: &str = "/data/adb/netora";

pub fn home() -> PathBuf { PathBuf::from(HOME_DIR) }
pub fn config_path() -> PathBuf { home().join("netora.yaml") }
pub fn bin_dir() -> PathBuf { home().join("bin") }
pub fn profiles_dir() -> PathBuf { home().join("profiles") }
pub fn run_dir() -> PathBuf { home().join("run") }
pub fn firewall_dir() -> PathBuf { home().join("firewall") }
pub fn geoip4_path() -> PathBuf { firewall_dir().join("geoip_cn.nft") }
pub fn geoip6_path() -> PathBuf { firewall_dir().join("geoip6_cn.nft") }
pub fn log_dir() -> PathBuf { home().join("log") }
pub fn core_log() -> PathBuf { log_dir().join("core.log") }
pub fn state_path() -> PathBuf { run_dir().join("state.json") }
pub fn pid_path() -> PathBuf { run_dir().join("netora.pid") }
pub fn sysctl_state() -> PathBuf { run_dir().join(".sysctl.state") }
pub fn nft_rules_path() -> PathBuf { run_dir().join("netora.nft") }
pub fn nft_probe_path() -> PathBuf { run_dir().join("netora_probe.nft") }

/// 运行配置副本：按 profile 后缀落到 run/config.<ext>
pub fn run_config(ext: &str) -> PathBuf {
    if ext.is_empty() { run_dir().join("config") } else { run_dir().join(format!("config.{}", ext)) }
}

pub fn ensure_dirs() -> anyhow::Result<()> {
    for d in [home(), bin_dir(), profiles_dir(), run_dir(), firewall_dir(), log_dir()] {
        std::fs::create_dir_all(&d)
            .map_err(|e| anyhow::anyhow!("创建目录 {} 失败: {}", d.display(), e))?;
    }
    Ok(())
}
