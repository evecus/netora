//! netora: 透明代理控制层。CLI 短命，核心常驻。
mod config;
mod core;
mod firewall;
mod paths;
mod util;

use config::Config;
use std::io::Read;

fn load_config() -> anyhow::Result<Config> {
    let p = paths::config_path();
    if !p.exists() {
        // 首次运行：写默认配置
        let cfg = Config::default();
        let yaml = serde_yaml::to_string(&cfg)?;
        std::fs::write(&p, yaml)?;
        util::log(util::Level::Info, &format!("已生成默认配置: {}", p.display()));
        return Ok(cfg);
    }
    let s = std::fs::read_to_string(&p)?;
    serde_yaml::from_str(&s).map_err(|e| anyhow::anyhow!("解析配置失败 {}: {}", p.display(), e))
}

fn cmd_start() -> anyhow::Result<()> {
    let cfg = load_config()?;
    let pid = core::start(&cfg)?;
    let backend = firewall::resolve_backend(&cfg);
    if let Err(e) = firewall::enable(&cfg, &backend) {
        util::log(util::Level::Error, &format!("规则下发失败，回滚核心: {}", e));
        core::stop();
        anyhow::bail!("规则下发失败: {}", e);
    }
    let mut st = core::status();
    st.firewall_backend = backend;
    st.save();
    util::log(util::Level::Info, &format!("启动完成 (PID: {})", pid));
    Ok(())
}

fn cmd_stop() {
    let cfg = load_config().unwrap_or_default();
    firewall::disable(&cfg);
    core::stop();
    util::log(util::Level::Info, "已停止");
}

fn cmd_renew() -> anyhow::Result<()> {
    let cfg = load_config()?;
    if !core::status().running { anyhow::bail!("核心未运行，无需 renew"); }
    let backend = firewall::resolve_backend(&cfg);
    firewall::enable(&cfg, &backend)
}

fn cmd_status() -> anyhow::Result<()> {
    let st = core::status();
    println!("{}", serde_json::to_string_pretty(&st)?);
    Ok(())
}

/// 从 stdin 读 base64 编码的内容（避免命令行长度/引号限制）
fn read_stdin_b64() -> anyhow::Result<String> {
    let mut s = String::new();
    std::io::stdin().read_to_string(&mut s)?;
    Ok(s.trim().to_string())
}

fn b64_decode(s: &str) -> anyhow::Result<Vec<u8>> {
    // 简易 base64 解码，避免引入额外依赖
    const T: &[u8; 256] = &{
        let mut t = [0u8; 256];
        let mut i = 0;
        while i < 256 { t[i] = 0xff; i += 1; }
        let alpha = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut j = 0;
        while j < 64 { t[alpha[j] as usize] = j as u8; j += 1; }
        t[b'=' as usize] = 0;
        t
    };
    let bytes: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 3 < bytes.len() {
        let a = T[bytes[i] as usize]; let b = T[bytes[i+1] as usize];
        let c = T[bytes[i+2] as usize]; let d = T[bytes[i+3] as usize];
        if a == 0xff || b == 0xff || c == 0xff || d == 0xff { anyhow::bail!("非法 base64 字符"); }
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
        out.push((c << 6) | d);
        i += 4;
    }
    // 处理尾部填充
    if i < bytes.len() {
        let rem = bytes.len() - i;
        if rem == 4 {
            let a = T[bytes[i] as usize]; let b = T[bytes[i+1] as usize];
            let c = T[bytes[i+2] as usize]; let d = T[bytes[i+3] as usize];
            if a == 0xff || b == 0xff { anyhow::bail!("非法 base64"); }
            if c != 0xff { out.push((a << 2) | (b >> 4)); }
            if d != 0xff && c != 0xff { out.push((b << 4) | (c >> 2)); }
        }
    }
    // 去掉 '=' 填充产生的多余字节
    let pad = s.bytes().rev().take_while(|b| *b == b'=').count();
    if pad > 0 && out.len() >= pad { out.truncate(out.len() - pad); }
    Ok(out)
}

fn cmd_config(args: &[String]) -> anyhow::Result<()> {
    match args.first().map(|s| s.as_str()) {
        Some("get") => {
            let s = std::fs::read_to_string(paths::config_path())?;
            println!("{}", s);
        }
        Some("json") => {
            // WebUI 用：输出 JSON 格式的配置
            let cfg = load_config()?;
            println!("{}", serde_json::to_string(&cfg)?);
        }
        Some("set") => {
            // stdin 为 base64 编码的 YAML
            let b64 = read_stdin_b64()?;
            let data = b64_decode(&b64)?;
            let text = String::from_utf8(data).map_err(|e| anyhow::anyhow!("配置非 UTF-8: {}", e))?;
            // 兼容 YAML 与 JSON（WebUI 传 JSON），统一落盘为 YAML
            let cfg: Config = serde_yaml::from_str(&text)
                .or_else(|_| serde_json::from_str::<Config>(&text))
                .map_err(|e| anyhow::anyhow!("配置解析失败: {}", e))?;
            validate_or_skip(&cfg)?;
            let yaml = serde_yaml::to_string(&cfg)?;
            let tmp = paths::home().join("netora.yaml.tmp");
            std::fs::write(&tmp, &yaml)?;
            std::fs::rename(&tmp, paths::config_path())?;
            util::log(util::Level::Info, "配置已保存");
        }
        Some("validate") => {
            let cfg = load_config()?;
            config::validate(&cfg)?;
            println!("ok");
        }
        _ => anyhow::bail!("用法: netora config get|set|validate"),
    }
    Ok(())
}

/// WebUI 保存配置时只做语法校验：允许核心尚未配置（run_binary 为空）的中间态。
/// 完整的语义校验（二进制存在、profile 存在等）在 `config validate` / `start` 时 fail-fast。
fn validate_or_skip(cfg: &Config) -> anyhow::Result<()> {
    if !cfg.core.run_args.trim().is_empty() {
        shell_words::split(&cfg.core.run_args).map_err(|e| anyhow::anyhow!("run_args 解析失败: {}", e))?;
    }
    if !cfg.core.check_args.trim().is_empty() {
        shell_words::split(&cfg.core.check_args).map_err(|e| anyhow::anyhow!("check_args 解析失败: {}", e))?;
    }
    Ok(())
}

fn cmd_profile(args: &[String]) -> anyhow::Result<()> {
    let dir = paths::profiles_dir();
    match args.first().map(|s| s.as_str()) {
        Some("list") => {
            let mut v: Vec<String> = vec![];
            if let Ok(entries) = std::fs::read_dir(&dir) {
                for e in entries.flatten() {
                    if e.path().is_file() { v.push(e.file_name().to_string_lossy().to_string()); }
                }
            }
            v.sort();
            println!("{}", serde_json::to_string(&v)?);
        }
        Some("put") => {
            // netora profile put <name>  ; stdin = base64 内容
            let name = args.get(1).ok_or_else(|| anyhow::anyhow!("缺少 profile 名称"))?;
            if name.contains('/') || name == ".." { anyhow::bail!("非法 profile 名称"); }
            let b64 = read_stdin_b64()?;
            let data = b64_decode(&b64)?;
            std::fs::write(dir.join(name), data)?;
            util::log(util::Level::Info, &format!("profile 已写入: {}", name));
        }
        Some("get") => {
            let name = args.get(1).ok_or_else(|| anyhow::anyhow!("缺少 profile 名称"))?;
            let data = std::fs::read(dir.join(name))?;
            use std::io::Write;
            std::io::stdout().write_all(&data)?;
        }
        Some("delete") => {
            let name = args.get(1).ok_or_else(|| anyhow::anyhow!("缺少 profile 名称"))?;
            std::fs::remove_file(dir.join(name))?;
            util::log(util::Level::Info, &format!("profile 已删除: {}", name));
        }
        Some("rename") => {
            let from = args.get(1).ok_or_else(|| anyhow::anyhow!("缺少原名称"))?;
            let to = args.get(2).ok_or_else(|| anyhow::anyhow!("缺少新名称"))?;
            if to.contains('/') || to == ".." { anyhow::bail!("非法 profile 名称"); }
            if dir.join(to).exists() { anyhow::bail!("目标 profile 已存在"); }
            std::fs::rename(dir.join(from), dir.join(to))?;
        }
        _ => anyhow::bail!("用法: netora profile list|put|get|delete|rename [name]"),
    }
    Ok(())
}

fn cmd_check() -> anyhow::Result<()> {
    let cfg = load_config()?;
    println!("核心二进制: {} -> {}", cfg.core.run_binary, util::which_exists(&cfg.core.run_binary));
    println!("profile: {} -> {}", cfg.core.profile, paths::profiles_dir().join(&cfg.core.profile).exists());
    println!("nft: {}", firewall::nft::resolve_nft(&cfg.firewall.nft_path).map(|p| p.display().to_string()).unwrap_or_else(|| "不可用".into()));
    println!("iptables: {}", util::which_exists("iptables"));
    println!("ipset: {}", util::which_exists("ipset"));
    println!("大陆 IPv4: {} ({})", cfg.proxy.bypass_china_mainland_ip, paths::geoip4_path().exists());
    println!("大陆 IPv6: {} ({})", cfg.proxy.bypass_china_mainland_ip6, paths::geoip6_path().exists());
    config::validate(&cfg)?;
    println!("配置校验: ok");
    Ok(())
}

fn main() {
    let _ = paths::ensure_dirs();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(|s| s.as_str()) {
        Some("start") => cmd_start(),
        Some("stop") => { cmd_stop(); Ok(()) }
        Some("restart") => { cmd_stop(); cmd_start() }
        Some("renew") => cmd_renew(),
        Some("status") => cmd_status(),
        Some("config") => cmd_config(&args[1..]),
        Some("profile") => cmd_profile(&args[1..]),
        Some("check") => cmd_check(),
        Some("on") => { // 只下发网络规则，不启停核心（对齐 nexa on/off）
            let cfg = load_config();
            match cfg { Ok(c) => { let b = firewall::resolve_backend(&c); firewall::enable(&c, &b) }, Err(e) => Err(e) }
        }
        Some("off") => { let cfg = load_config().unwrap_or_default(); firewall::disable(&cfg); Ok(()) }
        _ => {
            eprintln!("netora - 透明代理控制层 (Magisk/KernelSU)\n\
用法:\n\
  netora start|stop|restart|status|renew|check\n\
  netora config get|set|validate\n\
  netora profile list|put|get|delete|rename [name]\n\
  netora on|off   # 仅下发/清理网络规则");
            Ok(())
        }
    };
    if let Err(e) = result {
        util::log(util::Level::Error, &format!("{}", e));
        std::process::exit(1);
    }
}
