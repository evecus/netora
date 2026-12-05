//! 通用工具：日志、命令执行、能力探测、geoip elements 提取、sysctl 状态。
use std::path::Path;
use std::process::{Command, Stdio};

#[derive(Clone, Copy, PartialEq)]
pub enum Level { Info, Warn, Error }

pub fn log(level: Level, msg: &str) {
    let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S");
    let tag = match level {
        Level::Info => "Info", Level::Warn => "Warn", Level::Error => "Error",
    };
    eprintln!("[{}] [{}]: {}", now, tag, msg);
}

/// 执行外部命令，返回 (stdout, stderr, 成功)。所有输出捕获，不继承终端。
pub fn run(cmd: &str, args: &[&str]) -> (String, String, bool) {
    match Command::new(cmd).args(args).stdin(Stdio::null()).output() {
        Ok(o) => (
            String::from_utf8_lossy(&o.stdout).to_string(),
            String::from_utf8_lossy(&o.stderr).to_string(),
            o.status.success(),
        ),
        Err(e) => (String::new(), e.to_string(), false),
    }
}

/// 类似 exec.LookPath：绝对路径需存在且有执行位；名字则在 PATH 中查找。
pub fn which_exists(name: &str) -> bool {
    #[cfg(unix)]
    fn executable(p: &Path) -> bool {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p)
            .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    fn executable(p: &Path) -> bool { p.is_file() }

    if name.contains('/') { return executable(Path::new(name)); }
    std::env::split_paths(&std::env::var("PATH").unwrap_or_default())
        .any(|d| executable(&d.join(name)))
}

/// 从 geoip_cn.nft 的 `elements = { ... }` 中提取元素，逐行 trim 后以 ", " 拼接。
/// 对齐 nexa netmanager::extract_geoip_elements（捕获以换行开头，直接拼会产生 nft 语法错误）。
pub fn extract_geoip_elements(path: &Path) -> anyhow::Result<String> {
    let data = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("读取 geoip 文件 {} 失败: {}", path.display(), e))?;
    let key = "elements";
    let mut idx = 0usize;
    while let Some(pos) = data[idx..].find(key) {
        let after = idx + pos + key.len();
        if let Some(brace) = data[after..].find('{') {
            let inner_start = after + brace + 1;
            if let Some(end) = data[inner_start..].find('}') {
                let inner = &data[inner_start..inner_start + end];
                // 每行形如 "1.0.1.0/24,"（自带尾逗号），先去掉再统一 join，避免 ",, " 破坏 nft 语法
                let entries: Vec<&str> = inner.lines()
                    .map(str::trim)
                    .map(|l| l.trim_end_matches(',').trim())
                    .filter(|l| !l.is_empty())
                    .collect();
                if entries.is_empty() { anyhow::bail!("geoip 文件 {} elements 块为空", path.display()); }
                return Ok(entries.join(", "));
            } else {
                anyhow::bail!("geoip 文件 {} 的 elements 块未闭合", path.display());
            }
        }
        idx = after;
    }
    anyhow::bail!("geoip 文件 {} 未找到 elements 块", path.display())
}

/// sysctl 原值保存/恢复：只在真正修改过的 key 上落盘，disable 时回滚。
pub fn sysctl_save(key: &str, state: &Path, enabled: bool) {
    if !enabled { return; }
    let Ok(val) = std::fs::read_to_string(key) else { return; };
    let val = val.trim();
    if val.is_empty() { return; }
    if let Ok(existing) = std::fs::read_to_string(state) {
        if existing.lines().any(|l| l.starts_with(&format!("{}=", key))) { return; }
    }
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(state) {
        let _ = writeln!(f, "{}={}", key, val);
    }
}

pub fn sysctl_set(key: &str, val: &str, state: &Path, enabled: bool) {
    sysctl_save(key, state, enabled);
    let _ = std::fs::write(key, val);
}

pub fn sysctl_restore(state: &Path) {
    let Ok(data) = std::fs::read_to_string(state) else { return; };
    for line in data.lines() {
        if let Some((k, v)) = line.split_once('=') {
            if !k.is_empty() && !v.is_empty() { let _ = std::fs::write(k, v); }
        }
    }
    let _ = std::fs::remove_file(state);
}

/// 解析 "user:group"，返回 (user, group)
pub fn parse_user_group(s: &str) -> anyhow::Result<(&str, &str)> {
    s.split_once(':').ok_or_else(|| anyhow::anyhow!("run_user_group 格式应为 user:group: {}", s))
}
