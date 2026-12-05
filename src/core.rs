//! 代理核心进程管理：profile 复制 → 参数解析 → 降权 detached spawn → pid/status/stop。
//! 不假设核心类型，全部由配置驱动。CLI 短命，核心必须脱离 CLI 独立存活。
use crate::{config::Config, paths, util};
use std::path::Path;
use std::process::{Command, Stdio};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct State {
    pub running: bool,
    pub pid: Option<u32>,
    pub profile: String,
    pub run_binary: String,
    pub firewall_backend: String,
    pub started_at: String,
}

impl State {
    pub fn empty() -> Self {
        Self {
            running: false, pid: None, profile: String::new(), run_binary: String::new(),
            firewall_backend: String::new(), started_at: String::new(),
        }
    }
    pub fn load() -> Self {
        std::fs::read_to_string(paths::state_path())
            .ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_else(Self::empty)
    }
    pub fn save(&self) {
        if let Ok(s) = serde_json::to_string_pretty(self) {
            let tmp = paths::run_dir().join("state.json.tmp");
            if std::fs::write(&tmp, s).is_ok() {
                let _ = std::fs::rename(&tmp, paths::state_path());
            }
        }
    }
}

fn read_pid() -> Option<u32> {
    std::fs::read_to_string(paths::pid_path()).ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
}

fn process_alive(pid: u32) -> bool {
    #[cfg(unix)] { unsafe { libc::kill(pid as i32, 0) == 0 } }
    #[cfg(not(unix))] { let _ = pid; false }
}

fn resolve_uid_gid(user_group: &str) -> anyhow::Result<(u32, u32)> {
    let (user, group) = util::parse_user_group(user_group)?;
    let uid = resolve_id(user, true)?;
    let gid = resolve_id(group, false)?;
    Ok((uid, gid))
}

fn resolve_id(name: &str, is_user: bool) -> anyhow::Result<u32> {
    if let Ok(n) = name.parse::<u32>() { return Ok(n); }
    // 通过 /etc/passwd /etc/group 或 Android 的 id 命令
    let (out, _, ok) = if is_user {
        util::run("id", &["-u", name])
    } else {
        util::run("id", &["-g", name])
    };
    if ok {
        if let Ok(n) = out.trim().parse::<u32>() { return Ok(n); }
    }
    // Android 常见名字兜底：root=0, net_admin=3005, system=1000, shell=2000
    match name {
        "root" => Ok(0),
        "system" => Ok(1000),
        "shell" => Ok(2000),
        "net_admin" if !is_user => Ok(3005),
        "inet" if !is_user => Ok(3003),
        "net_raw" if !is_user => Ok(3004),
        _ => anyhow::bail!("无法解析 {} '{}'，请用数字 UID/GID", if is_user { "用户" } else { "组" }, name),
    }
}

/// 清掉上次非正常退出残留的核心进程（pid 文件存在但进程所属不是我们启动的）。
fn kill_stale() {
    if let Some(pid) = read_pid() {
        if process_alive(pid) { let _ = unsafe { libc::kill(pid as i32, libc::SIGTERM) }; }
    }
    let _ = std::fs::remove_file(paths::pid_path());
}

/// 按 profile 后缀复制 profiles/<profile> → run/config.<ext>，先清旧残留。
fn prepare_profile(cfg: &Config) -> anyhow::Result<std::path::PathBuf> {
    let src = paths::profiles_dir().join(&cfg.core.profile);
    if !src.is_file() { anyhow::bail!("profile 不存在: {}", src.display()); }
    let ext = Path::new(&cfg.core.profile).extension().and_then(|s| s.to_str()).unwrap_or("");
    let dst = paths::run_config(ext);
    // 清理 run 目录下 config / config.* 旧残留（json→yaml 切换场景）
    if let Ok(entries) = std::fs::read_dir(paths::run_dir()) {
        for e in entries.flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            if n == "config" || n.starts_with("config.") {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    std::fs::copy(&src, &dst)
        .map_err(|e| anyhow::anyhow!("复制 profile 失败: {}", e))?;
    util::log(util::Level::Info, &format!("profile 已复制: {} → {}", cfg.core.profile, dst.display()));
    Ok(dst)
}

/// 启动核心。返回核心 pid。
pub fn start(cfg: &Config) -> anyhow::Result<u32> {
    crate::config::validate(cfg)?;
    kill_stale();

    let _run_cfg = prepare_profile(cfg)?;
    if cfg.core.start_delay > 0 {
        std::thread::sleep(std::time::Duration::from_secs(cfg.core.start_delay));
    }

    let args = shell_words::split(&cfg.core.run_args)
        .map_err(|e| anyhow::anyhow!("run_args 解析失败: {}", e))?;
    let (uid, gid) = resolve_uid_gid(&cfg.core.run_user_group)?;
    let work_dir = if cfg.core.run_dir.is_empty() { paths::run_dir() } else { Path::new(&cfg.core.run_dir).to_path_buf() };
    let core_log = paths::core_log();

    let mut cmd = Command::new(&cfg.core.run_binary);
    cmd.args(&args)
        .current_dir(work_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::from(std::fs::OpenOptions::new().create(true).append(true).open(&core_log)?))
        .stderr(Stdio::from(std::fs::OpenOptions::new().create(true).append(true).open(&core_log)?));

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(move || {
                // 脱离 CLI 进程组，CLI 退出后核心继续存活。
                if libc::setsid() < 0 { return Err(std::io::Error::last_os_error()); }
                // 主 GID 设为防回环组，附加组保留 root 组保持权限
                let root_gid: libc::gid_t = 0;
                libc::setgroups(1, &root_gid as *const libc::gid_t);
                libc::setgid(gid as libc::gid_t);
                libc::setuid(uid as libc::uid_t);
                Ok(())
            });
        }
    }

    let child = cmd.spawn().map_err(|e| anyhow::anyhow!("启动核心失败: {}", e))?;
    let pid = child.id();
    std::fs::write(paths::pid_path(), pid.to_string())?;

    let mut st = State::load();
    st.running = true;
    st.pid = Some(pid);
    st.profile = cfg.core.profile.clone();
    st.run_binary = cfg.core.run_binary.clone();
    st.started_at = chrono::Local::now().to_rfc3339();
    st.save();

    util::log(util::Level::Info, &format!("核心已启动 (PID: {}, uid={}, gid={})", pid, uid, gid));
    Ok(pid)
}

/// 停止核心。SIGTERM → 等 3s → SIGKILL。
pub fn stop() {
    if let Some(pid) = read_pid() {
        if process_alive(pid) {
            let _ = unsafe { libc::kill(pid as i32, libc::SIGTERM) };
            std::thread::sleep(std::time::Duration::from_secs(1));
            if process_alive(pid) {
                std::thread::sleep(std::time::Duration::from_secs(2));
                if process_alive(pid) { let _ = unsafe { libc::kill(pid as i32, libc::SIGKILL) }; }
            }
            util::log(util::Level::Info, &format!("核心已停止 (PID: {})", pid));
        }
    }
    let _ = std::fs::remove_file(paths::pid_path());
    let mut st = State::load();
    st.running = false;
    st.pid = None;
    st.save();
}

pub fn status() -> State {
    let mut st = State::load();
    if let Some(pid) = read_pid() {
        st.running = process_alive(pid);
        if !st.running { st.pid = None; }
    } else {
        st.running = false;
        st.pid = None;
    }
    st
}

/// 从 /proc/<pid> 读实际 uid/gid，供防火墙规则做防回环匹配。
pub fn probe_owner_gid(cfg: &Config) -> anyhow::Result<(u32, u32)> {
    let pid = read_pid().ok_or_else(|| anyhow::anyhow!("核心未运行，无法确定 uid/gid"))?;
    let status = std::fs::read_to_string(format!("/proc/{}/status", pid))?;
    let mut uid = None; let mut gid = None;
    for line in status.lines() {
        if line.starts_with("Uid:") { uid = line.split_whitespace().nth(1).and_then(|s| s.parse().ok()); }
        if line.starts_with("Gid:") { gid = line.split_whitespace().nth(1).and_then(|s| s.parse().ok()); }
    }
    match (uid, gid) {
        (Some(u), Some(g)) => Ok((u, g)),
        _ => resolve_uid_gid(&cfg.core.run_user_group),
    }
}
