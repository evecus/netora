//! 系统标识符收集，对齐 Go 版 internal/identifiers（原 include.uc 的 get_users/get_groups/get_cgroups）。

use serde::Serialize;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Default)]
pub struct Identifiers {
    pub users: Vec<String>,
    pub groups: Vec<String>,
    pub cgroups: Vec<String>,
    /// "android"、"openwrt" 或 "linux"
    pub os_type: String,
    /// Android 已安装应用（包名 → UID），其他系统为空。
    #[serde(default)]
    pub packages: Vec<Package>,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq, Eq)]
pub struct Package {
    pub name: String,
    pub uid: u32,
}

/// Android 包列表文件，每行：`包名 UID debuggable seinfo 数据目录 附加GID`。
const PACKAGES_LIST: &str = "/data/system/packages.list";

/// 解析 packages.list 内容（按包名排序）。
pub fn parse_packages(data: &str) -> Vec<Package> {
    let mut out: Vec<Package> = data
        .lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let name = f.next()?;
            let uid = f.next()?.parse::<u32>().ok()?;
            Some(Package { name: name.to_string(), uid })
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// 读取已安装应用；仅 Android 且文件可读时有内容。
pub fn get_packages() -> Vec<Package> {
    if !is_android() {
        return Vec::new();
    }
    fs::read_to_string(PACKAGES_LIST).map(|s| parse_packages(&s)).unwrap_or_default()
}

/// 是否为纯数字 UID/GID 或范围（如 `10123`、`10000-19999`）。
pub fn is_numeric_id(s: &str) -> bool {
    let ok = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u32>().is_ok();
    match s.split_once('-') {
        Some((a, b)) => ok(a) && ok(b),
        None => ok(s),
    }
}

/// 是否运行在 Android 上。
/// 编译目标为 android 时恒为真；否则（例如 glibc/musl 构建的二进制跑在 Android chroot/容器里）
/// 再用 Android 特有的文件 / 环境变量兜底判断。
pub fn is_android() -> bool {
    if cfg!(target_os = "android") {
        return true;
    }
    std::env::var_os("ANDROID_ROOT").is_some()
        || Path::new("/system/build.prop").exists()
        || Path::new("/system/bin/app_process").exists()
}

/// Android 固定的系统 UID/GID 名称（bionic 内置 android_ids 表，系统里没有 /etc/passwd、/etc/group）。
/// getpwnam_r / getgrnam_r 能解析这些名字，因此防火墙规则里可直接使用。
const ANDROID_IDS: &[&str] = &[
    "root", "daemon", "bluetooth", "radio", "shell", "system", "nobody", "dns", "dns_tether",
    "net_bt_admin", "net_bt", "inet", "net_raw", "net_admin", "net_bw_stats", "net_bw_acct",
    "wifi", "media", "audioserver", "cameraserver", "drm", "mediadrm", "nfc", "vpn", "keystore",
    "gps", "log", "sdcard_rw", "sdcard_r", "everybody", "misc", "adb", "mdnsr", "netd",
];

/// 是否为 OpenWrt 系统（判定依据：/etc/openwrt_release 存在）。
pub fn is_openwrt() -> bool {
    Path::new("/etc/openwrt_release").exists()
}

pub fn get() -> Identifiers {
    Identifiers {
        users: get_users(),
        groups: get_groups(),
        cgroups: get_cgroups(),
        packages: get_packages(),
        os_type: if is_android() {
            "android".into()
        } else if is_openwrt() {
            "openwrt".into()
        } else {
            "linux".into()
        },
    }
}

/// 读取 passwd/group 风格文件的第一列；文件不存在返回空。
fn read_name_column(path: &str) -> Vec<String> {
    match fs::read_to_string(path) {
        Ok(data) => data
            .lines()
            .filter_map(|line| line.split_once(':').map(|(n, _)| n.to_string()))
            .filter(|n| !n.is_empty())
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// Android 上没有 /etc/passwd、/etc/group，返回内置 AID 名称；
/// 同时合并应用 UID（u0_aXXX 无法枚举，用户可在面板中直接输入数字 UID）。
fn android_names(mut base: Vec<String>) -> Vec<String> {
    for n in ANDROID_IDS {
        if !base.iter().any(|b| b == n) {
            base.push((*n).to_string());
        }
    }
    base
}

fn get_users() -> Vec<String> {
    let v = read_name_column("/etc/passwd");
    if is_android() {
        return android_names(v);
    }
    v
}

fn get_groups() -> Vec<String> {
    let v = read_name_column("/etc/group");
    if is_android() {
        return android_names(v);
    }
    v
}

/// 对齐 include.uc：cgroup v2 时遍历 /sys/fs/cgroup 子目录，排除 services/proxy。
/// Go 版用 filepath.Walk（字典序遍历）；Rust 的 read_dir 顺序不保证，因此最后排序，
/// 保证与 Go 一样按路径字典序返回。
fn get_cgroups() -> Vec<String> {
    // Android 的 cgroup 层级由 init / ProcessGroup 管理，不适合也无法用于防回环。
    if is_android() || !is_cgroup_v2() {
        return Vec::new();
    }
    const ROOT: &str = "/sys/fs/cgroup/";
    let mut out = Vec::new();
    walk_dirs(Path::new(ROOT), Path::new(ROOT), &mut out);
    out.sort();
    out
}

fn walk_dirs(root: &Path, dir: &Path, out: &mut Vec<String>) {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .to_string();
        // Go 版 filepath.Walk 只跳过把 services/proxy 这个目录本身加入结果，
        // 仍会继续遍历它的子目录，这里保持一致。
        if !rel.is_empty() && rel != "services/proxy" {
            out.push(rel);
        }
        walk_dirs(root, &path, out);
    }
}

/// 对齐 include.uc get_cgroups_version()：mount 输出含 type 为 cgroup 的条目视为 v1，否则 v2。
fn is_cgroup_v2() -> bool {
    let mounts = match fs::read_to_string("/proc/mounts") {
        Ok(s) => s,
        Err(_) => return true,
    };
    for line in mounts.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 3 && fields[2] == "cgroup" {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn android_names_merges_without_duplicates() {
        let v = android_names(vec!["root".into(), "foo".into()]);
        assert_eq!(v.iter().filter(|n| *n == "root").count(), 1);
        assert!(v.contains(&"foo".to_string()));
        assert!(v.contains(&"dns".to_string()));
    }

    #[test]
    fn parse_packages_list() {
        let d = "com.b.app 10124 0 default:targetSdkVersion=34 /data/user/0/com.b.app 3003,1023\ncom.a.app 10123 1 x /d none\nbad line\n";
        let p = parse_packages(d);
        assert_eq!(p.len(), 2);
        assert_eq!(p[0], Package { name: "com.a.app".into(), uid: 10123 });
        assert_eq!(p[1].uid, 10124);
    }

    #[test]
    fn numeric_id_and_range() {
        assert!(is_numeric_id("10123"));
        assert!(is_numeric_id("10000-19999"));
        assert!(!is_numeric_id("com.a.app"));
        assert!(!is_numeric_id("-5"));
        assert!(!is_numeric_id("1-"));
        assert!(!is_numeric_id(""));
    }
}
