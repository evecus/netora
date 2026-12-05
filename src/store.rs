//! 配置持久化（单个 JSON 文件，内存缓存 + 原子落盘），承担 Go 版 internal/store 的职责。
//!
//! Go 版用 bbolt（纯 Go 单文件 KV）；这里改为单个 JSON 文件，把原 meta /
//! config_json / auth 三个 bucket 合并为一份结构：启动时载入内存，写入时先写
//! 临时文件再 rename 覆盖，异常中断不会写坏文件。无 schema、无 C 依赖。

use crate::config::Config;
use crate::paths;
use anyhow::{Context, Result};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// netora 应用版本（对齐 Go 版 meta bucket 里的 version）。
pub const APP_VERSION: &str = "1.0.0";

/// 认证凭据（原 auth bucket 的单行存储）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Credentials {
    pub username: String,
    pub hash: String,          // bcrypt
    #[serde(default)]
    pub auth_disabled: bool, // true 时跳过登录校验，允许无验证访问
}

/// 单文件持久化结构：原 meta / config_json / auth 三个 bucket 合并于此。
#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoreData {
    version: String,
    #[serde(default)]
    version_set_at: String,
    #[serde(default)]
    config: Option<Config>,
    #[serde(default)]
    auth: Option<Credentials>,
}

impl Default for StoreData {
    fn default() -> Self {
        Self {
            version: APP_VERSION.to_string(),
            version_set_at: "0".to_string(),
            config: None,
            auth: None,
        }
    }
}

pub struct Store {
    path: PathBuf,
    data: RwLock<StoreData>,
}

impl Store {
    /// 打开/创建存储文件；首次启动写入默认配置。
    pub fn open() -> Result<Self> {
        let path = paths::store_path();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let data: StoreData = if path.exists() {
            let raw = fs::read(&path)
                .with_context(|| format!("读取存储文件失败: {}", path.display()))?;
            serde_json::from_slice(&raw)
                .with_context(|| format!("解析存储文件失败: {}", path.display()))?
        } else {
            StoreData::default()
        };
        let s = Self {
            path,
            data: RwLock::new(data),
        };
        // 对齐 Go Load：首次启动写入默认配置
        if s.data.read().config.is_none() {
            s.save(&Config::default())?;
        }
        Ok(s)
    }

    /// 原子落盘：写临时文件后 rename 覆盖，避免写一半导致文件损坏。
    fn flush(&self, data: &StoreData) -> Result<()> {
        let tmp = self.path.with_extension("json.tmp");
        let raw = serde_json::to_vec_pretty(data)?;
        fs::write(&tmp, raw)?;
        if let Err(e) = fs::rename(&tmp, &self.path) {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        Ok(())
    }

    // ── auth（对齐 Go LoadAuth / SaveAuth） ──────────────

    /// 读取凭据；不存在返回 None。
    pub fn load_auth(&self) -> Result<Option<Credentials>> {
        Ok(self.data.read().auth.clone())
    }

    /// 保存凭据（整体覆盖）。
    pub fn save_auth(&self, c: &Credentials) -> Result<()> {
        let mut data = self.data.write();
        data.auth = Some(c.clone());
        self.flush(&data)
    }

    // ── config（对齐 Go Load / Save） ────────────────────

    /// 读取配置；不存在则返回默认值（open 时已落盘）。
    pub fn load(&self) -> Result<Config> {
        let mut cfg = self
            .data
            .read()
            .config
            .clone()
            .unwrap_or_else(Config::default);
        cfg.normalize();
        Ok(cfg)
    }

    /// 保存配置（整体覆盖）。
    pub fn save(&self, cfg: &Config) -> Result<()> {
        let mut data = self.data.write();
        data.config = Some(cfg.clone());
        self.flush(&data)
    }

    // ── version（对齐 Go Version / SetVersion） ──────────

    /// netora 应用版本，缺省返回 APP_VERSION。
    pub fn version(&self) -> String {
        let v = self.data.read().version.clone();
        if v.is_empty() {
            APP_VERSION.to_string()
        } else {
            v
        }
    }

    /// 写入版本（对齐 Go Store.SetVersion：同时记录 version_set_at）。
    pub fn set_version(&self, v: &str) -> Result<()> {
        let mut data = self.data.write();
        data.version = v.to_string();
        data.version_set_at = "0".to_string();
        self.flush(&data)
    }

    // ── profiles（文件型配置，两个版本一致） ─────────────

    /// 列出 profiles 目录下的文件（含修改时间与大小），对齐 api.handleListProfiles。
    pub fn list_profiles(&self) -> Result<Vec<ProfileEntry>> {
        let dir = paths::profiles_dir();
        let mut out = Vec::new();
        if dir.exists() {
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                let meta = entry.metadata()?;
                if !meta.is_file() {
                    continue;
                }
                let name = match entry.file_name().to_str() {
                    Some(n) => n.to_string(),
                    None => continue,
                };
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                out.push(ProfileEntry {
                    name,
                    mtime,
                    size: meta.len() as i64,
                });
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// 读取配置文件原始字节（对齐 Go os.ReadFile，不做 UTF-8 转换）。
    pub fn read_profile(&self, name: &str) -> Result<Vec<u8>> {
        Ok(fs::read(self.profile_path(name)?)?)
    }

    /// 写入配置文件原始字节（对齐 Go os.WriteFile，二进制安全）。
    pub fn write_profile(&self, name: &str, content: &[u8]) -> Result<()> {
        fs::write(self.profile_path(name)?, content)?;
        Ok(())
    }

    /// 返回防路径穿越后的纯文件名（对齐 Go filepath.Base）。
    pub fn profile_base_name(&self, name: &str) -> Result<String> {
        Path::new(name)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .filter(|n| !n.is_empty())
            .ok_or_else(|| anyhow::anyhow!("非法的配置文件名: {}", name))
    }

    pub fn delete_profile(&self, name: &str) -> Result<()> {
        fs::remove_file(self.profile_path(name)?)?;
        Ok(())
    }

    /// 重命名配置文件。目标已存在返回错误（对齐 api 的 409 冲突处理）。
    pub fn rename_profile(&self, old: &str, new: &str) -> Result<()> {
        let from = self.profile_path(old)?;
        let to = self.profile_path(new)?;
        if to.exists() {
            anyhow::bail!("同名文件已存在: {}", new);
        }
        fs::rename(from, to)?;
        Ok(())
    }

    /// 防路径穿越：只保留文件基名。
    fn profile_path(&self, name: &str) -> Result<PathBuf> {
        let base = Path::new(name)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .filter(|n| !n.is_empty());
        match base {
            Some(n) => Ok(paths::profiles_dir().join(n)),
            None => anyhow::bail!("非法的配置文件名: {}", name),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileEntry {
    pub name: String,
    pub mtime: i64,
    pub size: i64,
}
