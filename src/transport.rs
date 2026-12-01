//! Iroh QUIC 传输封装：按设置构建 Endpoint、配置中继模式并实时观测 Direct/Relay 连接路径。
//! @author kongweiguang

use std::{str::FromStr, time::Duration};

use iroh::{
    Endpoint, RelayMap, RelayMode, RelayUrl, SecretKey,
    endpoint::{Connection, presets},
};
use serde::{Deserialize, Serialize};
use tokio::time::timeout;

use crate::{
    config::{
        DEFAULT_SESSION_TTL_MINUTES, ENDPOINT_ONLINE_TIMEOUT, MAX_SESSION_TTL_MINUTES,
        MIN_SESSION_TTL_MINUTES, SHUTDOWN_TIMEOUT, TRANSFER_ALPN,
    },
    error::{AppError, AppResult, ErrorCode},
};

/// 用户配置的中继模式。
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum RelayPolicy {
    /// 默认使用 Iroh 官方公共中继（同时启用自动打洞，打通即走 P2P 直连）。
    #[default]
    Default,
    /// 仅使用用户自定义的 `iroh-relay` 地址，不连任何公共 N0 基础设施。
    Custom(Vec<RelayUrl>),
    /// 禁用公网中继，仅依赖直连地址（适合纯局域网或已有公网 IP/VPN 的场景）。
    Disabled,
}

/// 插件运行期读取的宿主设置投影。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PluginSettings {
    pub relay_policy: RelayPolicy,
    pub default_save_dir: Option<String>,
    pub session_ttl_minutes: u64,
    pub allow_multi_receive: bool,
}

impl Default for PluginSettings {
    fn default() -> Self {
        Self {
            relay_policy: RelayPolicy::Default,
            default_save_dir: None,
            session_ttl_minutes: DEFAULT_SESSION_TTL_MINUTES,
            allow_multi_receive: false,
        }
    }
}

#[derive(Deserialize)]
struct RawSettings {
    #[serde(default)]
    relay_mode: Option<String>,
    #[serde(default)]
    custom_relay_urls: Option<String>,
    #[serde(default)]
    default_save_dir: Option<String>,
    #[serde(default)]
    session_ttl_minutes: Option<u64>,
    #[serde(default)]
    allow_multi_receive: Option<bool>,
}

impl PluginSettings {
    /// 从宿主 `settings.get` 返回的 JSON 解析并校验设置；缺省字段回落安全默认值。
    pub fn from_json(value: &serde_json::Value) -> AppResult<Self> {
        let raw: RawSettings = serde_json::from_value(value.clone())
            .map_err(|err| AppError::new(ErrorCode::InvalidInput, err.to_string()))?;
        let mode = raw.relay_mode.as_deref().unwrap_or("default").trim();
        let relay_policy = match mode {
            "" | "default" => RelayPolicy::Default,
            "disabled" => RelayPolicy::Disabled,
            "custom" => {
                let urls = parse_custom_relay_urls(raw.custom_relay_urls.as_deref().unwrap_or(""))?;
                if urls.is_empty() {
                    return Err(AppError::new(
                        ErrorCode::InvalidInput,
                        "custom relay mode requires at least one https:// relay URL",
                    ));
                }
                RelayPolicy::Custom(urls)
            }
            other => {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    format!("unknown relay_mode: {other}"),
                ));
            }
        };
        let ttl = raw
            .session_ttl_minutes
            .unwrap_or(DEFAULT_SESSION_TTL_MINUTES)
            .clamp(MIN_SESSION_TTL_MINUTES, MAX_SESSION_TTL_MINUTES);
        let default_save_dir = raw
            .default_save_dir
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        Ok(Self {
            relay_policy,
            default_save_dir,
            session_ttl_minutes: ttl,
            allow_multi_receive: raw.allow_multi_receive.unwrap_or(false),
        })
    }
}

/// 解析逗号、分号或换行分隔的自定义 `iroh-relay` 地址列表。
pub fn parse_custom_relay_urls(raw: &str) -> AppResult<Vec<RelayUrl>> {
    let mut urls = Vec::new();
    for part in raw.split([',', ';', '\n', '\r']) {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let url = RelayUrl::from_str(trimmed).map_err(|err| {
            AppError::new(
                ErrorCode::InvalidInput,
                format!("invalid relay url `{trimmed}`: {err}"),
            )
        })?;
        urls.push(url);
    }
    Ok(urls)
}

/// 当前 QUIC 连接底层选中的传输路径类型。
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PathKind {
    #[default]
    Connecting,
    Direct,
    Relay,
}

/// 连接路径快照：明确告知界面当前是否已成功打通直连隧道及当前往返延迟。
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ConnectionPathInfo {
    pub kind: PathKind,
    pub rtt_ms: Option<u32>,
}

/// 创建新的临时身份 Iroh Endpoint，并按中继策略决定是否等待 Home Relay 上线。
///
/// 每次分享/接收都生成全新的临时 `SecretKey`，不复用长期节点身份，避免公网设备指纹关联。
/// `Custom` 与 `Disabled` 使用 `presets::Minimal` 而非 `presets::N0`，确保不向外部公共 N0
/// 节点发起隐式 DNS/Pkarr 请求。
pub async fn bind_endpoint(policy: &RelayPolicy, accept_incoming: bool) -> AppResult<Endpoint> {
    let secret_key = SecretKey::generate();
    let mut builder = match policy {
        RelayPolicy::Default => Endpoint::builder(presets::N0),
        RelayPolicy::Custom(urls) => {
            let relay_map = RelayMap::from_iter(urls.iter().cloned());
            Endpoint::builder(presets::Minimal).relay_mode(RelayMode::Custom(relay_map))
        }
        RelayPolicy::Disabled => {
            Endpoint::builder(presets::Minimal).relay_mode(RelayMode::Disabled)
        }
    };
    builder = builder.secret_key(secret_key);
    if accept_incoming {
        builder = builder.alpns(vec![TRANSFER_ALPN.to_vec()]);
    }
    let endpoint = builder
        .bind()
        .await
        .map_err(|err| AppError::new(ErrorCode::NetworkError, err.to_string()))?;

    if !matches!(policy, RelayPolicy::Disabled) {
        timeout(ENDPOINT_ONLINE_TIMEOUT, endpoint.online())
            .await
            .map_err(|_| {
                AppError::new(
                    ErrorCode::Timeout,
                    "timed out waiting for relay server connection",
                )
            })?;
    }
    Ok(endpoint)
}

/// 采样当前 QUIC 连接实际承载应用流量的路径（Direct P2P 还是 Relay 加密中继）及 RTT。
pub fn inspect_connection_path(conn: &Connection) -> ConnectionPathInfo {
    let paths = conn.paths();
    let selected = paths
        .iter()
        .find(|path| path.is_selected())
        .or_else(|| paths.iter().next());
    let Some(path) = selected else {
        return ConnectionPathInfo::default();
    };
    let kind = if path.is_ip() {
        PathKind::Direct
    } else if path.is_relay() {
        PathKind::Relay
    } else {
        PathKind::Connecting
    };
    let rtt_ms = u32::try_from(path.rtt().as_millis()).ok();
    ConnectionPathInfo { kind, rtt_ms }
}

/// 在有界截止时间内关闭 Iroh Endpoint，防止关闭阶段无限挂起。
pub async fn close_endpoint_bounded(endpoint: &Endpoint, budget: Duration) {
    let _ = timeout(budget.min(SHUTDOWN_TIMEOUT), endpoint.close()).await;
}
