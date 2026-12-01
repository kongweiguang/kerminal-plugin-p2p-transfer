//! 取件码（`kpt1-...`）编解码与会话口令生成。
//! @author kongweiguang

use std::{net::SocketAddr, str::FromStr};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use iroh::{EndpointAddr, EndpointId, RelayUrl, TransportAddr};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::{
    config::{
        MAX_TICKET_BYTES, MAX_TICKET_DIRECT_ADDRS, PROTOCOL_VERSION, SESSION_SECRET_BYTES,
        TICKET_PREFIX,
    },
    error::{AppError, AppResult, ErrorCode},
};

/// 128-bit 一次性会话口令；比较时强制走常量时间比较防止时序侧信道。
#[derive(Clone, Debug)]
pub struct SessionSecret([u8; SESSION_SECRET_BYTES]);

impl SessionSecret {
    /// 从操作系统安全随机源生成新的一次性会话口令。
    pub fn generate() -> AppResult<Self> {
        let mut bytes = [0u8; SESSION_SECRET_BYTES];
        getrandom::fill(&mut bytes)
            .map_err(|_| AppError::new(ErrorCode::Io, "random source unavailable"))?;
        Ok(Self(bytes))
    }

    /// 编码为紧凑 URL-safe Base64，供取件码与握手帧承载。
    pub fn to_base64(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }

    /// 从 Base64 解码并严格校验精确长度（16 字节）。
    pub fn from_base64(encoded: &str) -> AppResult<Self> {
        let raw = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| AppError::new(ErrorCode::InvalidTicket, "invalid secret encoding"))?;
        let bytes: [u8; SESSION_SECRET_BYTES] = raw
            .try_into()
            .map_err(|_| AppError::new(ErrorCode::InvalidTicket, "invalid secret length"))?;
        Ok(Self(bytes))
    }

    /// 常量时间比对两份会话口令是否一致。
    pub fn constant_time_eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

/// 分享取件码：打包发送端临时 `EndpointAddr` 与一次性会话口令。
#[derive(Clone, Debug)]
pub struct ShareTicket {
    pub endpoint_addr: EndpointAddr,
    pub secret: SessionSecret,
}

#[derive(Serialize, Deserialize)]
struct WireTicket {
    v: u8,
    id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    r: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    a: Vec<String>,
    s: String,
}

impl ShareTicket {
    /// 构造取件码；保留首个 RelayUrl 与最多 `MAX_TICKET_DIRECT_ADDRS` 个直连地址提示，
    /// 控制取件码体积紧凑便于聊天软件复制粘贴。
    pub fn new(endpoint_addr: EndpointAddr, secret: SessionSecret) -> Self {
        Self {
            endpoint_addr,
            secret,
        }
    }

    /// 编码为 `kpt1-<base64url>` 字符串。
    pub fn encode(&self) -> AppResult<String> {
        let relay = self
            .endpoint_addr
            .relay_urls()
            .next()
            .map(ToString::to_string);
        let direct_addrs = self
            .endpoint_addr
            .ip_addrs()
            .take(MAX_TICKET_DIRECT_ADDRS)
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        let wire = WireTicket {
            v: PROTOCOL_VERSION,
            id: self.endpoint_addr.id.to_string(),
            r: relay,
            a: direct_addrs,
            s: self.secret.to_base64(),
        };
        let payload = serde_json::to_vec(&wire)
            .map_err(|err| AppError::new(ErrorCode::InvalidTicket, err.to_string()))?;
        Ok(format!(
            "{TICKET_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(payload)
        ))
    }

    /// 解析并严格校验用户粘贴的取件码，自动忽略首尾空白。
    pub fn decode(raw: &str) -> AppResult<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_TICKET_BYTES {
            return Err(AppError::new(
                ErrorCode::InvalidTicket,
                "ticket empty or too long",
            ));
        }
        let body = trimmed
            .strip_prefix(TICKET_PREFIX)
            .ok_or_else(|| AppError::new(ErrorCode::InvalidTicket, "missing kpt1- prefix"))?;
        let payload = URL_SAFE_NO_PAD
            .decode(body)
            .map_err(|_| AppError::new(ErrorCode::InvalidTicket, "invalid base64"))?;
        let wire: WireTicket = serde_json::from_slice(&payload)
            .map_err(|_| AppError::new(ErrorCode::InvalidTicket, "invalid ticket payload"))?;
        if wire.v != PROTOCOL_VERSION {
            return Err(AppError::new(
                ErrorCode::InvalidTicket,
                "unsupported ticket version",
            ));
        }
        let id = EndpointId::from_str(&wire.id)
            .map_err(|_| AppError::new(ErrorCode::InvalidTicket, "invalid endpoint id"))?;
        let mut addrs = Vec::new();
        if let Some(relay_raw) = wire.r {
            let relay_url = RelayUrl::from_str(&relay_raw)
                .map_err(|_| AppError::new(ErrorCode::InvalidTicket, "invalid relay url"))?;
            addrs.push(TransportAddr::Relay(relay_url));
        }
        if wire.a.len() > MAX_TICKET_DIRECT_ADDRS {
            return Err(AppError::new(
                ErrorCode::InvalidTicket,
                "too many direct addresses",
            ));
        }
        for addr_raw in wire.a {
            let sock = SocketAddr::from_str(&addr_raw)
                .map_err(|_| AppError::new(ErrorCode::InvalidTicket, "invalid socket addr"))?;
            addrs.push(TransportAddr::Ip(sock));
        }
        if addrs.is_empty() {
            return Err(AppError::new(
                ErrorCode::InvalidTicket,
                "ticket has no reachable addresses",
            ));
        }
        let secret = SessionSecret::from_base64(&wire.s)?;
        Ok(Self {
            endpoint_addr: EndpointAddr::from_parts(id, addrs),
            secret,
        })
    }
}
