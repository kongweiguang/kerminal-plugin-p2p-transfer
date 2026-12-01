//! 插件级协议、限额与运行期常量，从单一源头集中管理。
//! @author kongweiguang

use std::time::Duration;

/// 插件唯一标识，必须与 `kerminal-plugin.json` 中 `id` 一致。
pub const PLUGIN_ID: &str = "kongweiguang.p2p-transfer";
/// 插件版本，必须与 `kerminal-plugin.json` 和 `Cargo.toml` 一致。
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
/// 声明式原生面板视图标识。
pub const VIEW_ID: &str = "p2p.transfer.panel";
/// QUIC 应用层协议协商标识（ALPN）。
pub const TRANSFER_ALPN: &[u8] = b"kerminal/p2p-transfer/1";
/// 取件码文本前缀，便于用户肉眼识别并快速过滤误粘贴内容。
pub const TICKET_PREFIX: &str = "kpt1-";
/// 应用层协议主版本。
pub const PROTOCOL_VERSION: u8 = 1;

/// 内部暂存文件前缀；与隐藏项一样对传输列表不可见且拒绝被发送。
pub const TEMP_PREFIX: &str = ".kpt-tmp-";
/// 单个路径段最大字节数。
pub const MAX_NAME_BYTES: usize = 255;
/// 相对路径最大目录深度，防止恶意深度嵌套放大遍历和栈开销。
pub const MAX_PATH_COMPONENTS: usize = 32;
/// 单次分享目录最大枚举条目数，超出直接报错而非静默截断。
pub const MAX_DIR_ENTRIES: usize = 20_000;
/// 单文件大小上限（16 GiB）。
pub const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// 单次分享总大小上限（64 GiB）。
pub const MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024 * 1024;
/// 单个控制消息帧最大字节数（4 MiB，足以容纳 20,000 个文件的清单）。
pub const MAX_CONTROL_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// 取件码最大文本长度，避免粘贴超大文本导致无界解码开销。
pub const MAX_TICKET_BYTES: usize = 4096;
/// 取件码中最多附带的直连候选地址数。
pub const MAX_TICKET_DIRECT_ADDRS: usize = 6;
/// 文件流式分块读写缓冲大小（64 KiB）。
pub const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// 一次性会话口令字节长度（128-bit 熵）。
pub const SESSION_SECRET_BYTES: usize = 16;
/// 单次分享允许的连续鉴权失败上限，超过后拒绝后续探测连接。
pub const MAX_AUTH_FAILURES: u32 = 5;

/// 等待 Iroh Endpoint 上线连接 Home Relay 的最长时间。
pub const ENDPOINT_ONLINE_TIMEOUT: Duration = Duration::from_secs(12);
/// 接收端拨号并拉取清单的超时时间。
pub const CONNECT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
/// 入站连接首帧鉴权超时时间，避免恶意连接长期占位。
pub const AUTH_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// 端点关闭与资源回收截止时间。
pub const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
/// 后台进度与路径状态向宿主推送的最小节流间隔。
pub const PROGRESS_PUSH_INTERVAL: Duration = Duration::from_millis(200);
/// 路径观测轮询周期，用于及时反映 Relay -> Direct 升级与 RTT 变化。
pub const PATH_POLL_INTERVAL: Duration = Duration::from_millis(500);

/// 分享有效期默认与边界（分钟）。
pub const DEFAULT_SESSION_TTL_MINUTES: u64 = 30;
pub const MIN_SESSION_TTL_MINUTES: u64 = 5;
pub const MAX_SESSION_TTL_MINUTES: u64 = 240;

/// 同名文件/目录自动改名尝试上限。
pub const MAX_RENAME_ATTEMPTS: usize = 1000;
