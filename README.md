<!-- @author kongweiguang -->

# 远程点对点传输（P2P File Transfer）

**远程点对点传输（P2P File Transfer）** 是一款 [Kerminal](https://github.com/kongweiguang/Kerminal) 外部插件（Rust Sidecar），基于 **Iroh（QUIC + NAT 自动打洞 + 端到端加密中继兜底）** 构建。

当两台位于不同公网或各自 NAT 后的电脑需要直接互传文件与文件夹时，双方在 Kerminal 中打开插件面板，通过一次性取件码（`kpt1-...`）即可完成安全传输：
- **优先直连，受限兜底**：初始握手经中继节点交换候选地址并立即发起 UDP 打洞；**打通即切换为 P2P 直连，中继完全退出数据面**；仅当严格对称 NAT 或防火墙封锁 UDP 时，才自动保持端到端 TLS 1.3 加密流经中继转发（中继只见密文，无法窥探文件名或内容）。
- **路径透明可见**：面板顶部与卡片实时展示当前传输路径（`P2P 直连 · XXms` 或 `中继加密 · XXms`）。

---

## 三步开始跨网传文件

### 发送端
1. 在 Kerminal 右侧工具栏打开 **远程点对点传输**，停留在 **发送** 页签。
2. 选择分享类型（**单个文件** 或 **整个文件夹**）并选中本地目标，点击 **创建分享**。
3. 点击 **复制取件码** 将 `kpt1-...` 发给对方；对方连接后会实时展示路径状态与传输进度。

### 接收端
1. 在 Kerminal 右侧工具栏打开 **远程点对点传输**，切换到 **接收** 页签。
2. 点击 **粘贴**（或手动输入）填入 `kpt1-...` 取件码，确认保存目录后点击 **连接并预览**。
3. 核对弹出的目标名称、文件总数、总大小与当前连接路径后，点击 **开始接收**；全部文件经流式 **BLAKE3** 完整性校验通过后以不覆盖方式原子落盘。

---

## 中继策略与自建 `iroh-relay`

在 Kerminal **设置 → 插件 → 远程点对点传输** 中可按需配置：

| 设置项 | 说明 |
| :--- | :--- |
| `relay_mode` | `default`（默认公共中继 + 自动打洞直连）、`custom`（仅使用自定义中继，不连公共节点）、`disabled`（禁用公网中继，仅直连） |
| `custom_relay_urls` | `custom` 模式下生效，支持多个 `https://relay.example.com` 以逗号分隔 |
| `default_save_dir` | 默认接收保存目录（留空时自动使用系统 `Downloads` 目录） |
| `session_ttl_minutes` | 单次分享有效期（5–240 分钟，默认 30 分钟，到期自动停止并吊销取件码） |
| `allow_multi_receive` | 默认关闭（单名接收方完整接收后自动结束，防取件码二次泄露） |

### 自建私有 `iroh-relay`（可选，适合国内低延迟或企业内网）

如果你有一台公网云服务器和域名，可以用如下 `docker-compose.yml` 几分钟搭好专属中继（打洞成功时依旧走直连，仅打洞失败时消耗服务器带宽）：

```yaml
services:
  relay:
    image: n0computer/iroh-relay:latest
    restart: unless-stopped
    ports:
      - "7842:7842/udp"
    expose:
      - "3340"
    command: ["--dev=false"]

  caddy:
    image: caddy:2-alpine
    restart: unless-stopped
    ports:
      - "80:80"
      - "443:443"
    volumes:
      - ./Caddyfile:/etc/caddy/Caddyfile:ro
      - caddy-data:/data

volumes:
  caddy-data:
```

`Caddyfile`：
```text
relay.example.com {
    reverse_proxy relay:3340
}
```

部署后在插件设置中把 `relay_mode` 设为 `custom`，`custom_relay_urls` 填为 `https://relay.example.com` 即可。

---

## 安全边界

- **临时身份 + 双因子口令**：每次发起分享生成全新的临时 Ed25519 密钥与 128-bit 一次性会话口令；首帧经常量时间比对校验，连续失败 5 次自动终止分享。
- **全链路端到端加密**：基于 QUIC + TLS 1.3 加密，无论直连还是中继均全程端到端加密。
- **流式完整性校验**：每个文件流式计算 BLAKE3 摘要并在落盘前核验，摘要不符立即丢弃暂存文件。
- **句柄级文件隔离与不覆盖提交**：沿用 `kerminal-plugin-lan-transfer` 的跨平台句柄级路径隔离（拒绝符号链接/重解析点、隐藏项、路径穿越与保留设备名）；同名文件自动改为 `name (n).ext`，同名文件夹自动改为 `folder (n)`，绝不覆盖已有文件。

完整威胁模型与平台细节见 [SECURITY.md](SECURITY.md)。

---

## 从源码构建与验证

```powershell
$env:CARGO_TARGET_DIR = 'C:/tmp/kpt-target'
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked

kerminal-plugin build --platform windows-x86_64
kerminal-plugin check .kerminal/build --platform windows-x86_64
kerminal-plugin package --platform windows-x86_64
kerminal-plugin conformance .kerminal/build/bin/kerminal-plugin-sidecar.exe
```

## 开源协议

本项目基于 **GPL-3.0-or-later** 开源，详见 [LICENSE](LICENSE)。
