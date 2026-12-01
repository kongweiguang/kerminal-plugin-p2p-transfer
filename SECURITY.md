<!-- @author kongweiguang -->

# 安全说明（SECURITY）

## 信任模型

1. **公网传输面视为不可信**：所有数据与控制帧均运行在 Iroh QUIC + TLS 1.3 之上，发送端公钥（`EndpointId`）固化在取件码中用于验证对端身份，中继服务器无法解密任何内容。
2. **临时会话密钥与口令**：
   - 每次「创建分享」均重新生成临时 Ed25519 `SecretKey` 与 128-bit 随机 `session_secret`，不持久化长期设备标识。
   - 接收端必须在 10 秒内发送 `Hello` 帧提交 `session_secret`，服务端以 `subtle::ConstantTimeEq` 常量时间校验；单次分享累计鉴权失败 5 次自动终止并关闭端点。
   - `view.state` 仅持久化非敏感草稿（接收目录、分享类型），绝不保存取件码或口令。
3. **预览先于落盘**：接收端先拉取并校验清单（总条目 ≤ 20,000、单文件 ≤ 16 GiB、总量 ≤ 64 GiB、全部相对路径经严格净化），由用户在面板显式确认后才创建暂存并写入磁盘。
4. **句柄级文件系统隔离**：
   - 相对路径禁止空段、`.`、`..`、盘符、UNC、控制字符、冒号（ADS）、隐藏项（`.` 开头）、内部暂存前缀（`.kpt-tmp-`）及 Windows 保留设备名。
   - **Windows**：使用 `NtCreateFile` 相对父目录句柄操作并强制附加 `OBJ_DONT_REPARSE`，拒绝符号链接与 junction，通过写句柄执行 `FileRenameInformation`（不覆盖）提交。
   - **Linux**：逐段 `openat` + `O_NOFOLLOW | O_DIRECTORY`，优先匿名 `O_TMPFILE` 暂存并经 `/proc/self/fd/<fd>` 执行 `linkat` 不覆盖提交。
   - **macOS**：逐段 `openat` + `O_NOFOLLOW` + `renameatx_np(RENAME_EXCL)` 不覆盖提交。
   - 任何取消、断线或 BLAKE3 摘要不匹配均触发 `StagingGuard::drop` 立即删除未提交暂存文件。
5. **进程权限边界**：原生 Sidecar 以当前系统用户权限运行，清单中的 `permissions` 仅作能力披露，不构成 OS 沙箱。
