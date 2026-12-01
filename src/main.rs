//! Kerminal 远程点对点文件传输插件 Sidecar 入口。
//! @author kongweiguang

use kerminal_plugin_p2p_transfer::{build_router, l10n::Locale};

#[tokio::main]
async fn main() {
    let (router, controller) = build_router(Locale::detect());
    let result = router.run().await;
    // 无论宿主正常 shutdown 还是管道意外断开，退出前统一回收所有端点与暂存文件。
    controller.shutdown().await;
    if let Err(err) = result {
        eprintln!("p2p-transfer sidecar exited with error: {err}");
        std::process::exit(1);
    }
}
