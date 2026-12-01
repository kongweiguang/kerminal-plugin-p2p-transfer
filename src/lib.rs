//! Kerminal 远程点对点文件传输插件库入口，供 Sidecar 二进制与集成测试共用。
//! @author kongweiguang

pub mod config;
pub mod error;
pub mod fs_root;
pub mod l10n;
pub mod path;
pub mod protocol;
pub mod rpc;
pub mod service;
pub mod state;
pub mod ticket;
pub mod transfer;
pub mod transport;

use std::sync::Arc;

use kerminal_plugin_sdk::Router;

use crate::{
    config::{PLUGIN_ID, PLUGIN_VERSION},
    l10n::Locale,
    rpc::ViewRegistry,
    service::Controller,
};

/// 构造已注册全部视图方法的 SDK 路由，返回控制器句柄供关闭阶段优雅回收。
pub fn build_router(locale: Locale) -> (Router, Arc<Controller>) {
    let controller = Arc::new(Controller::new(locale));
    let registry = Arc::new(ViewRegistry::new(Arc::clone(&controller)));

    let mut router = Router::new(PLUGIN_ID, PLUGIN_VERSION);

    let open_reg = Arc::clone(&registry);
    router
        .method("view.open", move |cx, params, cancel| {
            let reg = Arc::clone(&open_reg);
            async move { reg.open(&cx, params, cancel).await }
        })
        .expect("register view.open");

    let action_reg = Arc::clone(&registry);
    router
        .method("view.action", move |cx, params, cancel| {
            let reg = Arc::clone(&action_reg);
            async move { reg.action(&cx, params, cancel).await }
        })
        .expect("register view.action");

    let close_reg = Arc::clone(&registry);
    router
        .method("view.close", move |_cx, params, _cancel| {
            let reg = Arc::clone(&close_reg);
            async move { reg.close(params).await }
        })
        .expect("register view.close");

    let state_reg = Arc::clone(&registry);
    router
        .method("view.state", move |_cx, _params, _cancel| {
            let reg = Arc::clone(&state_reg);
            async move { reg.state().await }
        })
        .expect("register view.state");

    (router, controller)
}
