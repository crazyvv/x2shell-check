//! Windows desktop startup. Do not start a scan until GPUI has created the window.
use anyhow::{Context, Result, ensure};
use gpui::{
    AppContext, Application, AsyncApp, Bounds, GraphicalEnvironment, QuitMode, TitlebarOptions,
    WindowBounds, WindowOptions, WindowingRequest, px, size,
};
use gpui_platform_windows::WindowsPlatform;
use std::{cell::Cell, rc::Rc};

async fn open_dashboard(cx: &mut AsyncApp) -> Result<()> {
    let request = WindowingRequest::Windowed(GraphicalEnvironment::detect());
    cx.update(|cx| cx.request_windowing(request))
        .await
        .context("无法连接交互桌面或图形设备 / Desktop or graphics device unavailable")?;

    let display = cx
        .update(|cx| cx.primary_display())
        .context("未找到主显示器 / No primary display")?;
    let work = display.visible_bounds();
    // GPUI specifies the client area. Leave space for the native frame and
    // caption within the DPI-adjusted work area, including small RDP sessions.
    let available = size(work.size.width - px(24.), work.size.height - px(48.));
    ensure!(
        available.width > px(0.) && available.height > px(0.),
        "无可用显示区域 / Display has no usable work area"
    );
    let initial = size(px(1080.), px(750.)).min(&available);
    let options = WindowOptions {
        display_id: Some(display.id()),
        window_bounds: Some(WindowBounds::Windowed(Bounds::centered_at(
            work.center(),
            initial,
        ))),
        window_min_size: Some(size(px(720.), px(500.)).min(&initial)),
        titlebar: Some(TitlebarOptions {
            title: Some("NemesIIS Local | Scanning".into()),
            ..Default::default()
        }),
        ..Default::default()
    };
    cx.open_window(options, |window, cx| {
        cx.new(|cx| crate::ui::Dashboard::new(window, cx))
    })
    .await
    .context("无法打开自查窗口 / Could not open the local check window")?;
    cx.update(|cx| cx.activate(true));
    Ok(())
}

pub(super) fn launch() -> Result<i32> {
    // Keep DirectWrite available, but defer GPU initialization to the fallible
    // windowing request. GPUI's default initial connection panics on GPU errors.
    let platform = WindowsPlatform::new(false)
        .context("无法初始化 Windows 图形界面 / Windows UI initialization failed")?;
    let startup = Rc::new(Cell::new(None));
    let outcome = startup.clone();
    Application::with_platform(Rc::new(platform))
        .with_windowing(WindowingRequest::Headless)
        .with_quit_mode(QuitMode::LastWindowClosed)
        .run(move |cx| {
            cx.spawn(async move |cx| {
                let result = open_dashboard(cx).await;
                let failed = result.is_err();
                outcome.set(Some(result));
                if failed {
                    cx.update(|cx| cx.quit());
                }
            })
            .detach();
        });
    startup
        .take()
        .context("窗口启动中断 / Window startup interrupted")??;
    Ok(crate::exit_code())
}
