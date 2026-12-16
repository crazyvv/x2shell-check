//! Windows desktop startup. Open an idle dashboard. Scanning requires a user action.
use anyhow::{Context, Result, ensure};
use gpui::{
    AppContext, Application, AsyncApp, Bounds, GraphicalEnvironment, QuitMode, TitlebarOptions,
    WindowBounds, WindowOptions, WindowingRequest, px, size,
};
use gpui_platform_windows::WindowsPlatform;
use std::{cell::Cell, rc::Rc};

// Follow the adapter order and device requirements of GPUI's D3D11 renderer.
// It accepts software adapters too. Stop before one could be selected.
use windows::Win32::{
    Foundation::HMODULE,
    Graphics::{
        Direct3D::{
            D3D_DRIVER_TYPE_UNKNOWN, D3D_FEATURE_LEVEL_10_1, D3D_FEATURE_LEVEL_11_0,
            D3D_FEATURE_LEVEL_11_1,
        },
        Direct3D11::{
            D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_FEATURE_D3D10_X_HARDWARE_OPTIONS,
            D3D11_FEATURE_DATA_D3D10_X_HARDWARE_OPTIONS, D3D11_SDK_VERSION, D3D11CreateDevice,
        },
        Dxgi::{
            CreateDXGIFactory2, DXGI_ADAPTER_DESC1, DXGI_ADAPTER_FLAG_REMOTE,
            DXGI_ADAPTER_FLAG_SOFTWARE, DXGI_CREATE_FACTORY_FLAGS, IDXGIAdapter1, IDXGIFactory6,
        },
    },
};

fn local_hardware(desc: &DXGI_ADAPTER_DESC1) -> bool {
    desc.Flags & (DXGI_ADAPTER_FLAG_SOFTWARE.0 | DXGI_ADAPTER_FLAG_REMOTE.0) as u32 == 0
        && (desc.VendorId, desc.DeviceId) != (0x1414, 0x008c) // Microsoft Basic Render Driver
}

fn supports_renderer(adapter: &IDXGIAdapter1) -> windows::core::Result<bool> {
    let mut device = None;
    // SAFETY: the adapter and output slot are live. UNKNOWN explicitly selects
    // the supplied adapter. No software device or fallback is requested.
    unsafe {
        D3D11CreateDevice(
            adapter,
            D3D_DRIVER_TYPE_UNKNOWN,
            HMODULE::default(),
            D3D11_CREATE_DEVICE_BGRA_SUPPORT,
            Some(&[
                D3D_FEATURE_LEVEL_11_1,
                D3D_FEATURE_LEVEL_11_0,
                D3D_FEATURE_LEVEL_10_1,
            ]),
            D3D11_SDK_VERSION,
            Some(&mut device),
            None,
            None,
        )?;
    }
    let Some(device) = device else {
        return Ok(false);
    };
    let mut options = D3D11_FEATURE_DATA_D3D10_X_HARDWARE_OPTIONS::default();
    // SAFETY: this feature takes exactly the structure and size passed here.
    unsafe {
        device.CheckFeatureSupport(
            D3D11_FEATURE_D3D10_X_HARDWARE_OPTIONS,
            std::ptr::from_mut(&mut options).cast(),
            std::mem::size_of_val(&options) as u32,
        )?;
    }
    Ok(options
        .ComputeShaders_Plus_RawAndStructuredBuffers_Via_Shader_4_x
        .as_bool())
}

pub(super) fn hardware_graphics_available() -> bool {
    // SAFETY: DXGI returns owned COM references and a by-value description.
    // Drop the temporary device and factory before creating either window.
    let Ok(factory) =
        (unsafe { CreateDXGIFactory2::<IDXGIFactory6>(DXGI_CREATE_FACTORY_FLAGS::default()) })
    else {
        return false;
    };
    for index in 0.. {
        let Ok(adapter) = (unsafe { factory.EnumAdapters1(index) }) else {
            return false;
        };
        let Ok(desc) = (unsafe { adapter.GetDesc1() }) else {
            return false;
        };
        if !local_hardware(&desc) {
            return false;
        }
        if supports_renderer(&adapter).unwrap_or(false) {
            return true;
        }
    }
    false
}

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
            title: Some("NemesIIS Local | Ready".into()),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardware_policy_rejects_remote_and_software_adapters() {
        let mut adapter = DXGI_ADAPTER_DESC1 {
            VendorId: 0x8086,
            ..Default::default()
        };
        assert!(local_hardware(&adapter));
        for flag in [DXGI_ADAPTER_FLAG_SOFTWARE, DXGI_ADAPTER_FLAG_REMOTE] {
            adapter.Flags = flag.0 as u32;
            assert!(!local_hardware(&adapter));
        }
        adapter.Flags = 0;
        adapter.VendorId = 0x1414;
        adapter.DeviceId = 0x008c;
        assert!(!local_hardware(&adapter));
    }
}
