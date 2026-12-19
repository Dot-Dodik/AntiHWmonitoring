//! Native Windows Service (SCM), ACL-hardened configuration persistence, and Win32 setup GUI
//! for AntiHWmonitoring Agent. Uses Win32 SDK system libraries directly with zero extra crates.

use std::collections::BTreeMap;
use std::env;
use std::ffi::c_void;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::Duration;

const SERVICE_NAME: &str = "AntiHWmonitoringAgent";

pub fn default_config_dir() -> PathBuf {
    let base = env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".to_string());
    PathBuf::from(base).join("AntiHWmonitoring")
}

pub fn default_env_path() -> PathBuf {
    default_config_dir().join("agent.env")
}

pub fn parse_env_map(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                continue;
            }
            let val = v.trim();
            let clean = val
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .or_else(|| val.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
                .unwrap_or(val);
            map.insert(key.to_string(), clean.to_string());
        }
    }
    map
}

pub fn format_env_map(map: &BTreeMap<String, String>) -> String {
    let mut out = String::from("# AntiHWmonitoring Agent Configuration (v0.3.1)\r\n");
    for (k, v) in map {
        let clean = v.replace(['\r', '\n'], "");
        out.push_str(k);
        out.push('=');
        out.push_str(&clean);
        out.push_str("\r\n");
    }
    out
}

pub fn lock_config_dir_acl(dir: &Path) {
    let _ = fs::create_dir_all(dir);
    let _ = fs::create_dir_all(dir.join("buffer"));
    let Some(s) = dir.to_str() else {
        return;
    };
    let _ = Command::new("icacls")
        .args([
            s,
            "/inheritance:r",
            "/grant",
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
        ])
        .output();
}

pub fn save_config(
    server_addr: &str,
    agent_token: &str,
    site: &str,
    monitor_host: &str,
    interval: &str,
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let dir = default_config_dir();
    lock_config_dir_acl(&dir);
    let env_path = default_env_path();
    let mut map = fs::read_to_string(&env_path)
        .map(|s| parse_env_map(&s))
        .unwrap_or_default();

    let set_if_nonempty = |m: &mut BTreeMap<String, String>, k: &str, v: &str| {
        let t = v.trim();
        if !t.is_empty() {
            m.insert(k.to_string(), t.to_string());
        }
    };
    set_if_nonempty(&mut map, "SERVER_ADDR", server_addr);
    set_if_nonempty(&mut map, "AGENT_TOKEN", agent_token);
    set_if_nonempty(&mut map, "SITE", site);
    set_if_nonempty(&mut map, "MONITOR_HOST", monitor_host);
    if let Ok(sec) = interval.trim().parse::<u64>() {
        map.insert("INTERVAL".to_string(), sec.clamp(5, 120).to_string());
    }
    map.entry("AGENT_MODE".to_string())
        .or_insert_with(|| "push".to_string());
    map.insert(
        "BUFFER_DIR".to_string(),
        dir.join("buffer").to_string_lossy().into_owned(),
    );

    let tmp = env_path.with_extension("env.tmp");
    fs::write(&tmp, format_env_map(&map))?;
    if env_path.exists() {
        let _ = fs::remove_file(&env_path);
    }
    fs::rename(&tmp, &env_path)?;
    Ok(())
}

pub fn configure_from_args(args: &[String]) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let mut server = String::new();
    let mut token = String::new();
    let mut site = String::new();
    let mut host = String::new();
    let mut interval = String::new();

    let mut i = 0;
    while i < args.len() {
        let val = args.get(i + 1).map(String::as_str).unwrap_or("");
        match args[i].as_str() {
            "--server" => {
                server = val.to_string();
                i += 2;
            }
            "--token" => {
                token = val.to_string();
                i += 2;
            }
            "--site" => {
                site = val.to_string();
                i += 2;
            }
            "--host" => {
                host = val.to_string();
                i += 2;
            }
            "--interval" => {
                interval = val.to_string();
                i += 2;
            }
            _ => {
                i += 1;
            }
        }
    }
    save_config(&server, &token, &site, &host, &interval)
}

#[cfg(windows)]
mod win32 {
    use super::*;
    use std::sync::atomic::AtomicPtr;

    type Handle = *mut c_void;
    type Hwnd = *mut c_void;
    type Hinstance = *mut c_void;
    type Hmenu = *mut c_void;

    const SERVICE_WIN32_OWN_PROCESS: u32 = 0x0000_0010;
    const SERVICE_START_PENDING: u32 = 0x0000_0002;
    const SERVICE_STOP_PENDING: u32 = 0x0000_0003;
    const SERVICE_RUNNING: u32 = 0x0000_0004;
    const SERVICE_STOPPED: u32 = 0x0000_0001;
    const SERVICE_ACCEPT_STOP: u32 = 0x0000_0001;
    const SERVICE_ACCEPT_SHUTDOWN: u32 = 0x0000_0004;
    const SERVICE_CONTROL_STOP: u32 = 0x0000_0001;
    const SERVICE_CONTROL_SHUTDOWN: u32 = 0x0000_0005;

    const WS_OVERLAPPED: u32 = 0x0000_0000;
    const WS_CAPTION: u32 = 0x00C0_0000;
    const WS_SYSMENU: u32 = 0x0008_0000;
    const WS_VISIBLE: u32 = 0x1000_0000;
    const WS_CHILD: u32 = 0x4000_0000;
    const WS_TABSTOP: u32 = 0x0001_0000;
    const WS_BORDER: u32 = 0x0080_0000;
    const ES_AUTOHSCROLL: u32 = 0x0080;
    const ES_PASSWORD: u32 = 0x0020;
    const BS_DEFPUSHBUTTON: u32 = 0x0001;
    const BS_PUSHBUTTON: u32 = 0x0000;
    const WM_CREATE: u32 = 0x0001;
    const WM_DESTROY: u32 = 0x0002;
    const WM_COMMAND: u32 = 0x0111;
    const WM_SETFONT: u32 = 0x0030;
    const CW_USEDEFAULT: i32 = i32::MIN;
    const SW_SHOW: i32 = 5;
    const DEFAULT_GUI_FONT: i32 = 17;
    const COLOR_WINDOW: usize = 5;
    const MB_OK: u32 = 0;
    const MB_ICONERROR: u32 = 0x10;
    const MB_ICONINFO: u32 = 0x40;

    const ID_EDIT_SERVER: isize = 101;
    const ID_EDIT_TOKEN: isize = 102;
    const ID_EDIT_SITE: isize = 103;
    const ID_EDIT_HOST: isize = 104;
    const ID_BTN_SAVE: isize = 201;
    const ID_BTN_CLOSE: isize = 202;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION: u32 = 20;
    const SW_SHOWNORMAL: i32 = 1;

    #[repr(C)]
    struct ServiceStatus {
        dw_service_type: u32,
        dw_current_state: u32,
        dw_controls_accepted: u32,
        dw_win32_exit_code: u32,
        dw_service_specific_exit_code: u32,
        dw_check_point: u32,
        dw_wait_hint: u32,
    }

    #[repr(C)]
    struct ServiceTableEntryW {
        lp_service_name: *const u16,
        lp_service_proc: Option<unsafe extern "system" fn(u32, *mut *mut u16)>,
    }

    #[repr(C)]
    struct WndClassExW {
        cb_size: u32,
        style: u32,
        lpfn_wnd_proc: Option<unsafe extern "system" fn(Hwnd, u32, usize, isize) -> isize>,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        h_instance: Hinstance,
        h_icon: Handle,
        h_cursor: Handle,
        hbr_background: Handle,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
        h_icon_sm: Handle,
    }

    #[repr(C)]
    struct Msg {
        hwnd: Hwnd,
        message: u32,
        w_param: usize,
        l_param: isize,
        time: u32,
        pt_x: i32,
        pt_y: i32,
    }

    type HandlerEx = Option<unsafe extern "system" fn(u32, u32, *mut c_void, *mut c_void) -> u32>;

    #[link(name = "advapi32")]
    extern "system" {
        fn StartServiceCtrlDispatcherW(lp_service_start_table: *const ServiceTableEntryW) -> i32;
        fn RegisterServiceCtrlHandlerExW(
            lp_service_name: *const u16,
            lp_handler_proc: HandlerEx,
            lp_context: *mut c_void,
        ) -> Handle;
        fn SetServiceStatus(
            h_service_status: Handle,
            lp_service_status: *const ServiceStatus,
        ) -> i32;
        fn OpenProcessToken(
            process_handle: Handle,
            desired_access: u32,
            token_handle: *mut Handle,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: Handle,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleW(lp_module_name: *const u16) -> Hinstance;
        fn GetCurrentProcess() -> Handle;
        fn CloseHandle(h_object: Handle) -> i32;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(
            hwnd: Hwnd,
            lp_operation: *const u16,
            lp_file: *const u16,
            lp_parameters: *const u16,
            lp_directory: *const u16,
            n_show_cmd: i32,
        ) -> isize;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn GetStockObject(i: i32) -> Handle;
    }

    #[link(name = "user32")]
    extern "system" {
        fn RegisterClassExW(lpwcx: *const WndClassExW) -> u16;
        fn CreateWindowExW(
            dw_ex_style: u32,
            lp_class_name: *const u16,
            lp_window_name: *const u16,
            dw_style: u32,
            x: i32,
            y: i32,
            n_width: i32,
            n_height: i32,
            hwnd_parent: Hwnd,
            h_menu: Hmenu,
            h_instance: Hinstance,
            lp_param: *mut c_void,
        ) -> Hwnd;
        fn ShowWindow(hwnd: Hwnd, n_cmd_show: i32) -> i32;
        fn GetMessageW(
            lp_msg: *mut Msg,
            hwnd: Hwnd,
            w_msg_filter_min: u32,
            w_msg_filter_max: u32,
        ) -> i32;
        fn TranslateMessage(lp_msg: *const Msg) -> i32;
        fn DispatchMessageW(lp_msg: *const Msg) -> isize;
        fn DefWindowProcW(hwnd: Hwnd, msg: u32, w_param: usize, l_param: isize) -> isize;
        fn PostQuitMessage(n_exit_code: i32);
        fn DestroyWindow(hwnd: Hwnd) -> i32;
        fn SendMessageW(hwnd: Hwnd, msg: u32, w_param: usize, l_param: isize) -> isize;
        fn GetDlgItem(hwnd: Hwnd, n_id_dlg_item: i32) -> Hwnd;
        fn GetWindowTextW(hwnd: Hwnd, lp_string: *mut u16, n_max_count: i32) -> i32;
        fn SetWindowTextW(hwnd: Hwnd, lp_string: *const u16) -> i32;
        fn MessageBoxW(hwnd: Hwnd, lp_text: *const u16, lp_caption: *const u16, u_type: u32)
            -> i32;
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    static STATUS_HANDLE: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

    unsafe fn report_status(state: u32, accepted: u32, exit_code: u32) {
        let handle = STATUS_HANDLE.load(Ordering::Acquire);
        if handle.is_null() {
            return;
        }
        let st = ServiceStatus {
            dw_service_type: SERVICE_WIN32_OWN_PROCESS,
            dw_current_state: state,
            dw_controls_accepted: accepted,
            dw_win32_exit_code: exit_code,
            dw_service_specific_exit_code: 0,
            dw_check_point: 0,
            dw_wait_hint: if state == SERVICE_RUNNING { 0 } else { 3000 },
        };
        let _ = SetServiceStatus(handle, &st);
    }

    unsafe extern "system" fn service_ctrl_handler(
        control: u32,
        _event_type: u32,
        _event_data: *mut c_void,
        _context: *mut c_void,
    ) -> u32 {
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                crate::STOP_REQUESTED.store(true, Ordering::Relaxed);
                report_status(SERVICE_STOP_PENDING, 0, 0);
                0
            }
            _ => 0,
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
        let name = wide(SERVICE_NAME);
        let handle = RegisterServiceCtrlHandlerExW(
            name.as_ptr(),
            Some(service_ctrl_handler),
            ptr::null_mut(),
        );
        if handle.is_null() {
            return;
        }
        STATUS_HANDLE.store(handle, Ordering::Release);
        report_status(SERVICE_START_PENDING, 0, 0);
        report_status(
            SERVICE_RUNNING,
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
            0,
        );

        while !crate::STOP_REQUESTED.load(Ordering::Relaxed) {
            crate::load_env_file();
            let mode = env::var("AGENT_MODE").unwrap_or_else(|_| "push".into());
            let ready = if mode == "pull" {
                env::var_os("PULL_TOKEN").is_some_and(|v| !v.is_empty())
            } else {
                env::var_os("SERVER_ADDR").is_some_and(|v| !v.is_empty())
                    && env::var_os("AGENT_TOKEN").is_some_and(|v| !v.is_empty())
            };
            if ready {
                if let Err(e) = crate::run_agent_loop() {
                    crate::log_service_warn(&format!("{e}"));
                }
            }
            for _ in 0..10 {
                if crate::STOP_REQUESTED.load(Ordering::Relaxed) {
                    break;
                }
                thread::sleep(Duration::from_secs(1));
            }
        }

        report_status(SERVICE_STOPPED, 0, 0);
    }

    pub fn run_service() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let name = wide(SERVICE_NAME);
        let table = [
            ServiceTableEntryW {
                lp_service_name: name.as_ptr(),
                lp_service_proc: Some(service_main),
            },
            ServiceTableEntryW {
                lp_service_name: ptr::null(),
                lp_service_proc: None,
            },
        ];
        // SAFETY: table is null-terminated as required by StartServiceCtrlDispatcherW.
        if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
            return Err(
                "StartServiceCtrlDispatcherW gagal (jalankan sebagai Windows Service)".into(),
            );
        }
        Ok(())
    }

    unsafe fn add_ctrl(
        parent: Hwnd,
        class: &str,
        text: &str,
        style: u32,
        rect: (i32, i32, i32, i32),
        id: isize,
        font: Handle,
    ) -> Hwnd {
        let cls = wide(class);
        let txt = wide(text);
        let hwnd = CreateWindowExW(
            0,
            cls.as_ptr(),
            txt.as_ptr(),
            WS_CHILD | WS_VISIBLE | style,
            rect.0,
            rect.1,
            rect.2,
            rect.3,
            parent,
            id as Hmenu,
            GetModuleHandleW(ptr::null()),
            ptr::null_mut(),
        );
        if !hwnd.is_null() && !font.is_null() {
            SendMessageW(hwnd, WM_SETFONT, font as usize, 1);
        }
        hwnd
    }

    unsafe fn read_field(parent: Hwnd, id: isize) -> String {
        let ctrl = GetDlgItem(parent, id as i32);
        if ctrl.is_null() {
            return String::new();
        }
        let mut buf = [0u16; 512];
        let len = GetWindowTextW(ctrl, buf.as_mut_ptr(), buf.len() as i32);
        String::from_utf16_lossy(&buf[..len.max(0) as usize])
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: Hwnd,
        msg: u32,
        w_param: usize,
        l_param: isize,
    ) -> isize {
        match msg {
            WM_CREATE => {
                let font = GetStockObject(DEFAULT_GUI_FONT);
                let existing = fs::read_to_string(default_env_path())
                    .map(|s| parse_env_map(&s))
                    .unwrap_or_default();
                let def_server = existing
                    .get("SERVER_ADDR")
                    .cloned()
                    .unwrap_or_else(|| "192.168.55.112:8082".to_string());
                let def_token = existing.get("AGENT_TOKEN").cloned().unwrap_or_default();
                let def_site = existing
                    .get("SITE")
                    .cloned()
                    .unwrap_or_else(|| "kantor".to_string());
                let def_host = existing
                    .get("MONITOR_HOST")
                    .cloned()
                    .or_else(|| env::var("COMPUTERNAME").ok())
                    .unwrap_or_default();

                add_ctrl(
                    hwnd,
                    "STATIC",
                    "Server Address (IP:Port):",
                    0,
                    (16, 16, 170, 20),
                    0,
                    font,
                );
                let s = add_ctrl(
                    hwnd,
                    "EDIT",
                    &def_server,
                    WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL,
                    (16, 38, 410, 24),
                    ID_EDIT_SERVER,
                    font,
                );
                SetWindowTextW(s, wide(&def_server).as_ptr());

                add_ctrl(
                    hwnd,
                    "STATIC",
                    "Agent Token (AGENT_TOKEN):",
                    0,
                    (16, 72, 220, 20),
                    0,
                    font,
                );
                add_ctrl(
                    hwnd,
                    "EDIT",
                    &def_token,
                    WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL | ES_PASSWORD,
                    (16, 94, 410, 24),
                    ID_EDIT_TOKEN,
                    font,
                );

                add_ctrl(hwnd, "STATIC", "Site:", 0, (16, 128, 120, 20), 0, font);
                add_ctrl(
                    hwnd,
                    "EDIT",
                    &def_site,
                    WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL,
                    (16, 150, 195, 24),
                    ID_EDIT_SITE,
                    font,
                );

                add_ctrl(hwnd, "STATIC", "Hostname:", 0, (230, 128, 120, 20), 0, font);
                add_ctrl(
                    hwnd,
                    "EDIT",
                    &def_host,
                    WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL,
                    (230, 150, 196, 24),
                    ID_EDIT_HOST,
                    font,
                );

                add_ctrl(
                    hwnd,
                    "BUTTON",
                    "Simpan && Jalankan Service",
                    WS_TABSTOP | BS_DEFPUSHBUTTON,
                    (16, 198, 210, 32),
                    ID_BTN_SAVE,
                    font,
                );
                add_ctrl(
                    hwnd,
                    "BUTTON",
                    "Tutup",
                    WS_TABSTOP | BS_PUSHBUTTON,
                    (240, 198, 100, 32),
                    ID_BTN_CLOSE,
                    font,
                );
                0
            }
            WM_COMMAND => {
                let id = (w_param & 0xFFFF) as isize;
                if id == ID_BTN_SAVE {
                    let srv = read_field(hwnd, ID_EDIT_SERVER);
                    let tok = read_field(hwnd, ID_EDIT_TOKEN);
                    let site = read_field(hwnd, ID_EDIT_SITE);
                    let host = read_field(hwnd, ID_EDIT_HOST);
                    let title = wide("AntiHWmonitoring Agent");
                    if srv.trim().is_empty() || tok.trim().len() < 24 {
                        let msg = wide(
                            "Isi Server Address (IP:Port) dan Agent Token minimal 24 karakter.",
                        );
                        MessageBoxW(hwnd, msg.as_ptr(), title.as_ptr(), MB_OK | MB_ICONERROR);
                        return 0;
                    }
                    if let Err(e) = save_config(&srv, &tok, &site, &host, "15") {
                        let detail = format!("{e}");
                        let text = if detail.contains("os error 5")
                            || detail.to_ascii_lowercase().contains("access is denied")
                        {
                            format!(
                                "Gagal menyimpan konfigurasi: memerlukan hak akses Administrator (Run as administrator).\n\nDetail: {detail}"
                            )
                        } else {
                            format!("Gagal menyimpan konfigurasi: {detail}")
                        };
                        let msg = wide(&text);
                        MessageBoxW(hwnd, msg.as_ptr(), title.as_ptr(), MB_OK | MB_ICONERROR);
                        return 0;
                    }
                    let _ = Command::new("sc").args(["stop", SERVICE_NAME]).output();
                    thread::sleep(Duration::from_millis(800));
                    let start = Command::new("sc").args(["start", SERVICE_NAME]).output();
                    let status_note = if start.as_ref().is_ok_and(|o| o.status.success()) {
                        "Konfigurasi disimpan dan service AntiHWmonitoringAgent dijalankan."
                    } else {
                        "Konfigurasi disimpan ke ProgramData\\AntiHWmonitoring\\agent.env."
                    };
                    let msg = wide(status_note);
                    MessageBoxW(hwnd, msg.as_ptr(), title.as_ptr(), MB_OK | MB_ICONINFO);
                    DestroyWindow(hwnd);
                    0
                } else if id == ID_BTN_CLOSE {
                    DestroyWindow(hwnd);
                    0
                } else {
                    DefWindowProcW(hwnd, msg, w_param, l_param)
                }
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, w_param, l_param),
        }
    }

    unsafe fn is_process_elevated() -> bool {
        let mut token: Handle = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevated: u32 = 0;
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TOKEN_ELEVATION,
            (&mut elevated as *mut u32).cast::<c_void>(),
            std::mem::size_of::<u32>() as u32,
            &mut ret_len,
        );
        let _ = CloseHandle(token);
        ok != 0 && elevated != 0
    }

    pub fn run_setup_gui() -> std::result::Result<(), Box<dyn std::error::Error>> {
        // SAFETY: Queries process elevation token, re-launches with UAC "runas" if needed,
        // and registers a standard Win32 window class with a modal message loop.
        unsafe {
            let skip_elevate = env::args().any(|a| a == "--no-elevate");
            if !is_process_elevated() && !skip_elevate {
                let exe = env::current_exe()?;
                let exe_w = wide(&exe.to_string_lossy());
                let verb = wide("runas");
                let params = wide("setup-gui --no-elevate");
                let rc = ShellExecuteW(
                    ptr::null_mut(),
                    verb.as_ptr(),
                    exe_w.as_ptr(),
                    params.as_ptr(),
                    ptr::null(),
                    SW_SHOWNORMAL,
                );
                if rc > 32 {
                    return Ok(());
                }
                let title = wide("AntiHWmonitoring Agent");
                let msg = wide(
                    "Konfigurasi memerlukan hak akses Administrator.\nKlik kanan 'AntiHWmonitoring Agent Setup' lalu pilih 'Run as administrator'.",
                );
                MessageBoxW(
                    ptr::null_mut(),
                    msg.as_ptr(),
                    title.as_ptr(),
                    MB_OK | MB_ICONERROR,
                );
                return Ok(());
            }
            let h_inst = GetModuleHandleW(ptr::null());
            let cls_name = wide("AntiHWmonitoringSetupClass");
            let wnd_title = wide("AntiHWmonitoring Agent v0.3.1 - Konfigurasi");
            let wc = WndClassExW {
                cb_size: std::mem::size_of::<WndClassExW>() as u32,
                style: 0,
                lpfn_wnd_proc: Some(wnd_proc),
                cb_cls_extra: 0,
                cb_wnd_extra: 0,
                h_instance: h_inst,
                h_icon: ptr::null_mut(),
                h_cursor: ptr::null_mut(),
                hbr_background: (COLOR_WINDOW + 1) as Handle,
                lpsz_menu_name: ptr::null(),
                lpsz_class_name: cls_name.as_ptr(),
                h_icon_sm: ptr::null_mut(),
            };
            RegisterClassExW(&wc);
            let hwnd = CreateWindowExW(
                0,
                cls_name.as_ptr(),
                wnd_title.as_ptr(),
                WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                460,
                290,
                ptr::null_mut(),
                ptr::null_mut(),
                h_inst,
                ptr::null_mut(),
            );
            if hwnd.is_null() {
                return Err("Gagal membuat jendela konfigurasi".into());
            }
            ShowWindow(hwnd, SW_SHOW);
            let mut msg = std::mem::zeroed::<Msg>();
            while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        Ok(())
    }
}

#[cfg(windows)]
pub use win32::{run_service, run_setup_gui};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_parse_and_format_roundtrip() {
        let raw = "# comment\nSERVER_ADDR=\"192.168.55.112:8082\"\nAGENT_TOKEN=abcdef1234567890abcdef1234\nBAD KEY=ignored\nSITE='kantor'\n";
        let map = parse_env_map(raw);
        assert_eq!(
            map.get("SERVER_ADDR").map(String::as_str),
            Some("192.168.55.112:8082")
        );
        assert_eq!(map.get("SITE").map(String::as_str), Some("kantor"));
        assert!(!map.contains_key("BAD KEY"));
        let encoded = format_env_map(&map);
        let decoded = parse_env_map(&encoded);
        assert_eq!(map, decoded);
    }
}
