use std::ffi::OsStr;
use std::io::Write;
use std::os::windows::ffi::OsStrExt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalClock {
    pub month: u16,
    pub day: u16,
    pub second_of_day: u32,
}

pub fn local_clock() -> Option<LocalClock> {
    #[repr(C)]
    #[derive(Default)]
    struct SystemTime {
        year: u16,
        month: u16,
        day_of_week: u16,
        day: u16,
        hour: u16,
        minute: u16,
        second: u16,
        milliseconds: u16,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetLocalTime(out: *mut SystemTime);
    }
    let mut t = SystemTime::default();
    unsafe { GetLocalTime(&mut t) };
    Some(LocalClock {
        month: t.month,
        day: t.day,
        second_of_day: u32::from(t.hour) * 3600 + u32::from(t.minute) * 60 + u32::from(t.second),
    })
}

pub fn is_admin() -> bool {
    #[link(name = "shell32")]
    extern "system" {
        fn IsUserAnAdmin() -> i32;
    }
    unsafe { IsUserAnAdmin() != 0 }
}

/// Runs the console under a second copy of this executable that has the
/// administrator token. Returns once the UAC prompt was accepted; the caller
/// exits because the elevated copy owns a window of its own.
pub fn run_as_admin(args: &[&str]) -> Result<(), String> {
    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(
            hwnd: *mut std::ffi::c_void,
            operation: *const u16,
            file: *const u16,
            parameters: *const u16,
            directory: *const u16,
            show: i32,
        ) -> isize;
    }
    let exe = std::env::current_exe().map_err(|e| format!("не найден путь к программе: {e}"))?;
    let wide = |s: &OsStr| -> Vec<u16> { s.encode_wide().chain(Some(0)).collect() };
    let operation = wide(OsStr::new("runas"));
    let file = wide(exe.as_os_str());
    let parameters = wide(OsStr::new(&args.join(" ")));
    crate::effects::check("UAC", &exe).map_err(|e| e.to_string())?;
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            operation.as_ptr(),
            file.as_ptr(),
            parameters.as_ptr(),
            std::ptr::null(),
            1,
        )
    };
    if result > 32 {
        return Ok(());
    }
    Err(match result {
        5 => "Windows отказала в повышении прав (код 5).".to_string(),
        1223 => "Запрос прав администратора отменён.".to_string(),
        code => format!("Не удалось запустить программу от имени администратора (код {code})."),
    })
}

pub fn press_enter() {
    print!("Нажмите Enter, чтобы продолжить...");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
}
