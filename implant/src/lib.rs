mod imp;

use std::os::raw::c_void;

#[no_mangle]
pub extern "system" fn DllMain(_inst: *mut c_void, reason: u32, _res: *mut c_void) -> i32 {
    if reason == 1 {
        std::thread::spawn(|| imp::dll_entry());
    }
    1
}

// rundll32 entry, and the hollow() thread target. Blocks: rundll32 exits
// the process the moment this returns.
#[no_mangle]
pub extern "system" fn Run(_hwnd: *mut c_void, _inst: *mut c_void, _cmd: *mut u8, _show: u32) -> i32 {
    imp::dll_entry();
    0
}