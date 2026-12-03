# Architecture

Two components, one protocol. They are versioned together because they share
`VER`, the frame layout, and every slot offset.

## Implant (`implant/`)

A single crate producing three artifacts: a `cdylib`, an `.exe`, and an
exported `Run` for `rundll32`.

Entry points:

- `main` → `imp::entry` for the exe
- `DllMain` spawns `imp::dll_entry` on load
- `Run` blocks in `imp::dll_entry`, because `rundll32` tears the process down
  the moment it returns

`STARTED` is a `swap` guard so only the first entry path in a process starts a
loop.

## Server (`server/`)

Single-file, stdlib plus `cryptography`. SQLite for state, threads for listeners,
Tkinter for the console, `--headless` for a terminal.

Tables: `tenants`, `operators`, `grants`, `audit`, `agents`, `artifacts`. Every
mutation is written to `audit`.

## Flow

1. `entry` loads the CFG slot, checks for the marker in `argv`.
2. No marker → sandbox triage. Sandboxed runs return without installing.
3. Jittered sleep, then `install` copies itself into the drop directory under a
   random `<stem>_<8 chars>` name, timestomped.
4. `persist` writes Run key, Startup shortcut, COM hijack, user logon task, and
   with admin also an IFEO debugger and a SYSTEM onstart task.
5. The new copy is spawned detached and the old path is reaped after 60s.
6. `run_loop` registers, negotiates transport from the server's reply, then
   polls for commands.

## Command surface

`pwd cd ls cat ps sysinfo download upload kill persist reinstall regen inject
hollow sleep killbeacon uninstall`, plus shell fallthrough on anything
unrecognised.

`sysinfo` and `ls` output is truncated at `MAX_BODY`. `download` streams in
`CHUNK` slices, driven by the console resending with the next offset. `upload`
takes hex in ~32 KiB steps.

## Injection

`inject <pid> [dll]` writes a `LoadLibraryA` stub into the target and starts it
on a thread. `NtAllocateVirtualMemory`, `NtWriteVirtualMemory`,
`NtProtectVirtualMemory` and `NtCreateThreadEx` are tried first via direct
syscalls with SSNs read out of `ntdll` stubs, falling back to the Win32
equivalents.

## Hollowing

`hollow [target]` reads its own image, validates the PE and machine type,
`CreateProcessW` suspended on the target, unmaps the original section, allocates
at the preferred base, writes headers and sections, applies base relocations,
restores section protections, repoints `PEB->ImageBaseAddress`, rewrites the
`RTL_USER_PROCESS_PARAMETERS` command line to `<self> <marker>`, sets RIP to the
entry point, and resumes.

For a DLL image the entry is the `Run` export, not `DllMain`, so a hollowed DLL
never needs loader work.

## Polymorphism

`regen` on a timer between 5 and 15 minutes, plus on demand. It re-reads its own
image, generates a fresh 32-byte key, picks a random variant, re-encrypts the
PSK and zone into the blob slot, randomises the PE timestamp and checksum,
appends 0–2047 bytes of padding, writes a new drop, persists, and hands off.

`regenerate` patches the copy on disk, never the running mapping.

## Triage

`dbg` checks `PEB->BeingDebugged`, `NtGlobalFlag`, `CheckRemoteDebuggerPresent`,
`CloseHandle` invalidity, all four hardware breakpoint registers, and an `rdtsc`
delta across a 10ms sleep.

`sandbox` adds uptime under 10 minutes, RAM under 2 GiB, `C:` under 60 GiB,
known hypervisor DLLs, `sandbox`/`wdagutilityaccount` usernames, and a 3-second
tick delta check.

## Evasion

`blind` patches `AmsiScanBuffer` to return `AMSI_RESULT_CLEAN`, `AmsiOpenSession`
to `xor eax, eax; ret`, and `EtwEventWrite`/`EtwEventWriteFull` to the same.
`blind` runs before the loop on every live path.

API resolution is by FNV-1a hash walk over the PEB module list and export
tables. No `GetProcAddress` string lookups at startup, no import table entries
for the interesting calls.

## Persistence matrix

| method | privilege | survives reboot |
|--------|-----------|-----------------|
| HKCU Run | user | yes |
| Startup .lnk | user | yes |
| COM CLSID hijack | user | on load |
| onlogon task | user | yes |
| IFEO debugger | admin | on launch of target |
| SYSTEM onstart task | admin | yes |
| systemd user unit | linux | yes |
| crontab `@reboot` | linux | yes |
| `.bashrc` guard | linux | on shell |

## Server routing

Host header, then SNI, then PSK trial. Per-tenant TLS contexts are cached and
dropped when the zone changes.

## Limitations

- Hollowing is Windows-only and same-arch.
- DNS transport has no delivery guarantee; a dropped poll just retries once and
  gives up on that cycle.
- `uninstall` shells out to `timeout`/`del` and `crontab`; neither is atomic.
- No mutual auth beyond the PSK. Anyone holding it can forge frames.