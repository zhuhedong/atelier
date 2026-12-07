//! Cross-platform process RSS memory reader (Windows & macOS) + rolling FPS tracker.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Returns the current process Resident Set Size (working set) in megabytes.
pub fn current_process_rss_mb() -> f64 {
    #[cfg(windows)]
    {
        use std::mem::{size_of, zeroed};
        use windows_sys::Win32::System::ProcessStatus::{
            K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
        };
        use windows_sys::Win32::System::Threading::GetCurrentProcess;

        unsafe {
            let mut pmc: PROCESS_MEMORY_COUNTERS = zeroed();
            pmc.cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
            let ok = K32GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.cb);
            if ok != 0 {
                return pmc.WorkingSetSize as f64 / (1024.0 * 1024.0);
            }
        }
        0.0
    }
    #[cfg(target_os = "macos")]
    {
        unsafe {
            let mut usage: libc::rusage = std::mem::zeroed();
            if libc::getrusage(libc::RUSAGE_SELF, &mut usage) == 0 {
                // On macOS, ru_maxrss is in bytes.
                return usage.ru_maxrss as f64 / (1024.0 * 1024.0);
            }
        }
        0.0
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        0.0
    }
}

/// Returns the Resident Set Size (working set) in megabytes for an arbitrary process ID,
/// or `0.0` if the process cannot be inspected or has exited.
pub fn process_rss_mb(pid: u32) -> f64 {
    if pid == 0 {
        return 0.0;
    }
    if pid == std::process::id() {
        return current_process_rss_mb();
    }
    #[cfg(windows)]
    {
        use std::mem::{size_of, zeroed};
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::ProcessStatus::{
            K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
        };
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
        };

        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, 0, pid);
            if handle.is_null() {
                return 0.0;
            }
            let mut pmc: PROCESS_MEMORY_COUNTERS = zeroed();
            pmc.cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
            let ok = K32GetProcessMemoryInfo(handle, &mut pmc, pmc.cb);
            CloseHandle(handle);
            if ok != 0 {
                return pmc.WorkingSetSize as f64 / (1024.0 * 1024.0);
            }
        }
        0.0
    }
    #[cfg(target_os = "macos")]
    {
        use std::mem::{size_of, zeroed};
        unsafe {
            let mut info: libc::proc_taskinfo = zeroed();
            let ret = libc::proc_pidinfo(
                pid as libc::c_int,
                libc::PROC_PIDTASKINFO,
                0,
                (&mut info as *mut libc::proc_taskinfo).cast::<libc::c_void>(),
                size_of::<libc::proc_taskinfo>() as libc::c_int,
            );
            if ret == size_of::<libc::proc_taskinfo>() as libc::c_int {
                return info.pti_resident_size as f64 / (1024.0 * 1024.0);
            }
        }
        0.0
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = pid;
        0.0
    }
}

/// Rolling 1-second frame rate estimator.
#[derive(Default)]
pub struct FpsCounter {
    stamps: VecDeque<Instant>,
}

impl FpsCounter {
    pub fn tick(&mut self) -> f32 {
        let now = Instant::now();
        self.stamps.push_back(now);
        let cutoff = now.checked_sub(Duration::from_secs(1)).unwrap_or(now);
        while let Some(&front) = self.stamps.front() {
            if front < cutoff {
                self.stamps.pop_front();
            } else {
                break;
            }
        }
        self.stamps.len() as f32
    }

    pub fn current(&self) -> f32 {
        self.stamps.len() as f32
    }
}
