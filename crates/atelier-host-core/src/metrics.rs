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
