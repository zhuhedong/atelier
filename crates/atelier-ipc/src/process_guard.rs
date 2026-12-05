//! OS-level orphan-process guard for Sidecar child processes:
//! - Windows: assigns child process to a Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
//!   so even a hard kill of the Host guarantees zero zombie Sidecar processes.
//! - macOS/Unix: keeps an inherited stdin pipe open; Sidecar exits cleanly on stdin EOF.

use std::process::Child;

pub struct SidecarProcessGuard {
    child: Child,
    #[cfg(windows)]
    job_handle: windows_sys::Win32::Foundation::HANDLE,
}

// SAFETY: The raw Windows HANDLE is exclusively owned by `SidecarProcessGuard` and closed on Drop.
unsafe impl Send for SidecarProcessGuard {}

impl SidecarProcessGuard {
    pub fn attach(child: Child) -> Self {
        #[cfg(windows)]
        {
            let job_handle = attach_windows_job(&child);
            Self { child, job_handle }
        }
        #[cfg(not(windows))]
        {
            Self { child }
        }
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        self.child.try_wait()
    }
}

impl Drop for SidecarProcessGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        #[cfg(windows)]
        {
            if !self.job_handle.is_null() {
                unsafe {
                    windows_sys::Win32::Foundation::CloseHandle(self.job_handle);
                }
            }
        }
    }
}

#[cfg(windows)]
fn attach_windows_job(child: &Child) -> windows_sys::Win32::Foundation::HANDLE {
    use std::mem::{size_of, zeroed};
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };

    unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if job.is_null() {
            return std::ptr::null_mut();
        }
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const _,
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        if ok == 0 {
            CloseHandle(job);
            return std::ptr::null_mut();
        }
        let proc_handle = child.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
        if AssignProcessToJobObject(job, proc_handle) == 0 {
            // May fail in nested non-breakaway job environments; fall back gracefully to Drop kill.
            CloseHandle(job);
            return std::ptr::null_mut();
        }
        job
    }
}
