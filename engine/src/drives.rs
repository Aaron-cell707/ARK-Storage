// Read-only local drive enumeration (no writes, no admin, no network).
use serde::Serialize;
use std::{io, os::windows::ffi::OsStrExt, path::Path};
use windows_sys::Win32::Storage::FileSystem::{
    GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW, QueryDosDeviceW,
};

// Win32 DRIVE_* values (Win32::System::WindowsProgramming is not enabled in this build).
const DRIVE_REMOVABLE: u32 = 2;
const DRIVE_FIXED: u32 = 3;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DriveInfo {
    pub letter: String,
    pub drive_type: String,
    pub is_subst: bool,
    pub fs_name: Option<String>,
    pub volume_serial: Option<u32>,
    pub total_bytes: Option<u64>,
    pub free_bytes: Option<u64>,
    pub used_bytes: Option<u64>,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// Queries the first DOS device target for a device name such as `"X:"`.
fn query_dos_device(device: &str) -> Option<String> {
    let w = wide(device);
    let mut buf = vec![0u16; 1024];
    let n = unsafe { QueryDosDeviceW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if n == 0 {
        return None;
    }
    let n = (n as usize).min(buf.len());
    let end = buf[..n].iter().position(|&c| c == 0).unwrap_or(n);
    Some(String::from_utf16_lossy(&buf[..end]))
}

/// Returns (file system name, 32-bit volume serial) from GetVolumeInformationW.
fn volume_info(root: &str) -> (Option<String>, Option<u32>) {
    let w = wide(root);
    let mut fsbuf = vec![0u16; 64];
    let mut serial: u32 = 0;
    let ok = unsafe {
        GetVolumeInformationW(
            w.as_ptr(),
            std::ptr::null_mut(),
            0,
            &mut serial,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            fsbuf.as_mut_ptr(),
            fsbuf.len() as u32,
        )
    };
    if ok == 0 {
        return (None, None);
    }
    let end = fsbuf.iter().position(|&c| c == 0).unwrap_or(fsbuf.len());
    (Some(String::from_utf16_lossy(&fsbuf[..end])), Some(serial))
}

/// Returns (total_bytes, free_bytes) for the volume containing `path`.
pub fn volume_space(path: &Path) -> io::Result<(u64, u64)> {
    let w: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut total: u64 = 0;
    let mut free: u64 = 0;
    let ok = unsafe { GetDiskFreeSpaceExW(w.as_ptr(), std::ptr::null_mut(), &mut total, &mut free) };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok((total, free))
    }
}

/// Volume serial for a drive root such as `"E:\\"` (same value for subst mappings of one volume).
pub fn volume_serial_for_root(root: &str) -> Option<u32> {
    volume_info(root).1
}

/// (file system name, 32-bit volume serial) for the volume of a normalized display path such as `"D:\\Projects"`.
pub fn volume_fs_and_serial(display_path: &str) -> (Option<String>, Option<u32>) {
    if display_path.len() < 2 {
        return (None, None);
    }
    volume_info(&format!("{}\\", &display_path[..2]))
}

/// Enumerates local fixed and removable drives (A–Z). Query failures yield `None` fields, never a panic.
pub fn list_drives() -> Vec<DriveInfo> {
    let mask = unsafe { GetLogicalDrives() };
    let mut out = Vec::new();
    for bit in 0..26u32 {
        if mask & (1 << bit) == 0 {
            continue;
        }
        let ch = (b'A' + bit as u8) as char;
        let root = format!("{ch}:\\");
        let w = wide(&root);
        let t = unsafe { GetDriveTypeW(w.as_ptr()) };
        let drive_type = match t {
            DRIVE_FIXED => "fixed",
            DRIVE_REMOVABLE => "removable",
            _ => continue,
        };
        let device = format!("{ch}:");
        let is_subst = match query_dos_device(&device) {
            Some(target) => target.starts_with("\\??\\"),
            None => false,
        };
        let (fs_name, volume_serial) = volume_info(&root);
        let (total_bytes, free_bytes) = match volume_space(Path::new(&root)) {
            Ok((t, f)) => (Some(t), Some(f)),
            Err(_) => (None, None),
        };
        let used_bytes = match (total_bytes, free_bytes) {
            (Some(t), Some(f)) => Some(t.saturating_sub(f)),
            _ => None,
        };
        out.push(DriveInfo {
            letter: root,
            drive_type: drive_type.to_string(),
            is_subst,
            fs_name,
            volume_serial,
            total_bytes,
            free_bytes,
            used_bytes,
        });
    }
    out
}