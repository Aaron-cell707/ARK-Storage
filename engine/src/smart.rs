//! Milestone D1: 原生 Windows NVMe SMART 硬件探针与写入量健康预警内核（`smart.rs`）。
//!
//! - 纯 Rust 解析 NVMe 1.4 Health Log Page (0x02)，无驱动、无外装工具、零新依赖；
//! - 普通权限只读枚举物理磁盘基础信息（型号 / 固件 / 序列号 / 总线 / 容量 / 盘符映射）；
//! - 需要 `GENERIC_READ` 时通过 `IOCTL_STORAGE_QUERY_PROPERTY` 读取 NVMe 健康日志；
//! - 历史样本追加到 `<history_dir>\smart-history.jsonl`（最多 1000 行），配置保存在 `smart-config.json`；
//! - 单次 UAC 采样与计划任务创建/删除只能通过用户显式触发的 CLI / API 调用，测试注入 `MockSmartBackend`。

use crate::history::HistoryConfig;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_CANCELLED, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, GENERIC_READ, HANDLE,
        INVALID_HANDLE_VALUE, WAIT_TIMEOUT,
    },
    Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING},
    System::IO::DeviceIoControl,
    System::Threading::{GetExitCodeProcess, TerminateProcess, WaitForSingleObject},
    UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW},
};

// ---------------------------------------------------------------------------
// 公共常量（微软官方 winioctl.h / NVMe 1.4 规范）
// ---------------------------------------------------------------------------

pub const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
pub const IOCTL_STORAGE_GET_DEVICE_NUMBER: u32 = 0x002D_1080;
pub const IOCTL_DISK_GET_LENGTH_INFO: u32 = 0x0007_405C;
pub const STORAGE_DEVICE_PROPERTY: u32 = 0;
pub const STORAGE_ADAPTER_PROTOCOL_SPECIFIC_PROPERTY: u32 = 49;
pub const STORAGE_DEVICE_PROTOCOL_SPECIFIC_PROPERTY: u32 = 50;
pub const PROTOCOL_TYPE_NVME: u32 = 3;
pub const NVME_DATA_TYPE_LOG_PAGE: u32 = 2;
pub const NVME_LOG_PAGE_HEALTH_INFO: u32 = 0x02;
/// NVMe 规范：1 data unit = 1000 × 512 B = 512,000 B。
pub const NVME_DATA_UNIT_BYTES: u128 = 512_000;

pub const SMART_SAMPLE_SCHEMA: &str = "ark-smart-sample";
pub const SMART_SAMPLE_SCHEMA_VERSION: u32 = 1;
pub const MAX_SMART_HISTORY_LINES: usize = 1000;
pub const SMART_HISTORY_POINTS: usize = 60;
pub const SMART_TASK_NAME: &str = "ARK-Storage-SmartProbe";
const SMART_DAY_MS: u64 = 24 * 60 * 60 * 1000;
const ELEVATED_WAIT_TIMEOUT_MS: u32 = 30_000;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const SW_HIDE: i32 = 0;
const WAIT_OBJECT_0: u32 = 0;

static SNONCE: AtomicU64 = AtomicU64::new(0);

fn epoch_ms_u64() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn new_nonce() -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let c = SNONCE.fetch_add(1, Ordering::Relaxed);
    format!("{:x}{:x}", now, (std::process::id() as u64) << 16 | (c & 0xffff))
}

// ---------------------------------------------------------------------------
// NVMe 1.4 Health Log Page (0x02) 纯函数解析器
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NvmeHealthMetrics {
    pub critical_warning: u8,
    pub temperature_kelvin: u16,
    pub temperature_c: Option<i32>,
    pub available_spare_pct: u8,
    pub available_spare_threshold_pct: u8,
    pub percentage_used: u8,
    pub health_remaining_pct: u8,
    pub data_units_read: u128,
    pub host_read_bytes: u64,
    pub data_units_written: u128,
    pub host_write_bytes: u64,
    pub power_cycles: u64,
    pub power_on_hours: u64,
    pub unsafe_shutdowns: u64,
    pub media_errors: u64,
    pub error_log_entries: u64,
}

fn read_le_u128(buf: &[u8; 512], start: usize) -> u128 {
    let mut b = [0u8; 16];
    b.copy_from_slice(&buf[start..start + 16]);
    u128::from_le_bytes(b)
}

/// 解析标准 512 字节 NVMe 1.4 Health Information Log Page (Log Identifier 0x02)。
pub fn parse_nvme_health_log(buf: &[u8; 512]) -> NvmeHealthMetrics {
    let critical_warning = buf[0];
    let temperature_kelvin = u16::from_le_bytes([buf[1], buf[2]]);
    let temperature_c = if (150..=450).contains(&temperature_kelvin) { Some(temperature_kelvin as i32 - 273) } else { None };
    let available_spare_pct = buf[3];
    let available_spare_threshold_pct = buf[4];
    let percentage_used = buf[5];
    let health_remaining_pct = 100u8.saturating_sub(percentage_used);
    let data_units_read = read_le_u128(buf, 32);
    let host_read_bytes = data_units_read.saturating_mul(NVME_DATA_UNIT_BYTES).min(u64::MAX as u128) as u64;
    let data_units_written = read_le_u128(buf, 48);
    let host_write_bytes = data_units_written.saturating_mul(NVME_DATA_UNIT_BYTES).min(u64::MAX as u128) as u64;
    let clamp_u64 = |v: u128| v.min(u64::MAX as u128) as u64;
    NvmeHealthMetrics {
        critical_warning,
        temperature_kelvin,
        temperature_c,
        available_spare_pct,
        available_spare_threshold_pct,
        percentage_used,
        health_remaining_pct,
        data_units_read,
        host_read_bytes,
        data_units_written,
        host_write_bytes,
        power_cycles: clamp_u64(read_le_u128(buf, 112)),
        power_on_hours: clamp_u64(read_le_u128(buf, 128)),
        unsafe_shutdowns: clamp_u64(read_le_u128(buf, 144)),
        media_errors: clamp_u64(read_le_u128(buf, 160)),
        error_log_entries: clamp_u64(read_le_u128(buf, 176)),
    }
}

// ---------------------------------------------------------------------------
// 物理磁盘枚举与只读探针
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhysicalDiskSample {
    pub disk_key: String,
    pub physical_drive: u32,
    pub model: String,
    pub firmware: String,
    pub serial: String,
    pub bus_type: String,
    pub bus_type_code: u32,
    pub size_bytes: Option<u64>,
    pub drives: Vec<String>,
    pub requires_admin: bool,
    pub nvme: Option<NvmeHealthMetrics>,
    pub probe_note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartSample {
    pub schema: String,
    pub schema_version: u32,
    pub timestamp_ms: u64,
    pub elevated: bool,
    pub disks: Vec<PhysicalDiskSample>,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn close_handle(h: HANDLE) {
    if h != INVALID_HANDLE_VALUE && !h.is_null() {
        CloseHandle(h);
    }
}

fn open_path(path: &str, access: u32) -> Result<HANDLE, u32> {
    let w = wide(path);
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        Err(unsafe { GetLastError() })
    } else {
        Ok(h)
    }
}

#[repr(C)]
#[derive(Default, Copy, Clone)]
#[allow(dead_code)]
struct DeviceNumber {
    device_type: u32,
    device_number: u32,
    partition_number: u32,
}

fn query_device_number(h: HANDLE) -> Option<DeviceNumber> {
    let mut dn = DeviceNumber::default();
    let mut returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            h,
            IOCTL_STORAGE_GET_DEVICE_NUMBER,
            std::ptr::null(),
            0,
            &mut dn as *mut DeviceNumber as *mut core::ffi::c_void,
            std::mem::size_of::<DeviceNumber>() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok != 0 {
        Some(dn)
    } else {
        None
    }
}

/// 建立 `physical_drive_index -> Vec<盘符根>` 映射（例如 `0 -> ["C:\\", "D:\\"]`）。
fn map_drives_to_physical_disks() -> BTreeMap<u32, Vec<String>> {
    let mut map: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    for letter in b'C'..=b'Z' {
        let device_path = format!("\\\\.\\{}:", letter as char);
        let Ok(h) = open_path(&device_path, 0) else { continue };
        if let Some(dn) = query_device_number(h) {
            map.entry(dn.device_number).or_default().push(format!("{}:\\", letter as char));
        }
        unsafe { close_handle(h) };
    }
    for v in map.values_mut() {
        v.sort();
    }
    map
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let b = buf.get(off..off + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// 读取缓冲区 `off` 处的以 NUL 结尾的 ASCII 字符串。
fn read_cstr(buf: &[u8], off: usize) -> String {
    if off == 0 || off >= buf.len() {
        return String::new();
    }
    let end = buf[off..].iter().position(|&b| b == 0).map(|p| off + p).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[off..end]).trim().to_string()
}

fn collapse_spaces(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn bus_type_name(code: u32) -> String {
    match code {
        0 => "Unknown".to_string(),
        1 => "SCSI".to_string(),
        2 => "ATAPI".to_string(),
        3 => "ATA".to_string(),
        4 => "1394".to_string(),
        5 => "SSA".to_string(),
        6 => "Fibre".to_string(),
        7 => "USB".to_string(),
        8 => "RAID".to_string(),
        9 => "iSCSI".to_string(),
        10 => "SAS".to_string(),
        11 => "SATA".to_string(),
        12 => "SD".to_string(),
        13 => "MMC".to_string(),
        14 => "Virtual".to_string(),
        15 => "FileBackedVirtual".to_string(),
        16 => "Spaces".to_string(),
        17 => "NVMe".to_string(),
        18 => "SCM".to_string(),
        19 => "UFS".to_string(),
        other => format!("BusType({other})"),
    }
}

struct DeviceDescriptorInfo {
    model: String,
    firmware: String,
    serial: String,
    bus_type_code: u32,
}

fn query_device_descriptor(h: HANDLE) -> Result<DeviceDescriptorInfo, u32> {
    // STORAGE_PROPERTY_QUERY { PropertyId: StorageDeviceProperty(0), QueryType: PropertyStandardQuery(0), AdditionalParameters[1] }
    let mut query = [0u8; 12];
    query[0..4].copy_from_slice(&STORAGE_DEVICE_PROPERTY.to_le_bytes());
    query[4..8].copy_from_slice(&0u32.to_le_bytes());
    let mut out = [0u8; 1024];
    let mut returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            h,
            IOCTL_STORAGE_QUERY_PROPERTY,
            query.as_ptr() as *const core::ffi::c_void,
            query.len() as u32,
            out.as_mut_ptr() as *mut core::ffi::c_void,
            out.len() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(unsafe { GetLastError() });
    }
    let len = out.len();
    let vendor_off = read_u32_le(&out[..len], 12).unwrap_or(0) as usize;
    let product_off = read_u32_le(&out[..len], 16).unwrap_or(0) as usize;
    let revision_off = read_u32_le(&out[..len], 20).unwrap_or(0) as usize;
    let serial_off = read_u32_le(&out[..len], 24).unwrap_or(0) as usize;
    let bus_type_code = read_u32_le(&out[..len], 28).unwrap_or(0);
    let vendor = read_cstr(&out[..len], vendor_off);
    let product = read_cstr(&out[..len], product_off);
    let model = collapse_spaces(&format!("{vendor} {product}"));
    let firmware = read_cstr(&out[..len], revision_off);
    let serial = collapse_spaces(&read_cstr(&out[..len], serial_off));
    Ok(DeviceDescriptorInfo { model, firmware, serial, bus_type_code })
}

fn query_disk_length(h: HANDLE) -> Option<u64> {
    let mut length: i64 = 0;
    let mut returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            h,
            IOCTL_DISK_GET_LENGTH_INFO,
            std::ptr::null(),
            0,
            &mut length as *mut i64 as *mut core::ffi::c_void,
            std::mem::size_of::<i64>() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok != 0 && length >= 0 {
        Some(length as u64)
    } else {
        None
    }
}

/// `STORAGE_PROTOCOL_SPECIFIC_DATA` 为 10 个 `u32`（40 字节），
/// `IOCTL_STORAGE_QUERY_PROPERTY` 缓冲为 `8 (STORAGE_PROPERTY_QUERY) + 40 (SPSD) + 512 (Health Log)` = 560 字节。
pub const NVME_HEALTH_IOCTL_BUFFER_LEN: usize = 8 + 40 + 512;
/// NVMe Health Log 在 `STORAGE_PROTOCOL_SPECIFIC_DATA` 之后的预期偏移（等于 `sizeof(STORAGE_PROTOCOL_SPECIFIC_DATA)`）。
pub const NVME_HEALTH_PROTOCOL_DATA_OFFSET: u32 = 40;

/// 构造 560 字节 `IOCTL_STORAGE_QUERY_PROPERTY` NVMe Health Log 请求缓冲：
/// `[0..8)` = `STORAGE_PROPERTY_QUERY { PropertyId, QueryType=0 }`；
/// `[8..48)` = `STORAGE_PROTOCOL_SPECIFIC_DATA`（40 字节，`ProtocolDataOffset = 40`、`ProtocolDataLength = 512`）；
/// `[48..560)` = 协议数据区（请求阶段为 0，`DeviceIoControl` 返回时由驱动填充）。
fn build_nvme_health_request(property_id: u32) -> [u8; NVME_HEALTH_IOCTL_BUFFER_LEN] {
    let mut buf = [0u8; NVME_HEALTH_IOCTL_BUFFER_LEN];
    buf[0..4].copy_from_slice(&property_id.to_le_bytes());
    buf[4..8].copy_from_slice(&0u32.to_le_bytes()); // PropertyStandardQuery
    buf[8..12].copy_from_slice(&PROTOCOL_TYPE_NVME.to_le_bytes());
    buf[12..16].copy_from_slice(&NVME_DATA_TYPE_LOG_PAGE.to_le_bytes());
    buf[16..20].copy_from_slice(&NVME_LOG_PAGE_HEALTH_INFO.to_le_bytes());
    buf[20..24].copy_from_slice(&0u32.to_le_bytes()); // ProtocolDataRequestSubValue
    buf[24..28].copy_from_slice(&NVME_HEALTH_PROTOCOL_DATA_OFFSET.to_le_bytes()); // ProtocolDataOffset = 40
    buf[28..32].copy_from_slice(&512u32.to_le_bytes()); // ProtocolDataLength
    // [32..48) FixedProtocolReturnData + ProtocolDataRequestSubValue2..4 全 0
    buf
}

/// 从 `STORAGE_PROTOCOL_DATA_DESCRIPTOR` 响应（560 字节，SPSD 位于偏移 8）切出 512 字节 Health Log 并解析；
/// 同时兼容裸 SPSD（偏移 0）布局。`ProtocolDataOffset` 不得小于 40。
fn parse_nvme_health_response(buf: &[u8]) -> Result<NvmeHealthMetrics, String> {
    let out_len = buf.len();
    for base in [8usize, 0usize] {
        if base + 24 > out_len {
            continue;
        }
        let Some(proto) = read_u32_le(buf, base) else { continue };
        if proto != PROTOCOL_TYPE_NVME {
            continue;
        }
        let Some(data_offset) = read_u32_le(buf, base + 16) else { continue };
        let Some(data_length) = read_u32_le(buf, base + 20) else { continue };
        if data_length < 512 {
            return Err(format!("NVMe 健康日志长度不足（ProtocolDataLength={data_length}）"));
        }
        let start = base.saturating_add(data_offset as usize);
        if data_offset < NVME_HEALTH_PROTOCOL_DATA_OFFSET || start.checked_add(512).map_or(true, |end| end > out_len) {
            return Err(format!("NVMe 健康日志偏移越界（ProtocolDataOffset={data_offset}, ProtocolDataLength={data_length}）"));
        }
        let mut log = [0u8; 512];
        log.copy_from_slice(&buf[start..start + 512]);
        return Ok(parse_nvme_health_log(&log));
    }
    Err(format!("NVMe 健康日志响应格式异常（返回 {} 字节，未找到协议数据描述符）", out_len))
}

/// 发送一次 `IOCTL_STORAGE_QUERY_PROPERTY`（`property_id` = 49 或 50）读取 NVMe Health Log Page。
///
/// 输入与输出均为 **560 字节**：`[STORAGE_PROPERTY_QUERY 8B][STORAGE_PROTOCOL_SPECIFIC_DATA 40B][协议数据 512B]`；
/// 返回值按 `STORAGE_PROTOCOL_DATA_DESCRIPTOR` 偏移 8 处的 `ProtocolDataOffset`（预期 40）与
/// `ProtocolDataLength >= 512` 切出 512 字节日志。
fn query_nvme_health_once(h: HANDLE, property_id: u32) -> Result<NvmeHealthMetrics, String> {
    let input = build_nvme_health_request(property_id);
    let mut out = [0u8; NVME_HEALTH_IOCTL_BUFFER_LEN];
    let mut returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            h,
            IOCTL_STORAGE_QUERY_PROPERTY,
            input.as_ptr() as *const core::ffi::c_void,
            input.len() as u32,
            out.as_mut_ptr() as *mut core::ffi::c_void,
            out.len() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(format!("Win32={}", unsafe { GetLastError() }));
    }
    // 驱动返回字节数可能小于缓冲总长；为 0 时按完整 560 字节解析，越界由 parse 兜底拒绝。
    let resp_len = if returned == 0 { out.len() } else { (returned as usize).min(out.len()) };
    parse_nvme_health_response(&out[..resp_len])
}

/// 先试 `StorageAdapterProtocolSpecificProperty (49)`，失败后回退 `StorageDeviceProtocolSpecificProperty (50)`。
fn query_nvme_health(h: HANDLE) -> Result<NvmeHealthMetrics, String> {
    match query_nvme_health_once(h, STORAGE_ADAPTER_PROTOCOL_SPECIFIC_PROPERTY) {
        Ok(m) => Ok(m),
        Err(e1) => match query_nvme_health_once(h, STORAGE_DEVICE_PROTOCOL_SPECIFIC_PROPERTY) {
            Ok(m) => Ok(m),
            Err(e2) => Err(format!("Adapter(49) 查询失败: {e1}；Device(50) 查询失败: {e2}")),
        },
    }
}

fn sanitize_disk_key_part(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace() && !c.is_control()).collect::<String>().to_uppercase()
}

/// 只读枚举物理磁盘 `\\.\PhysicalDrive0..15`：基础信息（普通权限）+ 可用时的 NVMe SMART 健康日志
/// （需要 `GENERIC_READ`）。不写注册表、不改系统状态、不请求提权。
pub fn probe_physical_disks() -> SmartSample {
    let drive_map = map_drives_to_physical_disks();
    let mut disks: Vec<PhysicalDiskSample> = Vec::new();
    for idx in 0u32..16 {
        let path = format!("\\\\.\\PhysicalDrive{idx}");
        let mut requires_admin = false;
        let mut has_read = true;
        let h = match open_path(&path, GENERIC_READ) {
            Ok(h) => h,
            Err(code) => {
                if code == ERROR_ACCESS_DENIED {
                    requires_admin = true;
                    has_read = false;
                    match open_path(&path, 0) {
                        Ok(h) => h,
                        Err(code2) => {
                            if code2 == ERROR_FILE_NOT_FOUND || code2 == ERROR_PATH_NOT_FOUND {
                                continue;
                            }
                            continue;
                        }
                    }
                } else if code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND {
                    continue;
                } else {
                    continue;
                }
            }
        };
        let mut probe_note: Option<String> = None;
        let info = match query_device_descriptor(h) {
            Ok(i) => i,
            Err(code) => {
                probe_note = Some(format!("读取设备描述失败（Win32={code}）"));
                DeviceDescriptorInfo { model: String::new(), firmware: String::new(), serial: String::new(), bus_type_code: 0 }
            }
        };
        let size_bytes = if has_read { query_disk_length(h) } else { None };
        let nvme = if has_read && (info.bus_type_code == 17 || info.model.is_empty()) {
            match query_nvme_health(h) {
                Ok(m) => Some(m),
                Err(e) => {
                    if info.bus_type_code == 17 {
                        probe_note = Some(match probe_note {
                            Some(prev) => format!("{prev}；{e}"),
                            None => e,
                        });
                    }
                    None
                }
            }
        } else {
            None
        };
        unsafe { close_handle(h) };
        if requires_admin && probe_note.is_none() {
            probe_note = Some("需要管理员权限（单次 UAC）才能读取 NVMe SMART 健康日志".to_string());
        }

        let mut disk_key = sanitize_disk_key_part(&info.serial);
        if disk_key.is_empty() {
            let m = sanitize_disk_key_part(&info.model);
            let f = sanitize_disk_key_part(&info.firmware);
            if !m.is_empty() {
                disk_key = format!("{m}-{f}-{}", size_bytes.unwrap_or(0));
            }
        }
        if disk_key.is_empty() {
            disk_key = format!("PHYSICALDRIVE-{idx}");
        }
        // 防止同型号无序列号磁盘 key 撞车
        if disks.iter().any(|d| d.disk_key == disk_key) {
            disk_key = format!("{disk_key}-{idx}");
        }
        let bus_type = bus_type_name(info.bus_type_code);
        let drives = drive_map.get(&idx).cloned().unwrap_or_default();
        disks.push(PhysicalDiskSample {
            disk_key,
            physical_drive: idx,
            model: info.model,
            firmware: info.firmware,
            serial: info.serial,
            bus_type,
            bus_type_code: info.bus_type_code,
            size_bytes,
            drives,
            requires_admin,
            nvme,
            probe_note,
        });
    }
    let elevated = disks.iter().any(|d| d.nvme.is_some());
    SmartSample {
        schema: SMART_SAMPLE_SCHEMA.to_string(),
        schema_version: SMART_SAMPLE_SCHEMA_VERSION,
        timestamp_ms: epoch_ms_u64(),
        elevated,
        disks,
    }
}

// ---------------------------------------------------------------------------
// SMART 历史 / 配置持久化
// ---------------------------------------------------------------------------

/// 追加一条采样到 `<history_dir>\smart-history.jsonl`，超过 1,000 行时截断最旧行。
pub fn append_smart_sample(cfg: &HistoryConfig, sample: &SmartSample) -> Result<(), String> {
    fs::create_dir_all(&cfg.history_dir).map_err(|e| format!("无法创建历史目录 {}: {e}", cfg.history_dir.display()))?;
    let path = cfg.smart_history_path();
    let mut lines: Vec<String> = Vec::new();
    if path.is_file() {
        if let Ok(text) = fs::read_to_string(&path) {
            for line in text.lines() {
                let t = line.trim();
                if !t.is_empty() {
                    lines.push(t.to_string());
                }
            }
        }
    }
    let line = serde_json::to_string(sample).map_err(|e| format!("序列化 SMART 样本失败: {e}"))?;
    lines.push(line);
    if lines.len() > MAX_SMART_HISTORY_LINES {
        let excess = lines.len() - MAX_SMART_HISTORY_LINES;
        lines.drain(0..excess);
    }
    let mut content = lines.join("\n");
    content.push('\n');
    let tmp = path.with_extension("jsonl.tmp");
    fs::write(&tmp, content.as_bytes()).map_err(|e| format!("写入 SMART 历史临时文件失败 {}: {e}", tmp.display()))?;
    fs::rename(&tmp, &path).map_err(|e| format!("替换 SMART 历史文件失败 {}: {e}", path.display()))?;
    Ok(())
}

/// 读取 `smart-history.jsonl`；文件不存在返回空列表，单行损坏跳过不崩溃。
pub fn load_smart_history(cfg: &HistoryConfig) -> Vec<SmartSample> {
    let path = cfg.smart_history_path();
    let Ok(text) = fs::read_to_string(&path) else { return Vec::new() };
    let mut out: Vec<SmartSample> = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Ok(s) = serde_json::from_str::<SmartSample>(t) {
            if s.schema == SMART_SAMPLE_SCHEMA {
                out.push(s);
            }
        }
    }
    out
}

fn default_lifespan_years() -> f64 {
    5.0
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SmartDiskOverride {
    pub rated_tbw_tb: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SmartUserConfig {
    #[serde(default = "default_lifespan_years")]
    pub lifespan_years: f64,
    #[serde(default)]
    pub disks: BTreeMap<String, SmartDiskOverride>,
}

impl Default for SmartUserConfig {
    fn default() -> Self {
        SmartUserConfig { lifespan_years: default_lifespan_years(), disks: BTreeMap::new() }
    }
}

pub const MIN_RATED_TBW_TB: f64 = 20.0;
pub const MAX_RATED_TBW_TB: f64 = 50_000.0;

/// 读取 `smart-config.json`；缺失或损坏时回退到默认配置（5 年寿命、无按盘覆盖）。
pub fn load_smart_config(cfg: &HistoryConfig) -> SmartUserConfig {
    let path = cfg.smart_config_path();
    let Ok(text) = fs::read_to_string(&path) else { return SmartUserConfig::default() };
    let mut c = serde_json::from_str::<SmartUserConfig>(&text).unwrap_or_default();
    if !(1.0..=30.0).contains(&c.lifespan_years) || !c.lifespan_years.is_finite() {
        c.lifespan_years = default_lifespan_years();
    }
    c
}

/// 原子写入 `smart-config.json`。
pub fn save_smart_config(cfg: &HistoryConfig, config: &SmartUserConfig) -> Result<(), String> {
    fs::create_dir_all(&cfg.history_dir).map_err(|e| format!("无法创建历史目录 {}: {e}", cfg.history_dir.display()))?;
    let path = cfg.smart_config_path();
    let tmp = cfg.history_dir.join(format!("smart-config-{}.tmp", new_nonce()));
    let bytes = serde_json::to_vec_pretty(config).map_err(|e| format!("序列化 SMART 配置失败: {e}"))?;
    fs::write(&tmp, &bytes).map_err(|e| format!("写入 SMART 配置临时文件失败: {e}"))?;
    fs::rename(&tmp, &path).map_err(|e| format!("替换 SMART 配置文件失败: {e}"))?;
    Ok(())
}

/// 校验并持久化单盘 TBW 覆盖配置。
pub fn set_disk_tbw_override(cfg: &HistoryConfig, disk_key: &str, rated_tbw_tb: f64) -> Result<SmartUserConfig, String> {
    let key = disk_key.trim();
    if key.is_empty() || key.chars().count() > 200 || key.chars().any(|c| c.is_control()) {
        return Err("disk_key 必须是非空且不超过 200 字符的字符串".to_string());
    }
    if !rated_tbw_tb.is_finite() || !(MIN_RATED_TBW_TB..=MAX_RATED_TBW_TB).contains(&rated_tbw_tb) {
        return Err(format!("rated_tbw_tb 必须在 {MIN_RATED_TBW_TB}..={MAX_RATED_TBW_TB} TB 之间"));
    }
    let mut config = load_smart_config(cfg);
    config.disks.insert(key.to_string(), SmartDiskOverride { rated_tbw_tb });
    save_smart_config(cfg, &config)?;
    Ok(config)
}

// ---------------------------------------------------------------------------
// TBW 推导与预警评估
// ---------------------------------------------------------------------------

/// 按单盘容量推导默认 TBW（TB）：≤300GB→150，≤600GB→300，≤1200GB→600，≤2400GB→1200，其余→2400。
pub fn rated_tbw_for_size(size_bytes: u64) -> f64 {
    let gb = size_bytes as f64 / 1_000_000_000.0;
    if gb <= 300.0 {
        150.0
    } else if gb <= 600.0 {
        300.0
    } else if gb <= 1200.0 {
        600.0
    } else if gb <= 2400.0 {
        1200.0
    } else {
        2400.0
    }
}

/// 容量未知时的默认参考 TBW（按 512 GB 级 NVMe）。
pub const DEFAULT_RATED_TBW_TB: f64 = 300.0;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SmartHistoryPoint {
    pub timestamp_ms: u64,
    pub host_write_bytes: u64,
    pub temperature_c: Option<i32>,
    pub health_remaining_pct: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SmartDiskOverview {
    pub disk_key: String,
    pub physical_drive: Option<u32>,
    pub model: String,
    pub firmware: String,
    pub serial: String,
    pub bus_type: String,
    pub size_bytes: Option<u64>,
    pub drives: Vec<String>,
    pub requires_admin: bool,
    pub has_smart: bool,
    pub latest: Option<NvmeHealthMetrics>,
    pub latest_timestamp_ms: Option<u64>,
    pub write_since_prev_bytes: Option<u64>,
    pub hours_since_prev: Option<f64>,
    pub write_counter_regressed: bool,
    pub write_7d_bytes: Option<u64>,
    pub write_30d_bytes: Option<u64>,
    pub write_7d_gb: Option<f64>,
    pub write_30d_gb: Option<f64>,
    pub rated_tbw_tb: f64,
    pub tbw_overridden: bool,
    pub lifespan_years: f64,
    pub safe_daily_gb: f64,
    pub safe_weekly_gb: f64,
    pub safe_monthly_gb: f64,
    pub alert_level: String,
    pub alerts: Vec<String>,
    pub history_points: Vec<SmartHistoryPoint>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SmartOverview {
    pub generated_ms: u64,
    pub elevated_latest: bool,
    pub history_sample_count: usize,
    pub disks: Vec<SmartDiskOverview>,
    pub scheduled_task: ScheduledTaskStatus,
}

fn level_rank(level: &str) -> u8 {
    match level {
        "danger" => 2,
        "warn" => 1,
        _ => 0,
    }
}

fn bump_level(current: &mut &'static str, candidate: &'static str) {
    if level_rank(candidate) > level_rank(current) {
        *current = candidate;
    }
}

fn critical_warning_desc(bits: u8) -> String {
    let mut parts: Vec<&str> = Vec::new();
    if bits & 0x01 != 0 {
        parts.push("可用备用块低于阈值");
    }
    if bits & 0x02 != 0 {
        parts.push("温度超出工作范围");
    }
    if bits & 0x04 != 0 {
        parts.push("可靠性降级");
    }
    if bits & 0x08 != 0 {
        parts.push("进入只读模式");
    }
    if bits & 0x10 != 0 {
        parts.push("易失性内存备份失败");
    }
    if bits & 0x20 != 0 {
        parts.push("持久内存区域只读");
    }
    if parts.is_empty() {
        format!("critical_warning=0x{bits:02x}")
    } else {
        format!("critical_warning=0x{bits:02x}（{}）", parts.join("、"))
    }
}

/// 窗口增量：最新样本与窗口内最早有效样本的写入字节差值；窗口内不足 2 个样本返回 None。
/// 若硬件计数器异常倒退则截为 0 并通过 bool 提示。
fn window_write(series: &[(u64, NvmeHealthMetrics)], latest_idx: usize, window_ms: u64) -> (Option<u64>, bool) {
    if latest_idx >= series.len() {
        return (None, false);
    }
    let latest_ts = series[latest_idx].0;
    let start = latest_ts.saturating_sub(window_ms);
    let Some(earliest_idx) = series.iter().position(|(ts, _)| *ts >= start) else {
        return (None, false);
    };
    if earliest_idx >= latest_idx {
        return (None, false);
    }
    let from = series[earliest_idx].1.host_write_bytes;
    let to = series[latest_idx].1.host_write_bytes;
    if to >= from {
        (Some(to - from), false)
    } else {
        (Some(0), true)
    }
}

#[derive(Default)]
struct DiskBase {
    physical_drive: Option<u32>,
    model: String,
    firmware: String,
    serial: String,
    bus_type: String,
    size_bytes: Option<u64>,
    drives: Vec<String>,
    requires_admin: bool,
}

fn base_from_sample_disk(d: &PhysicalDiskSample) -> DiskBase {
    DiskBase {
        physical_drive: Some(d.physical_drive),
        model: d.model.clone(),
        firmware: d.firmware.clone(),
        serial: d.serial.clone(),
        bus_type: d.bus_type.clone(),
        size_bytes: d.size_bytes,
        drives: d.drives.clone(),
        requires_admin: d.requires_admin,
    }
}

/// 聚合普通权限基础探测 + 历史 SMART 样本，计算 7d/30d 写入量与三级预警。
pub fn evaluate_smart_overview(cfg: &HistoryConfig, live_probe: &SmartSample, scheduled_task: ScheduledTaskStatus) -> SmartOverview {
    let history = load_smart_history(cfg);
    let user_cfg = load_smart_config(cfg);
    let lifespan_years = user_cfg.lifespan_years;

    // ---- (1) 基础信息：普通权限探测 + 历史样本元数据兜底 ----
    let mut disks: BTreeMap<String, DiskBase> = BTreeMap::new();
    let mut placeholders: Vec<&PhysicalDiskSample> = Vec::new();
    for d in &live_probe.disks {
        let informative = !d.model.is_empty() || !d.serial.is_empty() || d.nvme.is_some();
        if informative {
            disks.insert(d.disk_key.clone(), base_from_sample_disk(d));
        } else {
            placeholders.push(d);
        }
    }
    // 历史样本中出现过但本次普通探测未命中的磁盘（或普通探测无型号/序列号的占位盘）用历史元数据补齐。
    for sample in &history {
        for d in &sample.disks {
            if disks.contains_key(&d.disk_key) {
                continue;
            }
            let mut base = base_from_sample_disk(d);
            if let Some(ph) = placeholders.iter().find(|p| p.physical_drive == d.physical_drive) {
                if base.drives.is_empty() {
                    base.drives = ph.drives.clone();
                }
                base.requires_admin = ph.requires_admin;
            }
            disks.insert(d.disk_key.clone(), base);
        }
    }
    for ph in &placeholders {
        if !disks.contains_key(&ph.disk_key) {
            let mut base = base_from_sample_disk(ph);
            if base.model.is_empty() {
                base.model = format!("未知物理磁盘 (PhysicalDrive{})", ph.physical_drive);
            }
            disks.insert(ph.disk_key.clone(), base);
        }
    }

    // ---- (2) 每盘聚合有效 SMART 样本（按时间升序） ----
    let mut series_map: BTreeMap<String, Vec<(u64, NvmeHealthMetrics)>> = BTreeMap::new();
    for sample in &history {
        for d in &sample.disks {
            if let Some(m) = &d.nvme {
                series_map.entry(d.disk_key.clone()).or_default().push((sample.timestamp_ms, m.clone()));
            }
        }
    }
    for series in series_map.values_mut() {
        series.sort_by_key(|(ts, _)| *ts);
    }

    let mut out_disks: Vec<SmartDiskOverview> = Vec::with_capacity(disks.len());
    for (disk_key, base) in disks {
        let series = series_map.remove(&disk_key).unwrap_or_default();
        let latest = series.last().map(|(_, m)| m.clone());
        let latest_ts = series.last().map(|(ts, _)| *ts);
        let mut regressed = false;
        let (write_since_prev_bytes, hours_since_prev) = if series.len() >= 2 {
            let (prev_ts, prev_m) = &series[series.len() - 2];
            let latest_ts_val = latest_ts.unwrap_or(*prev_ts);
            let hours = (latest_ts_val as f64 - *prev_ts as f64) / 3_600_000.0;
            let to = latest.as_ref().map(|m| m.host_write_bytes).unwrap_or(0);
            if to >= prev_m.host_write_bytes {
                (Some(to - prev_m.host_write_bytes), Some(hours))
            } else {
                regressed = true;
                (Some(0), Some(hours))
            }
        } else {
            (None, None)
        };
        let latest_idx = series.len().saturating_sub(1);
        let (write_7d_bytes, reg7) = if series.is_empty() { (None, false) } else { window_write(&series, latest_idx, 7 * SMART_DAY_MS) };
        let (write_30d_bytes, reg30) = if series.is_empty() { (None, false) } else { window_write(&series, latest_idx, 30 * SMART_DAY_MS) };
        if reg7 || reg30 {
            regressed = true;
        }
        let write_7d_gb = write_7d_bytes.map(|b| b as f64 / 1_000_000_000.0);
        let write_30d_gb = write_30d_bytes.map(|b| b as f64 / 1_000_000_000.0);

        let (rated_tbw_tb, tbw_overridden) = match user_cfg.disks.get(&disk_key) {
            Some(o) => (o.rated_tbw_tb, true),
            None => (base.size_bytes.map(rated_tbw_for_size).unwrap_or(DEFAULT_RATED_TBW_TB), false),
        };
        let safe_daily_gb = rated_tbw_tb * 1000.0 / (lifespan_years * 365.0);
        let safe_weekly_gb = rated_tbw_tb * 1000.0 / (lifespan_years * 52.0);
        let safe_monthly_gb = rated_tbw_tb * 1000.0 / (lifespan_years * 12.0);

        let mut level: &'static str = "ok";
        let mut alerts: Vec<String> = Vec::new();
        if regressed {
            alerts.push("检测到硬件写入计数器异常倒退（可能固件重置或更换磁盘），相关周期增量已安全截断为 0".to_string());
        }
        if let Some(m) = &latest {
            if m.critical_warning != 0 {
                bump_level(&mut level, "danger");
                alerts.push(format!("NVMe 严重健康警告：{}", critical_warning_desc(m.critical_warning)));
            }
            if m.media_errors > 0 {
                bump_level(&mut level, "danger");
                alerts.push(format!("NVMe 介质错误计数 media_errors={}（存在数据完整性错误记录）", m.media_errors));
            }
            if m.health_remaining_pct <= 10 {
                bump_level(&mut level, "danger");
                alerts.push(format!("剩余健康寿命 {}%（已用寿命 {}%）≤ 10% 危险线", m.health_remaining_pct, m.percentage_used));
            } else if m.health_remaining_pct <= 20 {
                bump_level(&mut level, "warn");
                alerts.push(format!("剩余健康寿命 {}%（已用寿命 {}%）≤ 20% 警戒线", m.health_remaining_pct, m.percentage_used));
            }
            if let Some(t) = m.temperature_c {
                if t >= 75 {
                    bump_level(&mut level, "danger");
                    alerts.push(format!("NVMe 当前温度 {t}°C ≥ 75°C 危险线"));
                } else if t >= 65 {
                    bump_level(&mut level, "warn");
                    alerts.push(format!("NVMe 当前温度 {t}°C ≥ 65°C 警戒线"));
                }
            }
        }
        if let Some(w7) = write_7d_gb {
            if w7 >= safe_weekly_gb * 1.5 {
                bump_level(&mut level, "danger");
                alerts.push(format!(
                    "近 7 天写入 {w7:.1} GB，达到 {lifespan_years:.0} 年寿命周预算 {safe_weekly_gb:.1} GB 的 {:.0}%（≥150% 危险线）",
                    if safe_weekly_gb > 0.0 { w7 / safe_weekly_gb * 100.0 } else { 0.0 }
                ));
            } else if w7 >= safe_weekly_gb {
                bump_level(&mut level, "warn");
                alerts.push(format!(
                    "近 7 天写入 {w7:.1} GB，达到 {lifespan_years:.0} 年寿命周预算 {safe_weekly_gb:.1} GB 的 {:.0}%（≥100% 警戒线）",
                    if safe_weekly_gb > 0.0 { w7 / safe_weekly_gb * 100.0 } else { 0.0 }
                ));
            }
        }
        if let Some(w30) = write_30d_gb {
            if w30 >= safe_monthly_gb * 1.5 {
                bump_level(&mut level, "danger");
                alerts.push(format!(
                    "近 30 天写入 {w30:.1} GB，达到 {lifespan_years:.0} 年寿命月预算 {safe_monthly_gb:.1} GB 的 {:.0}%（≥150% 危险线）",
                    if safe_monthly_gb > 0.0 { w30 / safe_monthly_gb * 100.0 } else { 0.0 }
                ));
            } else if w30 >= safe_monthly_gb {
                bump_level(&mut level, "warn");
                alerts.push(format!(
                    "近 30 天写入 {w30:.1} GB，达到 {lifespan_years:.0} 年寿命月预算 {safe_monthly_gb:.1} GB 的 {:.0}%（≥100% 警戒线）",
                    if safe_monthly_gb > 0.0 { w30 / safe_monthly_gb * 100.0 } else { 0.0 }
                ));
            }
        }

        let skip = series.len().saturating_sub(SMART_HISTORY_POINTS);
        let history_points: Vec<SmartHistoryPoint> = series
            .iter()
            .skip(skip)
            .map(|(ts, m)| SmartHistoryPoint {
                timestamp_ms: *ts,
                host_write_bytes: m.host_write_bytes,
                temperature_c: m.temperature_c,
                health_remaining_pct: Some(m.health_remaining_pct),
            })
            .collect();

        out_disks.push(SmartDiskOverview {
            disk_key,
            physical_drive: base.physical_drive,
            model: base.model,
            firmware: base.firmware,
            serial: base.serial,
            bus_type: base.bus_type,
            size_bytes: base.size_bytes,
            drives: base.drives,
            requires_admin: base.requires_admin,
            has_smart: latest.is_some(),
            latest,
            latest_timestamp_ms: latest_ts,
            write_since_prev_bytes,
            hours_since_prev,
            write_counter_regressed: regressed,
            write_7d_bytes,
            write_30d_bytes,
            write_7d_gb,
            write_30d_gb,
            rated_tbw_tb,
            tbw_overridden,
            lifespan_years,
            safe_daily_gb,
            safe_weekly_gb,
            safe_monthly_gb,
            alert_level: level.to_string(),
            alerts,
            history_points,
        });
    }
    out_disks.sort_by(|a, b| level_rank(&b.alert_level).cmp(&level_rank(&a.alert_level)).then_with(|| a.disk_key.cmp(&b.disk_key)));

    let elevated_latest = live_probe.elevated || history.last().map(|s| s.elevated).unwrap_or(false);
    SmartOverview {
        generated_ms: epoch_ms_u64(),
        elevated_latest,
        history_sample_count: history.len(),
        disks: out_disks,
        scheduled_task,
    }
}

// ---------------------------------------------------------------------------
// 计划任务（只读查询 + 显式 CLI 管理）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScheduledTaskStatus {
    pub supported: bool,
    pub enabled: bool,
    pub schedule_desc: Option<String>,
    pub detail: String,
}

fn run_schtasks(args: &[&str]) -> Result<std::process::Output, String> {
    use std::os::windows::process::CommandExt;
    Command::new("schtasks.exe").args(args).creation_flags(CREATE_NO_WINDOW).output().map_err(|e| format!("无法调用 schtasks.exe: {e}"))
}

fn truncate_chars(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// 只读查询计划任务状态（`schtasks.exe /Query /TN "ARK-Storage-SmartProbe" /FO LIST`，不创建不修改）。
pub fn query_smart_task_status() -> ScheduledTaskStatus {
    let out = match run_schtasks(&["/Query", "/TN", SMART_TASK_NAME, "/FO", "LIST"]) {
        Ok(o) => o,
        Err(e) => {
            return ScheduledTaskStatus { supported: false, enabled: false, schedule_desc: None, detail: e };
        }
    };
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    if out.status.success() {
        let mut next_run: Option<String> = None;
        let mut sched: Option<String> = None;
        let mut status_val: Option<String> = None;
        for line in stdout.lines() {
            let Some((k, v)) = line.split_once(':') else { continue };
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if val.is_empty() {
                continue;
            }
            if kl.contains("next run") || kl.contains("next run time") {
                next_run = Some(val);
            } else if kl.contains("schedule type") {
                sched = Some(val);
            } else if kl.trim() == "status" || kl.trim() == "状态" {
                status_val = Some(val);
            }
        }
        // 中文系统输出可能是 OEM 编码，UTF-8 解码后键名不可读；仍保留完整输出片段作为 detail。
        let mut desc_parts: Vec<String> = Vec::new();
        if let Some(s) = &sched {
            desc_parts.push(s.clone());
        }
        if let Some(n) = &next_run {
            desc_parts.push(format!("下次运行: {n}"));
        }
        let schedule_desc = if desc_parts.is_empty() { Some("每日 09:30（最高权限运行）".to_string()) } else { Some(desc_parts.join("；")) };
        let detail = match &status_val {
            Some(v) => format!("计划任务 {SMART_TASK_NAME} 已启用（状态: {v}）"),
            None => format!("计划任务 {SMART_TASK_NAME} 已启用"),
        };
        ScheduledTaskStatus { supported: true, enabled: true, schedule_desc, detail }
    } else {
        let raw = if !stdout.trim().is_empty() { stdout } else { stderr };
        let cleaned: String = raw.lines().map(|l| l.trim()).filter(|l| !l.is_empty()).collect::<Vec<_>>().join(" | ");
        let detail = if cleaned.is_empty() {
            format!("计划任务 {SMART_TASK_NAME} 未创建或无法查询（schtasks 退出码 {:?}）", out.status.code())
        } else {
            format!("未检测到计划任务 {SMART_TASK_NAME}（schtasks: {}）", truncate_chars(&cleaned, 300))
        };
        ScheduledTaskStatus { supported: true, enabled: false, schedule_desc: None, detail }
    }
}

/// CLI 侧创建/删除计划任务（仅在用户显式执行 `smart-task enable|disable` 时调用）。
pub fn cli_smart_task_enable(cfg: &HistoryConfig) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("无法获取当前可执行文件路径: {e}"))?;
    let tr = format!("\"{}\" smart-probe --append-history --history-dir \"{}\"", exe.display(), cfg.history_dir.display());
    let out = run_schtasks(&["/Create", "/TN", SMART_TASK_NAME, "/TR", &tr, "/SC", "DAILY", "/ST", "09:30", "/RL", "HIGHEST", "/F"])?;
    if out.status.success() {
        Ok(())
    } else {
        let msg = String::from_utf8_lossy(&if out.stderr.is_empty() { &out.stdout } else { &out.stderr }).trim().to_string();
        Err(format!("创建计划任务失败（schtasks 退出码 {:?}）：{}", out.status.code(), truncate_chars(&msg, 400)))
    }
}

pub fn cli_smart_task_disable() -> Result<(), String> {
    let out = run_schtasks(&["/Delete", "/TN", SMART_TASK_NAME, "/F"])?;
    if out.status.success() {
        Ok(())
    } else {
        let msg = String::from_utf8_lossy(&if out.stderr.is_empty() { &out.stdout } else { &out.stderr }).trim().to_string();
        Err(format!("删除计划任务失败（schtasks 退出码 {:?}）：{}", out.status.code(), truncate_chars(&msg, 400)))
    }
}

// ---------------------------------------------------------------------------
// 提权后端抽象（生产：单次 UAC；测试：Mock，不弹 UAC、不触碰 schtasks）
// ---------------------------------------------------------------------------

pub trait SmartElevationBackend: Send + Sync {
    /// 单次 UAC 采样：以管理员权限运行 `smart-probe --append-history`，返回最新样本。
    fn run_elevated_probe(&self, cfg: &HistoryConfig) -> Result<SmartSample, String>;
    /// 单次 UAC 创建/删除每日计划任务，返回最新任务状态。
    fn set_daily_task(&self, enabled: bool, cfg: &HistoryConfig) -> Result<ScheduledTaskStatus, String>;
    /// 只读查询计划任务状态；Mock 覆盖为内存状态，避免测试触碰真实 schtasks。
    fn task_status(&self) -> ScheduledTaskStatus {
        query_smart_task_status()
    }
    /// 普通权限基础探测；Mock 覆盖为合成磁盘信息，保证离线测试不依赖真实物理盘。
    fn basic_probe(&self) -> SmartSample {
        probe_physical_disks()
    }
}

enum ElevRunError {
    Cancelled,
    Timeout,
    Other(String),
}

/// 用 `ShellExecuteExW("runas", ...)` 拉起子进程并同步等待（超时 30 秒终止）。
fn shell_execute_runas(exe: &Path, params: &str, timeout_ms: u32) -> Result<(), ElevRunError> {
    let verb = wide("runas");
    let file = wide(&exe.to_string_lossy());
    let parameters = wide(params);
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS;
    info.hwnd = std::ptr::null_mut();
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = parameters.as_ptr();
    info.lpDirectory = std::ptr::null();
    info.nShow = SW_HIDE;
    info.hProcess = std::ptr::null_mut();
    let ok = unsafe { ShellExecuteExW(&mut info) };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        if code == ERROR_CANCELLED {
            return Err(ElevRunError::Cancelled);
        }
        return Err(ElevRunError::Other(format!("ShellExecuteExW 失败（Win32={code}）")));
    }
    let h = info.hProcess;
    if h.is_null() {
        return Err(ElevRunError::Other("ShellExecuteExW 未返回进程句柄".to_string()));
    }
    let wait = unsafe { WaitForSingleObject(h, timeout_ms) };
    let result = if wait == WAIT_OBJECT_0 {
        let mut code: u32 = 0;
        let got = unsafe { GetExitCodeProcess(h, &mut code) };
        if got == 0 {
            Err(ElevRunError::Other(format!("GetExitCodeProcess 失败（Win32={}）", unsafe { GetLastError() })))
        } else if code != 0 {
            Err(ElevRunError::Other(format!("管理员助手进程退出码 {code}")))
        } else {
            Ok(())
        }
    } else if wait == WAIT_TIMEOUT {
        unsafe {
            TerminateProcess(h, 1);
            WaitForSingleObject(h, 2000);
        }
        Err(ElevRunError::Timeout)
    } else {
        Err(ElevRunError::Other(format!("WaitForSingleObject 返回 0x{wait:08x}")))
    };
    unsafe { close_handle(h) };
    result
}

/// 生产实现：单次 UAC 采样 / 单次 UAC 计划任务管理。
pub struct WindowsSmartElevation;

impl WindowsSmartElevation {
    pub fn new() -> Self {
        WindowsSmartElevation
    }
}

impl Default for WindowsSmartElevation {
    fn default() -> Self {
        Self::new()
    }
}

impl SmartElevationBackend for WindowsSmartElevation {
    fn run_elevated_probe(&self, cfg: &HistoryConfig) -> Result<SmartSample, String> {
        let exe = std::env::current_exe().map_err(|e| format!("无法获取当前可执行文件路径: {e}"))?;
        let tmp: PathBuf = std::env::temp_dir().join(format!("ark-smart-{}-{}.json", std::process::id(), new_nonce()));
        if tmp.exists() {
            let _ = fs::remove_file(&tmp);
        }
        let params = format!("smart-probe --append-history --history-dir \"{}\" --out \"{}\"", cfg.history_dir.display(), tmp.display());
        let run = shell_execute_runas(&exe, &params, ELEVATED_WAIT_TIMEOUT_MS);
        let outcome = match run {
            Ok(()) => {
                let parsed = match fs::read_to_string(&tmp) {
                    Ok(text) => serde_json::from_str::<SmartSample>(&text).map_err(|e| format!("解析管理员采样输出失败: {e}")),
                    Err(e) => Err(format!("管理员采样助手未生成输出文件 {}: {e}", tmp.display())),
                };
                parsed
            }
            Err(ElevRunError::Cancelled) => Err("用户取消了管理员授权，未读取硬件 SMART".to_string()),
            Err(ElevRunError::Timeout) => Err("管理员 SMART 采样助手超时（30 秒），已终止".to_string()),
            Err(ElevRunError::Other(msg)) => Err(format!("管理员 SMART 采样助手执行失败: {msg}")),
        };
        let _ = fs::remove_file(&tmp);
        outcome
    }

    fn set_daily_task(&self, enabled: bool, cfg: &HistoryConfig) -> Result<ScheduledTaskStatus, String> {
        let exe = std::env::current_exe().map_err(|e| format!("无法获取当前可执行文件路径: {e}"))?;
        let action = if enabled { "enable" } else { "disable" };
        let params = format!("smart-task {action} --history-dir \"{}\"", cfg.history_dir.display());
        match shell_execute_runas(&exe, &params, ELEVATED_WAIT_TIMEOUT_MS) {
            Ok(()) => Ok(query_smart_task_status()),
            Err(ElevRunError::Cancelled) => Err(if enabled {
                "用户取消了管理员授权，未创建每日 SMART 计划任务".to_string()
            } else {
                "用户取消了管理员授权，未删除每日 SMART 计划任务".to_string()
            }),
            Err(ElevRunError::Timeout) => Err("管理员计划任务助手超时（30 秒），已终止".to_string()),
            Err(ElevRunError::Other(msg)) => Err(format!("计划任务操作失败: {msg}")),
        }
    }
}

// ---------------------------------------------------------------------------
// MockSmartBackend：仅供 debug 沙箱测试 / 单元测试使用
// ---------------------------------------------------------------------------

pub const MOCK_DISK_KEY: &str = "MOCK-NVME-512G";
pub const MOCK_DISK_BYTES: u64 = 512_110_190_592;
pub const MOCK_SAMPLE1_WRITE_UNITS: u128 = 1_000_000;
pub const MOCK_SAMPLE_STEP_WRITE_UNITS: u128 = 3_000_000;

struct MockState {
    probe_count: usize,
    task_enabled: bool,
}

/// 测试专用后端：不弹 UAC、不调用 schtasks、不触碰真实 NVMe 设备；
/// 每次 `run_elevated_probe` 产生合成样本（第 2 次起写入量增加 3,000,000 data units = 1,536 GB）并追加到注入的历史目录。
pub struct MockSmartBackend {
    state: Mutex<MockState>,
}

impl MockSmartBackend {
    pub fn new() -> Self {
        MockSmartBackend { state: Mutex::new(MockState { probe_count: 0, task_enabled: false }) }
    }

    pub fn probe_count(&self) -> usize {
        self.state.lock().map(|s| s.probe_count).unwrap_or(0)
    }

    fn mock_disk(nvme: Option<NvmeHealthMetrics>, elevated: bool) -> SmartSample {
        let disk = PhysicalDiskSample {
            disk_key: MOCK_DISK_KEY.to_string(),
            physical_drive: 0,
            model: "ARK Mock NVMe 512GB".to_string(),
            firmware: "MOCK1.0".to_string(),
            serial: "MOCK-SN-0001".to_string(),
            bus_type: "NVMe".to_string(),
            bus_type_code: 17,
            size_bytes: Some(MOCK_DISK_BYTES),
            drives: vec!["C:\\".to_string(), "D:\\".to_string()],
            requires_admin: false,
            nvme,
            probe_note: None,
        };
        SmartSample {
            schema: SMART_SAMPLE_SCHEMA.to_string(),
            schema_version: SMART_SAMPLE_SCHEMA_VERSION,
            timestamp_ms: epoch_ms_u64(),
            elevated,
            disks: vec![disk],
        }
    }

    fn metrics_for_seq(seq: usize) -> NvmeHealthMetrics {
        let steps = seq.saturating_sub(1) as u128;
        let units_written = MOCK_SAMPLE1_WRITE_UNITS.saturating_add(steps.saturating_mul(MOCK_SAMPLE_STEP_WRITE_UNITS));
        let units_read: u128 = 1_000_000;
        let kelvin: u16 = 318 + ((seq.saturating_sub(1) % 3) as u16);
        NvmeHealthMetrics {
            critical_warning: 0,
            temperature_kelvin: kelvin,
            temperature_c: Some(kelvin as i32 - 273),
            available_spare_pct: 100,
            available_spare_threshold_pct: 10,
            percentage_used: 8,
            health_remaining_pct: 92,
            data_units_read: units_read,
            host_read_bytes: (units_read * NVME_DATA_UNIT_BYTES) as u64,
            data_units_written: units_written,
            host_write_bytes: (units_written * NVME_DATA_UNIT_BYTES).min(u64::MAX as u128) as u64,
            power_cycles: 100,
            power_on_hours: 1000 + seq as u64,
            unsafe_shutdowns: 2,
            media_errors: 0,
            error_log_entries: 5,
        }
    }
}

impl Default for MockSmartBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl SmartElevationBackend for MockSmartBackend {
    fn run_elevated_probe(&self, cfg: &HistoryConfig) -> Result<SmartSample, String> {
        let seq = {
            let mut st = self.state.lock().map_err(|_| "MockSmartBackend 状态锁失败".to_string())?;
            st.probe_count += 1;
            st.probe_count
        };
        let sample = Self::mock_disk(Some(Self::metrics_for_seq(seq)), true);
        append_smart_sample(cfg, &sample)?;
        Ok(sample)
    }

    fn set_daily_task(&self, enabled: bool, _cfg: &HistoryConfig) -> Result<ScheduledTaskStatus, String> {
        let mut st = self.state.lock().map_err(|_| "MockSmartBackend 状态锁失败".to_string())?;
        st.task_enabled = enabled;
        drop(st);
        Ok(self.task_status())
    }

    fn task_status(&self) -> ScheduledTaskStatus {
        let enabled = self.state.lock().map(|s| s.task_enabled).unwrap_or(false);
        ScheduledTaskStatus {
            supported: true,
            enabled,
            schedule_desc: if enabled { Some("每日 09:30（Mock 测试模式，不触碰真实计划任务）".to_string()) } else { None },
            detail: "MockSmartBackend：内存状态，未调用 schtasks".to_string(),
        }
    }

    fn basic_probe(&self) -> SmartSample {
        Self::mock_disk(None, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    struct TempDir {
        path: PathBuf,
    }
    impl TempDir {
        fn new(tag: &str) -> Self {
            let nonce = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
            let path = std::env::temp_dir().join(format!("ark-storage-md1-smart-{tag}-{}-{nonce}", std::process::id()));
            fs::create_dir_all(&path).expect("create temp dir");
            TempDir { path }
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
    fn cfg_in(t: &TempDir) -> HistoryConfig {
        HistoryConfig { history_dir: t.path.join("history") }
    }

    fn put_u128(buf: &mut [u8; 512], start: usize, v: u128) {
        buf[start..start + 16].copy_from_slice(&v.to_le_bytes());
    }

    /// 用 NVMe data unit 数（1 unit = 512,000 B）构造指标，保证 128-bit 写入计数与字节换算精确。
    fn metrics_u(units_written: u128, temp_c: i32, health: u8) -> NvmeHealthMetrics {
        NvmeHealthMetrics {
            critical_warning: 0,
            temperature_kelvin: (temp_c + 273) as u16,
            temperature_c: Some(temp_c),
            available_spare_pct: 100,
            available_spare_threshold_pct: 10,
            percentage_used: 100u8.saturating_sub(health),
            health_remaining_pct: health,
            data_units_read: 0,
            host_read_bytes: 0,
            data_units_written: units_written,
            host_write_bytes: (units_written * NVME_DATA_UNIT_BYTES) as u64,
            power_cycles: 1,
            power_on_hours: 1,
            unsafe_shutdowns: 0,
            media_errors: 0,
            error_log_entries: 0,
        }
    }

    fn sample_at(ts: u64, m: Option<NvmeHealthMetrics>) -> SmartSample {
        SmartSample {
            schema: SMART_SAMPLE_SCHEMA.to_string(),
            schema_version: SMART_SAMPLE_SCHEMA_VERSION,
            timestamp_ms: ts,
            elevated: true,
            disks: vec![PhysicalDiskSample {
                disk_key: MOCK_DISK_KEY.to_string(),
                physical_drive: 0,
                model: "Test NVMe 512GB".to_string(),
                firmware: "FW1".to_string(),
                serial: "SNTEST".to_string(),
                bus_type: "NVMe".to_string(),
                bus_type_code: 17,
                size_bytes: Some(512_110_190_592),
                drives: vec!["C:\\".to_string()],
                requires_admin: false,
                nvme: m,
                probe_note: None,
            }],
        }
    }

    fn write_series(cfg: &HistoryConfig, points: &[(u64, Option<NvmeHealthMetrics>)]) {
        for (ts, m) in points {
            append_smart_sample(cfg, &sample_at(*ts, m.clone())).expect("append sample");
        }
    }

    fn overview_for(cfg: &HistoryConfig) -> SmartOverview {
        let mock = MockSmartBackend::new();
        let live = mock.basic_probe();
        evaluate_smart_overview(cfg, &live, mock.task_status())
    }

    #[test]
    fn parse_nvme_health_log_full_512_bytes() {
        let mut buf = [0u8; 512];
        buf[0] = 0x04;
        buf[1..3].copy_from_slice(&318u16.to_le_bytes()); // 318 K -> 45 °C
        buf[3] = 100;
        buf[4] = 10;
        buf[5] = 8; // 8% used -> 92% remaining
        put_u128(&mut buf, 32, 12_345);
        let units_written: u128 = 3_000_000;
        put_u128(&mut buf, 48, units_written);
        put_u128(&mut buf, 112, 42);
        put_u128(&mut buf, 128, 1234);
        put_u128(&mut buf, 144, 3);
        put_u128(&mut buf, 160, 7);
        put_u128(&mut buf, 176, 9);
        // 超出 64 位范围的垃圾字节不应影响已定义字段
        buf[500] = 0xAA;
        let m = parse_nvme_health_log(&buf);
        assert_eq!(m.critical_warning, 0x04);
        assert_eq!(m.temperature_kelvin, 318);
        assert_eq!(m.temperature_c, Some(45));
        assert_eq!(m.available_spare_pct, 100);
        assert_eq!(m.available_spare_threshold_pct, 10);
        assert_eq!(m.percentage_used, 8);
        assert_eq!(m.health_remaining_pct, 92);
        assert_eq!(m.data_units_read, 12_345);
        assert_eq!(m.host_read_bytes, 12_345u64 * 512_000);
        assert_eq!(m.data_units_written, units_written);
        assert_eq!(m.host_write_bytes, units_written as u64 * 512_000);
        assert_eq!(m.host_write_bytes, 1_536_000_000_000);
        assert_eq!(m.power_cycles, 42);
        assert_eq!(m.power_on_hours, 1234);
        assert_eq!(m.unsafe_shutdowns, 3);
        assert_eq!(m.media_errors, 7);
        assert_eq!(m.error_log_entries, 9);

        // 128-bit 写入计数大于 u64::MAX 字节时饱和截断，不溢出回绕
        let mut big = [0u8; 512];
        big[1..3].copy_from_slice(&318u16.to_le_bytes());
        put_u128(&mut big, 48, u128::MAX);
        let bm = parse_nvme_health_log(&big);
        assert_eq!(bm.data_units_written, u128::MAX);
        assert_eq!(bm.host_write_bytes, u64::MAX, "128-bit × 512000 must saturate to u64::MAX");

        // 温度超出 150..=450 K 合理范围 -> None；percentage_used > 100 时健康剩余饱和为 0
        let mut odd = [0u8; 512];
        odd[1..3].copy_from_slice(&100u16.to_le_bytes());
        odd[5] = 120;
        let om = parse_nvme_health_log(&odd);
        assert_eq!(om.temperature_c, None);
        assert_eq!(om.health_remaining_pct, 0);
        let mut hot = [0u8; 512];
        hot[1..3].copy_from_slice(&451u16.to_le_bytes());
        assert_eq!(parse_nvme_health_log(&hot).temperature_c, None);
    }

    #[test]
    fn smart_history_7d_30d_and_single_sample_degrade() {
        let now = 1_800_000_000_000u64;
        let day = 24 * 3_600_000u64;
        let bytes = |units: u128| -> u64 { (units * NVME_DATA_UNIT_BYTES) as u64 };
        // 单样本：所有周期增量为 None
        let t_single = TempDir::new("7d-single");
        let cfg_single = cfg_in(&t_single);
        write_series(&cfg_single, &[(now, Some(metrics_u(195_312, 45, 92)))]);
        let ov = overview_for(&cfg_single);
        assert_eq!(ov.history_sample_count, 1);
        let d = &ov.disks[0];
        assert!(d.has_smart);
        assert_eq!(d.write_since_prev_bytes, None);
        assert_eq!(d.hours_since_prev, None);
        assert_eq!(d.write_7d_bytes, None, "single sample must degrade to None");
        assert_eq!(d.write_30d_bytes, None);
        assert_eq!(d.write_7d_gb, None);
        assert_eq!(d.history_points.len(), 1);

        // 4 个样本（单位 data unit = 512,000 B）：T-20d=1,000,000(512 GB), T-6d=2,000,000(1024 GB), T-1d=3,000,000(1536 GB), T=4,000,000(2048 GB)
        let t = TempDir::new("7d30d");
        let cfg = cfg_in(&t);
        write_series(
            &cfg,
            &[
                (now - 20 * day, Some(metrics_u(1_000_000, 45, 92))),
                (now - 6 * day, Some(metrics_u(2_000_000, 45, 92))),
                (now - 1 * day, Some(metrics_u(3_000_000, 45, 92))),
                (now, Some(metrics_u(4_000_000, 45, 92))),
            ],
        );
        let ov = overview_for(&cfg);
        assert_eq!(ov.history_sample_count, 4);
        let d = &ov.disks[0];
        assert_eq!(d.write_since_prev_bytes, Some(bytes(1_000_000)), "latest - previous valid sample = 512 GB");
        assert!((d.hours_since_prev.unwrap() - 24.0).abs() < 1e-9, "hours_since_prev: {:?}", d.hours_since_prev);
        assert_eq!(d.write_7d_bytes, Some(bytes(2_000_000)), "7d window earliest valid sample is T-6d (1024 GB)");
        assert_eq!(d.write_30d_bytes, Some(bytes(3_000_000)), "30d window earliest valid sample is T-20d (512 GB)");
        assert!((d.write_7d_gb.unwrap() - 1024.0).abs() < 1e-6, "write_7d_gb: {:?}", d.write_7d_gb);
        assert!((d.write_30d_gb.unwrap() - 1536.0).abs() < 1e-6, "write_30d_gb: {:?}", d.write_30d_gb);
        assert_eq!(d.history_points.len(), 4);
        assert_eq!(d.history_points.last().unwrap().host_write_bytes, bytes(4_000_000));
        assert_eq!(d.history_points.last().unwrap().temperature_c, Some(45));
        assert_eq!(d.history_points.last().unwrap().health_remaining_pct, Some(92));
        assert_eq!(d.alert_level, "ok", "1024GB/7d 与 1536GB/30d 均在 300TBW 预算内: {:?}", d.alerts);
        assert!(d.alerts.is_empty(), "no alerts expected: {:?}", d.alerts);

        // 7d 窗口内只有 1 个新样本时（旧样本都在 7 天之前）仍返回 None
        let t2 = TempDir::new("7d-one");
        let cfg2 = cfg_in(&t2);
        write_series(&cfg2, &[(now - 10 * day, Some(metrics_u(1_000_000, 45, 92))), (now, Some(metrics_u(2_000_000, 45, 92)))]);
        let ov2 = overview_for(&cfg2);
        let d2 = &ov2.disks[0];
        assert_eq!(d2.write_7d_bytes, None, "only one sample inside 7d window");
        assert_eq!(d2.write_30d_bytes, Some(bytes(1_000_000)), "both samples inside 30d window");
    }

    #[test]
    fn evaluate_alert_levels_warn_and_danger_thresholds() {
        let day = 24 * 3_600_000u64;
        let now = 1_800_000_000_000u64;
        // 512GB 盘默认 300 TBW -> safe_weekly = 300000/260 = 1153.846 GB；danger 线 = 1730.77 GB
        // 3,000,000 data units = 1536 GB；4,000,000 units = 2048 GB；11,718,750 units = 6000 GB；15,625,000 units = 8000 GB
        // ---- 周写入 warn / danger ----
        let t = TempDir::new("alert-week");
        let cfg = cfg_in(&t);
        write_series(&cfg, &[(now - 2 * day, Some(metrics_u(0, 45, 92))), (now, Some(metrics_u(3_000_000, 45, 92)))]);
        let d = overview_for(&cfg).disks.remove(0);
        assert_eq!(d.alert_level, "warn", "1536GB/周 >= 100% 周预算(1153.8GB) 且 < 150%: {:?}", d.alerts);
        assert!(d.alerts.iter().any(|a| a.contains("近 7 天写入") && a.contains("≥100%")), "{:?}", d.alerts);

        let t = TempDir::new("alert-week-danger");
        let cfg = cfg_in(&t);
        write_series(&cfg, &[(now - 2 * day, Some(metrics_u(0, 45, 92))), (now, Some(metrics_u(4_000_000, 45, 92)))]);
        let d = overview_for(&cfg).disks.remove(0);
        assert_eq!(d.alert_level, "danger", "2048GB/周 >= 150% 周预算: {:?}", d.alerts);
        assert!(d.alerts.iter().any(|a| a.contains("≥150%")), "{:?}", d.alerts);

        // ---- 月写入 warn / danger（7d 窗口内仅 1 个样本，不触发周告警） ----
        let t = TempDir::new("alert-month");
        let cfg = cfg_in(&t);
        write_series(&cfg, &[(now - 25 * day, Some(metrics_u(0, 45, 92))), (now - 10 * day, Some(metrics_u(11_718_750, 45, 92))), (now, Some(metrics_u(11_718_750, 45, 92)))]);
        let d = overview_for(&cfg).disks.remove(0);
        assert_eq!(d.write_7d_bytes, None);
        assert_eq!(d.alert_level, "warn", "6000GB/30天 >= 5000GB 月预算: {:?}", d.alerts);
        assert!(d.alerts.iter().any(|a| a.contains("近 30 天写入") && a.contains("≥100%")), "{:?}", d.alerts);

        let t = TempDir::new("alert-month-danger");
        let cfg = cfg_in(&t);
        write_series(&cfg, &[(now - 25 * day, Some(metrics_u(0, 45, 92))), (now - 10 * day, Some(metrics_u(15_625_000, 45, 92))), (now, Some(metrics_u(15_625_000, 45, 92)))]);
        let d = overview_for(&cfg).disks.remove(0);
        assert_eq!(d.alert_level, "danger", "8000GB/30天 >= 7500GB 月预算 150%: {:?}", d.alerts);

        // ---- 温度 warn(>=65) / danger(>=75) ----
        let t = TempDir::new("alert-temp");
        let cfg = cfg_in(&t);
        write_series(&cfg, &[(now, Some(metrics_u(0, 65, 92)))]);
        let d = overview_for(&cfg).disks.remove(0);
        assert_eq!(d.alert_level, "warn", "65°C 应 warn: {:?}", d.alerts);
        assert!(d.alerts.iter().any(|a| a.contains("65°C") || a.contains("温度")), "{:?}", d.alerts);
        let t = TempDir::new("alert-temp-hot");
        let cfg = cfg_in(&t);
        write_series(&cfg, &[(now, Some(metrics_u(0, 75, 92)))]);
        let d = overview_for(&cfg).disks.remove(0);
        assert_eq!(d.alert_level, "danger", "75°C 应 danger");
        assert!(d.alerts.iter().any(|a| a.contains("75°C")), "{:?}", d.alerts);

        // ---- 剩余寿命 warn(<=20) / danger(<=10) ----
        let t = TempDir::new("alert-health");
        let cfg = cfg_in(&t);
        write_series(&cfg, &[(now, Some(metrics_u(0, 45, 20)))]);
        let d = overview_for(&cfg).disks.remove(0);
        assert_eq!(d.alert_level, "warn", "20% 剩余寿命应 warn: {:?}", d.alerts);
        let t = TempDir::new("alert-health-low");
        let cfg = cfg_in(&t);
        write_series(&cfg, &[(now, Some(metrics_u(0, 45, 10)))]);
        let d = overview_for(&cfg).disks.remove(0);
        assert_eq!(d.alert_level, "danger", "10% 剩余寿命应 danger");

        // ---- media_errors > 0 与 critical_warning != 0 -> danger ----
        let t = TempDir::new("alert-media");
        let cfg = cfg_in(&t);
        let mut m = metrics_u(0, 45, 92);
        m.media_errors = 1;
        write_series(&cfg, &[(now, Some(m))]);
        let d = overview_for(&cfg).disks.remove(0);
        assert_eq!(d.alert_level, "danger", "media_errors>0 应 danger");
        assert!(d.alerts.iter().any(|a| a.contains("media_errors=1")), "{:?}", d.alerts);

        let t = TempDir::new("alert-cw");
        let cfg = cfg_in(&t);
        let mut m = metrics_u(0, 45, 92);
        m.critical_warning = 0x04;
        write_series(&cfg, &[(now, Some(m))]);
        let d = overview_for(&cfg).disks.remove(0);
        assert_eq!(d.alert_level, "danger", "critical_warning != 0 应 danger");
        assert!(d.alerts.iter().any(|a| a.contains("critical_warning=0x04") && a.contains("可靠性降级")), "{:?}", d.alerts);
    }

    #[test]
    fn tbw_derivation_defaults_and_config_override() {
        assert_eq!(rated_tbw_for_size(256_000_000_000), 150.0);
        assert_eq!(rated_tbw_for_size(512_110_190_592), 300.0, "512GB NVMe -> 300 TBW");
        assert_eq!(rated_tbw_for_size(1_000_000_000_000), 600.0);
        assert_eq!(rated_tbw_for_size(2_000_000_000_000), 1200.0);
        assert_eq!(rated_tbw_for_size(4_000_000_000_000), 2400.0);

        let t = TempDir::new("tbw");
        let cfg = cfg_in(&t);
        let day = 24 * 3_600_000u64;
        let now = 1_800_000_000_000u64;
        // 3,000,000 data units = 1536 GB / 7 天：300 TBW 时是 warn（>=1153.8 且 <1730.8）
        write_series(&cfg, &[(now - 2 * day, Some(metrics_u(0, 45, 92))), (now, Some(metrics_u(3_000_000, 45, 92)))]);
        let d = overview_for(&cfg).disks.remove(0);
        assert!((d.rated_tbw_tb - 300.0).abs() < 1e-9);
        assert!(!d.tbw_overridden);
        assert!((d.safe_daily_gb - 164.3835616).abs() < 1e-3, "300TBW/5y daily: {}", d.safe_daily_gb);
        assert!((d.safe_weekly_gb - 1153.8461538).abs() < 1e-3, "300TBW/5y weekly: {}", d.safe_weekly_gb);
        assert!((d.safe_monthly_gb - 5000.0).abs() < 1e-6, "300TBW/5y monthly: {}", d.safe_monthly_gb);
        assert_eq!(d.alert_level, "warn");

        // 校验并持久化用户覆盖（1000 TBW -> 周预算 3846 GB -> 1536 GB 回到 ok）
        assert!(set_disk_tbw_override(&cfg, MOCK_DISK_KEY, 5.0).is_err(), "below 20 TB must be rejected");
        assert!(set_disk_tbw_override(&cfg, MOCK_DISK_KEY, f64::NAN).is_err());
        assert!(set_disk_tbw_override(&cfg, MOCK_DISK_KEY, 100_000.0).is_err());
        assert!(set_disk_tbw_override(&cfg, "   ", 300.0).is_err());
        assert!(!cfg.smart_config_path().exists(), "invalid override must not persist config");
        let saved = set_disk_tbw_override(&cfg, MOCK_DISK_KEY, 1000.0).expect("persist override");
        assert_eq!(saved.disks.get(MOCK_DISK_KEY).map(|o| o.rated_tbw_tb), Some(1000.0));
        assert!(cfg.smart_config_path().is_file(), "smart-config.json must be written under history dir");
        let cfg_raw = fs::read_to_string(cfg.smart_config_path()).unwrap();
        assert!(cfg_raw.contains("rated_tbw_tb"), "config json content: {cfg_raw}");
        assert!(cfg_raw.contains(MOCK_DISK_KEY));
        let d = overview_for(&cfg).disks.remove(0);
        assert!((d.rated_tbw_tb - 1000.0).abs() < 1e-9);
        assert!(d.tbw_overridden);
        assert!((d.safe_weekly_gb - 3846.153846).abs() < 1e-3, "1000TBW weekly: {}", d.safe_weekly_gb);
        assert_eq!(d.alert_level, "ok", "override raises budget -> ok: {:?}", d.alerts);
        assert!(d.alerts.is_empty(), "alerts should clear after budget override: {:?}", d.alerts);
    }

    #[test]
    fn hardware_write_counter_regression_is_clamped_to_zero() {
        let t = TempDir::new("regress");
        let cfg = cfg_in(&t);
        let day = 24 * 3_600_000u64;
        let now = 1_800_000_000_000u64;
        // 最新样本写入计数器小于旧样本（固件重置/换盘等异常）
        write_series(
            &cfg,
            &[
                (now - 3 * day, Some(metrics_u(10_000_000, 45, 92))),
                (now - 2 * day, Some(metrics_u(16_000_000, 45, 92))),
                (now, Some(metrics_u(8_000_000, 45, 92))),
            ],
        );
        let ov = overview_for(&cfg);
        let d = &ov.disks[0];
        assert_eq!(d.write_since_prev_bytes, Some(0), "regressed prev delta clamped to 0");
        assert!(d.hours_since_prev.unwrap() > 47.0);
        assert_eq!(d.write_7d_bytes, Some(0), "regressed 7d delta clamped to 0");
        assert_eq!(d.write_30d_bytes, Some(0), "regressed 30d delta clamped to 0");
        assert!(d.write_counter_regressed, "regression flag must be set");
        assert!(d.alerts.iter().any(|a| a.contains("倒退")), "regression hint expected: {:?}", d.alerts);
        assert_eq!(d.alert_level, "ok", "regression hint alone must not escalate alert level");
    }

    #[test]
    fn smart_history_truncates_to_1000_lines_and_skips_corrupt_lines() {
        let t = TempDir::new("hist1000");
        let cfg = cfg_in(&t);
        fs::create_dir_all(&cfg.history_dir).unwrap();
        let now = 1_800_000_000_000u64;
        let mut content = String::new();
        for i in 0..1005u64 {
            content.push_str(&serde_json::to_string(&sample_at(now + i, Some(metrics_u(0, 45, 92)))).unwrap());
            content.push('\n');
        }
        content.push_str("this line is corrupted {not json\n");
        content.push_str("\n");
        fs::write(cfg.smart_history_path(), content).unwrap();
        let loaded = load_smart_history(&cfg);
        assert_eq!(loaded.len(), 1005, "corrupt/blank line skipped, valid samples loaded");
        // 追加 1 条后应截断到 1000 行：原 1007 行（1005 有效 + 1 损坏 + 1 新样本）截掉最旧 7 条有效样本；
// 损坏行不是最旧行因此被保留（读取时跳过），有效样本剩 999 条。
        let newest = sample_at(now + 10_000, Some(metrics_u(0, 45, 92)));
        append_smart_sample(&cfg, &newest).expect("append");
        let text = fs::read_to_string(cfg.smart_history_path()).unwrap();
        let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
        assert_eq!(lines.len(), MAX_SMART_HISTORY_LINES, "file must be truncated to exactly 1000 lines");
        assert!(lines.iter().any(|l| l.contains("corrupted")), "corrupt non-oldest line is retained verbatim");
        let loaded = load_smart_history(&cfg);
        assert_eq!(loaded.len(), 999, "corrupt line skipped on load");
        assert_eq!(loaded.first().unwrap().timestamp_ms, now + 7, "oldest 7 valid samples truncated");
        assert_eq!(loaded.last().unwrap().timestamp_ms, now + 10_000);
        assert_eq!(serde_json::from_str::<SmartSample>(lines.last().unwrap()).unwrap().timestamp_ms, now + 10_000);
    }

    #[test]
    fn mock_backend_probe_sequence_triggers_warn_then_ok_after_override() {
        let t = TempDir::new("mockflow");
        let cfg = cfg_in(&t);
        let backend: Arc<dyn SmartElevationBackend + Send + Sync> = Arc::new(MockSmartBackend::new());
        // 初始：普通权限基础探测 -> 有 1 块合成盘，尚无 SMART
        let ov0 = evaluate_smart_overview(&cfg, &backend.basic_probe(), backend.task_status());
        assert_eq!(ov0.disks.len(), 1);
        assert_eq!(ov0.disks[0].disk_key, MOCK_DISK_KEY);
        assert!(!ov0.disks[0].has_smart);
        assert_eq!(ov0.disks[0].alert_level, "ok");
        assert!(!ov0.scheduled_task.enabled);

        // 第 1 次采样：只有 1 个样本，无周期增量，ok
        backend.run_elevated_probe(&cfg).expect("probe 1");
        let ov1 = evaluate_smart_overview(&cfg, &backend.basic_probe(), backend.task_status());
        let d = &ov1.disks[0];
        assert!(d.has_smart);
        assert_eq!(d.write_7d_bytes, None);
        assert_eq!(d.alert_level, "ok");

        // 第 2 次采样：新增 3,000,000 units = 1536 GB / 7 天 -> warn（300 TBW 默认）
        backend.run_elevated_probe(&cfg).expect("probe 2");
        let ov2 = evaluate_smart_overview(&cfg, &backend.basic_probe(), backend.task_status());
        let d = &ov2.disks[0];
        assert_eq!(d.write_since_prev_bytes, Some(1_536_000_000_000));
        assert_eq!(d.write_7d_bytes, Some(1_536_000_000_000));
        assert!((d.write_7d_gb.unwrap() - 1536.0).abs() < 1e-6);
        assert_eq!(d.alert_level, "warn", "1536 GB/7d must warn at default 300 TBW: {:?}", d.alerts);
        assert_eq!(ov2.history_sample_count, 2);

        // 覆盖 rated_tbw_tb=1000 -> 预算抬高 -> ok
        set_disk_tbw_override(&cfg, MOCK_DISK_KEY, 1000.0).expect("override");
        let ov3 = evaluate_smart_overview(&cfg, &backend.basic_probe(), backend.task_status());
        assert_eq!(ov3.disks[0].alert_level, "ok");
        assert!(ov3.disks[0].tbw_overridden);

        // Mock 计划任务开关只改内存状态，不触碰真实计划任务
        let st = backend.set_daily_task(true, &cfg).expect("mock enable");
        assert!(st.supported && st.enabled);
        assert!(st.detail.contains("MockSmartBackend"));
        let st = backend.set_daily_task(false, &cfg).expect("mock disable");
        assert!(!st.enabled);
        assert_eq!(backend.task_status().enabled, false);
    }

    #[test]
    fn nvme_ioctl_buffer_is_560_bytes_and_splits_512_byte_health_log() {
        // 1) 请求缓冲编码：560 = 8 头 + 40 STORAGE_PROTOCOL_SPECIFIC_DATA + 512 日志区
        let req = build_nvme_health_request(STORAGE_ADAPTER_PROTOCOL_SPECIFIC_PROPERTY);
        assert_eq!(req.len(), 560);
        assert_eq!(NVME_HEALTH_IOCTL_BUFFER_LEN, 560);
        assert_eq!(read_u32_le(&req, 0), Some(49));
        assert_eq!(read_u32_le(&req, 4), Some(0), "PropertyStandardQuery");
        assert_eq!(read_u32_le(&req, 8), Some(PROTOCOL_TYPE_NVME));
        assert_eq!(read_u32_le(&req, 12), Some(NVME_DATA_TYPE_LOG_PAGE));
        assert_eq!(read_u32_le(&req, 16), Some(NVME_LOG_PAGE_HEALTH_INFO));
        assert_eq!(read_u32_le(&req, 20), Some(0), "ProtocolDataRequestSubValue");
        assert_eq!(read_u32_le(&req, 24), Some(40), "ProtocolDataOffset must be sizeof(STORAGE_PROTOCOL_SPECIFIC_DATA)=40");
        assert_eq!(read_u32_le(&req, 28), Some(512), "ProtocolDataLength");
        assert!(req[32..48].iter().all(|b| *b == 0), "FixedProtocolReturnData + SubValue2..4 must be zero");
        assert!(req[48..560].iter().all(|b| *b == 0), "协议数据区初始为 0");
        let req50 = build_nvme_health_request(STORAGE_DEVICE_PROTOCOL_SPECIFIC_PROPERTY);
        assert_eq!(read_u32_le(&req50, 0), Some(50));
        assert_eq!(read_u32_le(&req50, 24), Some(40));

        // 2) 标准 560 字节 STORAGE_PROTOCOL_DATA_DESCRIPTOR 响应：头 8B + SPSD 40B + 512B Health Log
        let mut resp = [0u8; 560];
        resp[0..4].copy_from_slice(&1u32.to_le_bytes()); // Version
        resp[4..8].copy_from_slice(&48u32.to_le_bytes()); // Size = 8 + 40
        let b = 8usize;
        resp[b..b + 4].copy_from_slice(&PROTOCOL_TYPE_NVME.to_le_bytes());
        resp[b + 4..b + 8].copy_from_slice(&NVME_DATA_TYPE_LOG_PAGE.to_le_bytes());
        resp[b + 8..b + 12].copy_from_slice(&NVME_LOG_PAGE_HEALTH_INFO.to_le_bytes());
        resp[b + 12..b + 16].copy_from_slice(&0u32.to_le_bytes());
        resp[b + 16..b + 20].copy_from_slice(&40u32.to_le_bytes()); // ProtocolDataOffset
        resp[b + 20..b + 24].copy_from_slice(&512u32.to_le_bytes()); // ProtocolDataLength
        let mut log = [0u8; 512];
        log[0] = 0; // critical_warning
        log[1..3].copy_from_slice(&318u16.to_le_bytes()); // 318 K -> 45 C
        log[3] = 100; // available_spare
        log[4] = 10; // threshold
        log[5] = 8; // percentage_used -> health_remaining 92
        put_u128(&mut log, 32, 1_000_000); // read units
        put_u128(&mut log, 48, 2_000_000); // write units -> 1,024,000,000,000 B
        put_u128(&mut log, 112, 42); // power_cycles
        put_u128(&mut log, 128, 1_234); // power_on_hours
        put_u128(&mut log, 144, 3); // unsafe_shutdowns
        put_u128(&mut log, 160, 0); // media_errors
        put_u128(&mut log, 176, 9); // error_log_entries
        resp[48..560].copy_from_slice(&log);

        let m = parse_nvme_health_response(&resp).expect("560-byte descriptor must parse");
        assert_eq!(m.temperature_kelvin, 318);
        assert_eq!(m.temperature_c, Some(45));
        assert_eq!(m.health_remaining_pct, 92);
        assert_eq!(m.data_units_written, 2_000_000);
        assert_eq!(m.host_write_bytes, 1_024_000_000_000);
        assert_eq!(m.host_read_bytes, 512_000_000_000);
        assert_eq!(m.power_cycles, 42);
        assert_eq!(m.power_on_hours, 1_234);
        assert_eq!(m.unsafe_shutdowns, 3);
        assert_eq!(m.media_errors, 0);
        assert_eq!(m.error_log_entries, 9);

        // 3) 越界 / 长度不足必须拒绝：旧 32 字节偏移（ProtocolDataOffset=32）与 552 字节截断响应
        let mut bad_off = resp;
        bad_off[8 + 16..8 + 20].copy_from_slice(&32u32.to_le_bytes());
        assert!(parse_nvme_health_response(&bad_off).is_err(), "ProtocolDataOffset=32 must be rejected");
        assert!(parse_nvme_health_response(&resp[..552]).is_err(), "truncated 552-byte response must be rejected");
        let mut short_len = resp;
        short_len[8 + 20..8 + 24].copy_from_slice(&511u32.to_le_bytes());
        assert!(parse_nvme_health_response(&short_len).is_err(), "ProtocolDataLength<512 must be rejected");
    }
}