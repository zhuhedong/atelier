use crate::channels::RdpdrFolderPolicy;
use ironrdp::core::impl_as_any;
use ironrdp::pdu::PduResult;
use ironrdp::rdpdr::RdpdrBackend;
use ironrdp::rdpdr::pdu::RdpdrPdu;
use ironrdp::rdpdr::pdu::efs::{
    Boolean, Characteristics, ClientDriveQueryDirectoryResponse,
    ClientDriveQueryInformationResponse, ClientDriveQueryVolumeInformationResponse,
    ClientDriveSetInformationResponse, CreateDisposition, CreateOptions, DeviceCloseRequest,
    DeviceCloseResponse, DeviceControlRequest, DeviceControlResponse, DeviceCreateRequest,
    DeviceCreateResponse, DeviceIoRequest, DeviceIoResponse, DeviceReadRequest, DeviceReadResponse,
    DeviceWriteRequest, DeviceWriteResponse, FileAttributeTagInformation, FileAttributes,
    FileBasicInformation, FileBothDirectoryInformation, FileDirectoryInformation,
    FileFsAttributeInformation, FileFsDeviceInformation, FileFsFullSizeInformation,
    FileFsSizeInformation, FileFsVolumeInformation, FileFullDirectoryInformation,
    FileInformationClass, FileInformationClassLevel, FileNamesInformation,
    FileStandardInformation, FileSystemAttributes, FileSystemInformationClass,
    FileSystemInformationClassLevel, Information, NtStatus, ServerDeviceAnnounceResponse,
    ServerDriveIoRequest, ServerDriveLockControlRequest, ServerDriveNotifyChangeDirectoryRequest,
    ServerDriveQueryDirectoryRequest, ServerDriveQueryInformationRequest,
    ServerDriveQueryVolumeInformationRequest,
};
use ironrdp::rdpdr::pdu::esc::{ScardCall, ScardIoCtlCode};
use ironrdp::svc::{ChannelFlags, SvcMessage};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

struct OpenHandle {
    path: PathBuf,
    is_dir: bool,
    dir_entries: Option<Vec<(String, PathBuf)>>,
    dir_cursor: usize,
}

/// Cross-platform (Windows + macOS) `RDPDR` filesystem backend strictly confined to ONE
/// explicitly authorized exchange folder via `RdpdrFolderPolicy`.
#[derive(Debug)]
pub struct AtelierRdpdrBackend {
    policy: RdpdrFolderPolicy,
    next_file_id: u32,
    handles: HashMap<u32, OpenHandle>,
}

impl std::fmt::Debug for OpenHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenHandle")
            .field("path", &self.path)
            .field("is_dir", &self.is_dir)
            .finish()
    }
}

impl AtelierRdpdrBackend {
    pub fn new(policy: RdpdrFolderPolicy) -> Self {
        Self {
            policy,
            next_file_id: 1,
            handles: HashMap::new(),
        }
    }

    fn svc_msg(pdu: RdpdrPdu) -> SvcMessage {
        SvcMessage::from(pdu).with_flags(ChannelFlags::FIRST | ChannelFlags::LAST)
    }

    fn handle_create(&mut self, req: DeviceCreateRequest) -> SvcMessage {
        let wants_write = matches!(
            req.create_disposition,
            CreateDisposition::FILE_CREATE
                | CreateDisposition::FILE_OVERWRITE
                | CreateDisposition::FILE_OVERWRITE_IF
                | CreateDisposition::FILE_SUPERSEDE
        );
        // Strip NUL terminators from Windows UTF-16LE RDPDR paths so `\` / `\0` open root cleanly!
        let cleaned = req.path.trim_matches('\0');
        let rel = cleaned.trim_start_matches(['\\', '/']);
        let resolved = match self.policy.resolve_access(rel, wants_write) {
            Ok(p) => p,
            Err(_) => {
                return Self::svc_msg(RdpdrPdu::DeviceCreateResponse(DeviceCreateResponse {
                    device_io_reply: DeviceIoResponse::new(
                        req.device_io_request,
                        NtStatus::ACCESS_DENIED,
                    ),
                    file_id: 0,
                    information: Information::empty(),
                }));
            }
        };

        let wants_dir = req
            .create_options
            .contains(CreateOptions::FILE_DIRECTORY_FILE);
        let mut info_flag = Information::FILE_OPENED;

        if !resolved.exists() {
            if wants_write {
                let created = if wants_dir {
                    std::fs::create_dir_all(&resolved).map(|_| ())
                } else {
                    File::create(&resolved).map(|_| ())
                };
                if created.is_err() {
                    return Self::svc_msg(RdpdrPdu::DeviceCreateResponse(DeviceCreateResponse {
                        device_io_reply: DeviceIoResponse::new(
                            req.device_io_request,
                            NtStatus::ACCESS_DENIED,
                        ),
                        file_id: 0,
                        information: Information::empty(),
                    }));
                }
                info_flag = Information::FILE_SUPERSEDED;
            } else {
                return Self::svc_msg(RdpdrPdu::DeviceCreateResponse(DeviceCreateResponse {
                    device_io_reply: DeviceIoResponse::new(
                        req.device_io_request,
                        NtStatus::NO_SUCH_FILE,
                    ),
                    file_id: 0,
                    information: Information::empty(),
                }));
            }
        } else if wants_write
            && !resolved.is_dir()
            && matches!(
                req.create_disposition,
                CreateDisposition::FILE_OVERWRITE
                    | CreateDisposition::FILE_OVERWRITE_IF
                    | CreateDisposition::FILE_SUPERSEDE
            )
        {
            if File::create(&resolved).is_err() {
                return Self::svc_msg(RdpdrPdu::DeviceCreateResponse(DeviceCreateResponse {
                    device_io_reply: DeviceIoResponse::new(
                        req.device_io_request,
                        NtStatus::ACCESS_DENIED,
                    ),
                    file_id: 0,
                    information: Information::empty(),
                }));
            }
            info_flag = Information::FILE_OVERWRITTEN;
        }

        let is_dir = resolved.is_dir();
        let file_id = self.next_file_id;
        self.next_file_id = self.next_file_id.wrapping_add(1).max(1);
        self.handles.insert(
            file_id,
            OpenHandle {
                path: resolved,
                is_dir,
                dir_entries: None,
                dir_cursor: 0,
            },
        );

        Self::svc_msg(RdpdrPdu::DeviceCreateResponse(DeviceCreateResponse {
            device_io_reply: DeviceIoResponse::new(req.device_io_request, NtStatus::SUCCESS),
            file_id,
            information: info_flag,
        }))
    }

    fn handle_close(&mut self, req: DeviceCloseRequest) -> SvcMessage {
        self.handles.remove(&req.device_io_request.file_id);
        Self::svc_msg(RdpdrPdu::DeviceCloseResponse(DeviceCloseResponse {
            device_io_response: DeviceIoResponse::new(req.device_io_request, NtStatus::SUCCESS),
        }))
    }

    fn handle_read(&mut self, req: DeviceReadRequest) -> SvcMessage {
        let Some(h) = self.handles.get(&req.device_io_request.file_id) else {
            return Self::svc_msg(RdpdrPdu::DeviceReadResponse(DeviceReadResponse {
                device_io_reply: DeviceIoResponse::new(
                    req.device_io_request,
                    NtStatus::UNSUCCESSFUL,
                ),
                read_data: Vec::new(),
            }));
        };
        if h.is_dir {
            return Self::svc_msg(RdpdrPdu::DeviceReadResponse(DeviceReadResponse {
                device_io_reply: DeviceIoResponse::new(
                    req.device_io_request,
                    NtStatus::ACCESS_DENIED,
                ),
                read_data: Vec::new(),
            }));
        }
        let max_len = (req.length as usize).min(4 * 1024 * 1024);
        let mut buf = vec![0u8; max_len];
        match File::open(&h.path)
            .and_then(|mut f| {
                f.seek(SeekFrom::Start(req.offset))?;
                let n = f.read(&mut buf)?;
                buf.truncate(n);
                Ok(buf)
            }) {
            Ok(read_data) => Self::svc_msg(RdpdrPdu::DeviceReadResponse(DeviceReadResponse {
                device_io_reply: DeviceIoResponse::new(req.device_io_request, NtStatus::SUCCESS),
                read_data,
            })),
            Err(_) => Self::svc_msg(RdpdrPdu::DeviceReadResponse(DeviceReadResponse {
                device_io_reply: DeviceIoResponse::new(
                    req.device_io_request,
                    NtStatus::UNSUCCESSFUL,
                ),
                read_data: Vec::new(),
            })),
        }
    }

    fn handle_write(&mut self, req: DeviceWriteRequest) -> SvcMessage {
        let is_read_only = self
            .policy
            .active_grant()
            .map(|g| g.read_only)
            .unwrap_or(true);
        if is_read_only {
            return Self::svc_msg(RdpdrPdu::DeviceWriteResponse(DeviceWriteResponse {
                device_io_reply: DeviceIoResponse::new(
                    req.device_io_request,
                    NtStatus::ACCESS_DENIED,
                ),
                length: 0,
            }));
        }
        let Some(h) = self.handles.get(&req.device_io_request.file_id) else {
            return Self::svc_msg(RdpdrPdu::DeviceWriteResponse(DeviceWriteResponse {
                device_io_reply: DeviceIoResponse::new(
                    req.device_io_request,
                    NtStatus::UNSUCCESSFUL,
                ),
                length: 0,
            }));
        };
        let written = OpenOptions::new()
            .write(true)
            .open(&h.path)
            .and_then(|mut f| {
                f.seek(SeekFrom::Start(req.offset))?;
                f.write(&req.write_data)
            });
        match written {
            Ok(n) => Self::svc_msg(RdpdrPdu::DeviceWriteResponse(DeviceWriteResponse {
                device_io_reply: DeviceIoResponse::new(req.device_io_request, NtStatus::SUCCESS),
                length: n as u32,
            })),
            Err(_) => Self::svc_msg(RdpdrPdu::DeviceWriteResponse(DeviceWriteResponse {
                device_io_reply: DeviceIoResponse::new(
                    req.device_io_request,
                    NtStatus::ACCESS_DENIED,
                ),
                length: 0,
            })),
        }
    }

    fn handle_query_info(&mut self, req: ServerDriveQueryInformationRequest) -> SvcMessage {
        let Some(h) = self.handles.get(&req.device_io_request.file_id) else {
            return Self::svc_msg(RdpdrPdu::ClientDriveQueryInformationResponse(
                ClientDriveQueryInformationResponse {
                    device_io_response: DeviceIoResponse::new(
                        req.device_io_request,
                        NtStatus::UNSUCCESSFUL,
                    ),
                    buffer: None,
                },
            ));
        };
        let Ok(meta) = std::fs::metadata(&h.path) else {
            return Self::svc_msg(RdpdrPdu::ClientDriveQueryInformationResponse(
                ClientDriveQueryInformationResponse {
                    device_io_response: DeviceIoResponse::new(
                        req.device_io_request,
                        NtStatus::NO_SUCH_FILE,
                    ),
                    buffer: None,
                },
            ));
        };
        let read_only = self
            .policy
            .active_grant()
            .map(|g| g.read_only)
            .unwrap_or(true);
        let attrs = meta_to_attrs(&meta, read_only);
        let mtime = system_time_to_filetime(meta.modified().ok());
        let ctime = system_time_to_filetime(meta.created().ok());
        let atime = system_time_to_filetime(meta.accessed().ok());
        let len = meta.len() as i64;

        let class = match req.file_info_class_lvl {
            FileInformationClassLevel::FILE_BASIC_INFORMATION => {
                Some(FileInformationClass::Basic(FileBasicInformation {
                    creation_time: ctime,
                    last_access_time: atime,
                    last_write_time: mtime,
                    change_time: mtime,
                    file_attributes: attrs,
                }))
            }
            FileInformationClassLevel::FILE_STANDARD_INFORMATION => {
                Some(FileInformationClass::Standard(FileStandardInformation {
                    allocation_size: len,
                    end_of_file: len,
                    number_of_links: 1,
                    delete_pending: Boolean::False,
                    directory: if meta.is_dir() {
                        Boolean::True
                    } else {
                        Boolean::False
                    },
                }))
            }
            FileInformationClassLevel::FILE_ATTRIBUTE_TAG_INFORMATION => {
                Some(FileInformationClass::AttributeTag(
                    FileAttributeTagInformation {
                        file_attributes: attrs,
                        reparse_tag: 0,
                    },
                ))
            }
            _ => None,
        };

        let status = if class.is_some() {
            NtStatus::SUCCESS
        } else {
            NtStatus::NOT_SUPPORTED
        };
        Self::svc_msg(RdpdrPdu::ClientDriveQueryInformationResponse(
            ClientDriveQueryInformationResponse {
                device_io_response: DeviceIoResponse::new(req.device_io_request, status),
                buffer: class,
            },
        ))
    }

    fn handle_query_dir(&mut self, req: ServerDriveQueryDirectoryRequest) -> SvcMessage {
        let read_only = self
            .policy
            .active_grant()
            .map(|g| g.read_only)
            .unwrap_or(true);
        let Some(h) = self.handles.get_mut(&req.device_io_request.file_id) else {
            return Self::svc_msg(RdpdrPdu::ClientDriveQueryDirectoryResponse(
                ClientDriveQueryDirectoryResponse {
                    device_io_reply: DeviceIoResponse::new(
                        req.device_io_request,
                        NtStatus::UNSUCCESSFUL,
                    ),
                    buffer: None,
                },
            ));
        };

        let is_initial = req.initial_query > 0 || h.dir_entries.is_none();
        if is_initial {
            let cleaned = req.path.trim_matches('\0');
            let pattern = cleaned
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or("*")
                .to_string();
            let mut entries = Vec::new();
            if let Ok(rd) = std::fs::read_dir(&h.path) {
                for entry in rd.flatten() {
                    let path = entry.path();
                    if !self.policy.is_entry_confined(&path) {
                        continue;
                    }
                    let name = entry.file_name().to_string_lossy().to_string();
                    if wildcard_match(&pattern, &name) {
                        entries.push((name, path));
                    }
                }
            }
            h.dir_entries = Some(entries);
            h.dir_cursor = 0;
        }

        let entries = h.dir_entries.as_ref().expect("initialized");
        if h.dir_cursor >= entries.len() {
            // Per MS-RDPEFS / Windows Explorer: initial query with 0 matches returns NO_SUCH_FILE,
            // subsequent queries after exhausting results return NO_MORE_FILES.
            let status = if is_initial && entries.is_empty() {
                NtStatus::NO_SUCH_FILE
            } else {
                NtStatus::NO_MORE_FILES
            };
            return Self::svc_msg(RdpdrPdu::ClientDriveQueryDirectoryResponse(
                ClientDriveQueryDirectoryResponse {
                    device_io_reply: DeviceIoResponse::new(req.device_io_request, status),
                    buffer: None,
                },
            ));
        }

        let (name, entry_path) = entries[h.dir_cursor].clone();
        h.dir_cursor += 1;
        let meta = std::fs::metadata(&entry_path).ok();
        let attrs = meta
            .as_ref()
            .map(|m| meta_to_attrs(m, read_only))
            .unwrap_or(FileAttributes::FILE_ATTRIBUTE_NORMAL);
        let len = meta.as_ref().map(|m| m.len() as i64).unwrap_or(0);
        let mtime = system_time_to_filetime(meta.as_ref().and_then(|m| m.modified().ok()));
        let ctime = system_time_to_filetime(meta.as_ref().and_then(|m| m.created().ok()));
        let atime = system_time_to_filetime(meta.as_ref().and_then(|m| m.accessed().ok()));

        let info = match req.file_info_class_lvl {
            FileInformationClassLevel::FILE_DIRECTORY_INFORMATION => {
                FileInformationClass::Directory(FileDirectoryInformation {
                    next_entry_offset: 0,
                    file_index: 0,
                    creation_time: ctime,
                    last_access_time: atime,
                    last_write_time: mtime,
                    change_time: mtime,
                    end_of_file: len,
                    allocation_size: len,
                    file_attributes: attrs,
                    file_name: name,
                })
            }
            FileInformationClassLevel::FILE_FULL_DIRECTORY_INFORMATION => {
                FileInformationClass::FullDirectory(FileFullDirectoryInformation {
                    next_entry_offset: 0,
                    file_index: 0,
                    creation_time: ctime,
                    last_access_time: atime,
                    last_write_time: mtime,
                    change_time: mtime,
                    end_of_file: len,
                    allocation_size: len,
                    file_attributes: attrs,
                    ea_size: 0,
                    file_name: name,
                })
            }
            FileInformationClassLevel::FILE_NAMES_INFORMATION => {
                FileInformationClass::Names(FileNamesInformation::new(name))
            }
            _ => FileInformationClass::BothDirectory(FileBothDirectoryInformation {
                next_entry_offset: 0,
                file_index: 0,
                creation_time: ctime,
                last_access_time: atime,
                last_write_time: mtime,
                change_time: mtime,
                end_of_file: len,
                allocation_size: len,
                file_attributes: attrs,
                ea_size: 0,
                short_name_length: 0,
                short_name: [0u8; 24],
                file_name: name,
            }),
        };

        Self::svc_msg(RdpdrPdu::ClientDriveQueryDirectoryResponse(
            ClientDriveQueryDirectoryResponse {
                device_io_reply: DeviceIoResponse::new(req.device_io_request, NtStatus::SUCCESS),
                buffer: Some(info),
            },
        ))
    }

    fn handle_query_volume(
        &mut self,
        req: ServerDriveQueryVolumeInformationRequest,
    ) -> SvcMessage {
        let share_label = self
            .policy
            .active_grant()
            .map(|g| g.share_name.clone())
            .unwrap_or_else(|| "ATELIER".into());
        let read_only = self
            .policy
            .active_grant()
            .map(|g| g.read_only)
            .unwrap_or(true);
        let fs_attrs = if read_only {
            FileSystemAttributes::FILE_READ_ONLY_VOLUME
                | FileSystemAttributes::FILE_UNICODE_ON_DISK
        } else {
            FileSystemAttributes::FILE_UNICODE_ON_DISK
                | FileSystemAttributes::FILE_CASE_PRESERVED_NAMES
        };

        let class = match req.fs_info_class_lvl {
            FileSystemInformationClassLevel::FILE_FS_VOLUME_INFORMATION => {
                Some(FileSystemInformationClass::FileFsVolumeInformation(
                    FileFsVolumeInformation {
                        volume_creation_time: system_time_to_filetime(Some(SystemTime::now())),
                        volume_serial_number: 0x4154_4C52,
                        supports_objects: Boolean::False,
                        volume_label: share_label,
                    },
                ))
            }
            FileSystemInformationClassLevel::FILE_FS_SIZE_INFORMATION => {
                Some(FileSystemInformationClass::FileFsSizeInformation(
                    FileFsSizeInformation {
                        total_alloc_units: 1024 * 1024,
                        available_alloc_units: 512 * 1024,
                        sectors_per_alloc_unit: 8,
                        bytes_per_sector: 512,
                    },
                ))
            }
            FileSystemInformationClassLevel::FILE_FS_FULL_SIZE_INFORMATION => {
                Some(FileSystemInformationClass::FileFsFullSizeInformation(
                    FileFsFullSizeInformation {
                        total_alloc_units: 1024 * 1024,
                        caller_available_alloc_units: 512 * 1024,
                        actual_available_alloc_units: 512 * 1024,
                        sectors_per_alloc_unit: 8,
                        bytes_per_sector: 512,
                    },
                ))
            }
            FileSystemInformationClassLevel::FILE_FS_ATTRIBUTE_INFORMATION => {
                Some(FileSystemInformationClass::FileFsAttributeInformation(
                    FileFsAttributeInformation {
                        file_system_attributes: fs_attrs,
                        max_component_name_len: 255,
                        file_system_name: "ATELIERFS".into(),
                    },
                ))
            }
            FileSystemInformationClassLevel::FILE_FS_DEVICE_INFORMATION => {
                Some(FileSystemInformationClass::FileFsDeviceInformation(
                    FileFsDeviceInformation {
                        device_type: 0x0000_0007, // FILE_DEVICE_DISK
                        characteristics: Characteristics::FILE_REMOTE_DEVICE,
                    },
                ))
            }
            _ => None,
        };

        let status = if class.is_some() {
            NtStatus::SUCCESS
        } else {
            NtStatus::NOT_SUPPORTED
        };
        Self::svc_msg(RdpdrPdu::ClientDriveQueryVolumeInformationResponse(
            ClientDriveQueryVolumeInformationResponse {
                device_io_reply: DeviceIoResponse::new(req.device_io_request, status),
                buffer: class,
            },
        ))
    }

    fn reply_ctrl_status(io_req: DeviceIoRequest, status: NtStatus) -> SvcMessage {
        Self::svc_msg(RdpdrPdu::DeviceControlResponse(DeviceControlResponse {
            device_io_reply: DeviceIoResponse::new(io_req, status),
            output_buffer: None,
        }))
    }
}

impl_as_any!(AtelierRdpdrBackend);

impl RdpdrBackend for AtelierRdpdrBackend {
    fn handle_server_device_announce_response(
        &mut self,
        _pdu: ServerDeviceAnnounceResponse,
    ) -> PduResult<()> {
        Ok(())
    }

    fn handle_scard_call(
        &mut self,
        _req: DeviceControlRequest<ScardIoCtlCode>,
        _call: ScardCall,
    ) -> PduResult<()> {
        Ok(())
    }

    fn handle_drive_io_request(&mut self, req: ServerDriveIoRequest) -> PduResult<Vec<SvcMessage>> {
        let msg = match req {
            ServerDriveIoRequest::ServerCreateDriveRequest(r) => self.handle_create(r),
            ServerDriveIoRequest::DeviceCloseRequest(r) => self.handle_close(r),
            ServerDriveIoRequest::DeviceReadRequest(r) => self.handle_read(r),
            ServerDriveIoRequest::DeviceWriteRequest(r) => self.handle_write(r),
            ServerDriveIoRequest::ServerDriveQueryInformationRequest(r) => self.handle_query_info(r),
            ServerDriveIoRequest::ServerDriveQueryDirectoryRequest(r) => self.handle_query_dir(r),
            ServerDriveIoRequest::ServerDriveQueryVolumeInformationRequest(r) => {
                self.handle_query_volume(r)
            }
            ServerDriveIoRequest::ServerDriveSetInformationRequest(r) => {
                match ClientDriveSetInformationResponse::new(&r, NtStatus::ACCESS_DENIED) {
                    Ok(resp) => Self::svc_msg(RdpdrPdu::ClientDriveSetInformationResponse(resp)),
                    Err(_) => Self::reply_ctrl_status(r.device_io_request, NtStatus::ACCESS_DENIED),
                }
            }
            ServerDriveIoRequest::ServerDriveLockControlRequest(ServerDriveLockControlRequest {
                device_io_request,
                ..
            }) => Self::reply_ctrl_status(device_io_request, NtStatus::SUCCESS),
            ServerDriveIoRequest::ServerDriveNotifyChangeDirectoryRequest(
                ServerDriveNotifyChangeDirectoryRequest {
                    device_io_request, ..
                },
            ) => Self::reply_ctrl_status(device_io_request, NtStatus::NOT_SUPPORTED),
            ServerDriveIoRequest::DeviceControlRequest(r) => {
                Self::reply_ctrl_status(r.header, NtStatus::NOT_SUPPORTED)
            }
        };
        Ok(vec![msg])
    }
}

fn meta_to_attrs(meta: &std::fs::Metadata, read_only: bool) -> FileAttributes {
    let mut attrs = if meta.is_dir() {
        FileAttributes::FILE_ATTRIBUTE_DIRECTORY
    } else {
        FileAttributes::FILE_ATTRIBUTE_NORMAL
    };
    if read_only || meta.permissions().readonly() {
        attrs |= FileAttributes::FILE_ATTRIBUTE_READONLY;
    }
    attrs
}

/// Convert `SystemTime` to Windows `FILETIME` (100ns ticks since 1601-01-01 UTC).
fn system_time_to_filetime(t: Option<SystemTime>) -> i64 {
    const EPOCH_DIFF_SECS: u64 = 11_644_473_600;
    let secs = t
        .and_then(|st| st.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    ((secs + EPOCH_DIFF_SECS) * 10_000_000) as i64
}

/// Simple case-insensitive wildcard matching (`*` and `?`) for Windows `QueryDirectory` filters.
pub fn wildcard_match(pattern: &str, name: &str) -> bool {
    if pattern.is_empty() || pattern == "*" || pattern == "*.*" {
        return true;
    }
    let p: Vec<char> = pattern.to_ascii_lowercase().chars().collect();
    let s: Vec<char> = name.to_ascii_lowercase().chars().collect();
    let (mut pi, mut si) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);

    while si < s.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = si;
            pi += 1;
        } else if let Some(star) = star_idx {
            pi = star + 1;
            match_idx += 1;
            si = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn active_drive_announcement(policy: &RdpdrFolderPolicy) -> Option<(u32, String)> {
    policy
        .active_grant()
        .map(|g| (1u32, g.share_name.clone()))
}

pub fn check_handle_path_valid(path: &Path) -> bool {
    path.exists()
}
