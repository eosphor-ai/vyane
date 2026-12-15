#![cfg(windows)]
#![allow(
    unsafe_code,
    reason = "Win32 AppContainer, ACL, desktop and process ownership boundary"
)]

use crate::snapshot::{Destination, link};
use std::{
    ffi::{OsStr, OsString},
    fs::{File, OpenOptions},
    io::{self, PipeReader, PipeWriter},
    mem::{size_of, size_of_val},
    os::windows::{
        ffi::OsStrExt,
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Component, Path},
    ptr::{null, null_mut},
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::*, Isolation::*, *},
    Storage::FileSystem::*,
    System::{
        Diagnostics::ToolHelp::*, JobObjects::*, Registry::*, StationsAndDesktops::*, Threading::*,
    },
};

fn wide(s: impl AsRef<OsStr>) -> io::Result<Vec<u16>> {
    let mut data: Vec<_> = s.as_ref().encode_wide().collect();
    if data.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    data.push(0);
    Ok(data)
}

fn check(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
fn hr(code: i32) -> io::Result<()> {
    if code < 0 {
        Err(io::Error::from_raw_os_error(code))
    } else {
        Ok(())
    }
}

// SAFETY: only used for newly owned kernel objects closed by CloseHandle.
unsafe fn owned(raw: HANDLE) -> io::Result<OwnedHandle> {
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}
struct Local(HLOCAL);
impl Drop for Local {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}

// SAFETY: conversion APIs return a LocalAlloc'd, terminated UTF-16 string.
unsafe fn take_text(p: *mut u16) -> io::Result<String> {
    let _mem = Local(p.cast());
    let mut n = 0;
    unsafe {
        while *p.add(n) != 0 {
            n += 1;
        }
        String::from_utf16(std::slice::from_raw_parts(p, n)).map_err(io::Error::other)
    }
}

// SAFETY: sid must remain a valid SID for the duration of the call.
unsafe fn sid_string(sid: PSID) -> io::Result<String> {
    let mut p = null_mut();
    unsafe {
        check(ConvertSidToStringSidW(sid, &mut p))?;
        take_text(p)
    }
}

fn user_sid() -> io::Result<String> {
    // SAFETY: the aligned buffer owns TOKEN_USER and its SID through conversion.
    unsafe {
        let mut token = null_mut();
        check(OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY,
            &mut token,
        ))?;
        let token = owned(token)?;
        let mut buf = [0usize; 64];
        let ptr = buf.as_mut_ptr().cast();
        check(GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            ptr,
            size_of_val(&buf) as u32,
            &mut 0,
        ))?;
        sid_string((*ptr.cast::<TOKEN_USER>()).User.Sid)
    }
}

pub(crate) struct Sid(PSID);
impl Drop for Sid {
    fn drop(&mut self) {
        unsafe {
            FreeSid(self.0);
        }
    }
}

impl Sid {
    pub(crate) fn derive(name: &str) -> io::Result<Self> {
        let mut sid = null_mut();
        // SAFETY: the name is terminated and the returned SID is owned by Sid.
        unsafe {
            hr(DeriveAppContainerSidFromAppContainerName(
                wide(name)?.as_ptr(),
                &mut sid,
            ))?;
        }
        Ok(Self(sid))
    }
    pub(crate) fn create(name: &str) -> io::Result<Self> {
        let w = wide(name)?;
        let mut sid = null_mut();
        // SAFETY: all three strings remain live and capabilities are set only at launch.
        let code = unsafe {
            CreateAppContainerProfile(w.as_ptr(), w.as_ptr(), w.as_ptr(), null(), 0, &mut sid)
        };
        if code as u32 == 0x800700b7 {
            return Self::derive(name);
        }
        hr(code)?;
        Ok(Self(sid))
    }
    pub(crate) fn registered(&self) -> io::Result<bool> {
        let key = wide(format!(
            r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings\{}",
            unsafe { sid_string(self.0)? }
        ))?;
        let mut h = null_mut();
        // SAFETY: registry handles require RegCloseKey only on successful open.
        unsafe {
            match RegOpenKeyExW(HKEY_CURRENT_USER, key.as_ptr(), 0, KEY_READ, &mut h) {
                ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(false),
                ERROR_SUCCESS => {
                    RegCloseKey(h);
                    Ok(true)
                }
                e => Err(io::Error::from_raw_os_error(e as i32)),
            }
        }
    }
}

#[cfg(test)]
fn delete_profile(name: &str) -> io::Result<()> {
    unsafe { hr(DeleteAppContainerProfile(wide(name)?.as_ptr())) }
}

pub(crate) fn no_follow(opts: &mut OpenOptions) {
    opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
}
pub(crate) fn pin_dir(path: &Path) -> io::Result<File> {
    let f = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES | READ_CONTROL)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    let meta = f.metadata()?;
    if !meta.is_dir() || link(&meta) {
        return Err(io::Error::other("unsafe directory"));
    }
    Ok(f)
}

pub(crate) fn pin_chain(path: &Path) -> io::Result<Vec<File>> {
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(io::Error::other(
            "expected absolute path without parent references",
        ));
    }
    let mut pins = Vec::new();
    for dir in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
        pins.push(pin_dir(dir)?);
    }
    Ok(pins)
}

pub(crate) fn open_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    no_follow(&mut opts);
    let file = opts.read(true).share_mode(FILE_SHARE_READ).open(path)?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the file handle remains open and info has the required layout.
    unsafe {
        check(GetFileInformationByHandle(file.as_raw_handle(), &mut info))?;
    }
    let meta = file.metadata()?;
    if link(&meta) || !meta.is_file() || info.nNumberOfLinks != 1 {
        return Err(io::Error::other("unsafe file"));
    }
    Ok(file)
}

pub(crate) struct Acl(Local);
impl Acl {
    fn parse(sddl: &str) -> io::Result<Self> {
        let mut sd = null_mut();
        // SAFETY: Windows allocates the entire self-relative descriptor.
        unsafe {
            check(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(sddl)?.as_ptr(),
                1,
                &mut sd,
                null_mut(),
            ))?;
        }
        Ok(Self(Local(sd)))
    }

    pub(crate) fn filesystem(sid: &Sid, writable: bool, dir: bool) -> io::Result<Self> {
        let flags = if dir { "OICI" } else { "" };
        let access = if writable { "FA" } else { "0x1200a9" };
        let user = user_sid()?;
        let package = unsafe { sid_string(sid.0)? };
        Self::parse(&format!(
            "D:P(A;{flags};FA;;;{user})(A;{flags};FA;;;SY)(A;{flags};FA;;;BA)(A;{flags};{access};;;{package})S:(ML;{flags};NW;;;LW)"
        ))
    }

    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0.0,
            bInheritHandle: 0,
        }
    }
    fn canonical(&self) -> io::Result<String> {
        let mut text = null_mut();
        // SAFETY: export both ACLs from this owned security descriptor, including the label.
        unsafe {
            check(ConvertSecurityDescriptorToStringSecurityDescriptorW(
                self.0.0,
                1,
                DACL_SECURITY_INFORMATION | SACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION,
                &mut text,
                null_mut(),
            ))?;
            take_text(text)
        }
    }
    pub(crate) fn validate(&self, file: &File) -> io::Result<()> {
        let mut sd = null_mut();
        let mut owner = null_mut();
        // SAFETY: owner points into the returned descriptor, retained until after validation.
        let result = unsafe {
            GetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut sd,
            )
        };
        if result != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(result as i32));
        }
        let actual = Self(Local(sd));
        // Windows may set SE_SACL_AUTO_INHERITED. Do not normalize any ACE flags.
        // Compare complete canonical SDDL, including flags, masks and the exact ACE count.
        if owner.is_null()
            || ![user_sid()?, "S-1-5-32-544".to_owned()].contains(&unsafe { sid_string(owner)? })
            || actual.canonical()?.replace("S:AI(", "S:(") != self.canonical()?
        {
            return Err(io::Error::other(
                "unexpected sandbox owner, protected DACL or integrity label",
            ));
        }
        Ok(())
    }

    pub(crate) fn mkdir(&self, p: &Path) -> io::Result<()> {
        // SAFETY: protected ACL applied at creation, never repair an existing path.
        unsafe { check(CreateDirectoryW(wide(p)?.as_ptr(), &self.attributes())) }
    }
    pub(crate) fn create(&self, p: &Path) -> io::Result<File> {
        // SAFETY: CREATE_NEW prevents opening an existing file or following a link.
        unsafe {
            Ok(File::from(owned(CreateFileW(
                wide(p)?.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ,
                &self.attributes(),
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            ))?))
        }
    }
}

pub(crate) struct ReadOnly {
    pub(crate) dir: Acl,
    pub(crate) file: Acl,
}
impl Destination for ReadOnly {
    fn directory(&self, p: &Path) -> io::Result<()> {
        self.dir.mkdir(p)
    }
    fn file(&self, p: &Path) -> io::Result<File> {
        self.file.create(p)
    }
}

pub(crate) fn image_busy(image: &Path) -> io::Result<bool> {
    let expected = image.canonicalize()?;
    // SAFETY: snapshot and process handles are scoped. Only the reported portion
    // of the image buffer is used, and failures on matching names fail closed.
    unsafe {
        let snapshot = owned(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0))?;
        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        check(Process32FirstW(snapshot.as_raw_handle(), &mut entry))?;
        loop {
            let n = entry
                .szExeFile
                .iter()
                .position(|c| *c == 0)
                .unwrap_or(entry.szExeFile.len());
            if String::from_utf16_lossy(&entry.szExeFile[..n]).eq_ignore_ascii_case("agy.exe") {
                let proc = owned(OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION,
                    0,
                    entry.th32ProcessID,
                ))?;
                let mut buf = vec![0u16; 32768];
                let mut size = buf.len() as u32;
                check(QueryFullProcessImageNameW(
                    proc.as_raw_handle(),
                    0,
                    buf.as_mut_ptr(),
                    &mut size,
                ))?;
                let name = String::from_utf16(&buf[..size as usize]).map_err(io::Error::other)?;
                if Path::new(&name)
                    .canonicalize()?
                    .to_string_lossy()
                    .to_lowercase()
                    == expected.to_string_lossy().to_lowercase()
                {
                    return Ok(true);
                }
            }
            if Process32NextW(snapshot.as_raw_handle(), &mut entry) == 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
                    return Ok(false);
                }
                return Err(err);
            }
        }
    }
}

struct Desktop {
    raw: usize,
    name: String,
}
impl Drop for Desktop {
    fn drop(&mut self) {
        unsafe {
            CloseDesktop(self.raw as HDESK);
        }
    }
}

impl Desktop {
    fn new(sid: &Sid) -> io::Result<Self> {
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes).map_err(io::Error::other)?;
        let random = u128::from_le_bytes(bytes);
        let name = format!("vyane-ac-{random:032x}");
        let user = user_sid()?;
        let package = unsafe { sid_string(sid.0)? };
        let acl = Acl::parse(&format!(
            "D:P(A;;GA;;;{user})(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x01ff;;;{package})S:(ML;;NW;;;LW)"
        ))?;
        // SAFETY: attributes and name remain valid for CreateDesktopW. Never
        // attach the caller thread or change the interactive desktop's ACL.
        let raw = unsafe {
            CreateDesktopW(
                wide(&name)?.as_ptr(),
                null(),
                null(),
                0,
                0x01ff,
                &acl.attributes(),
            )
        };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            raw: raw as usize,
            name,
        })
    }
}

fn job() -> io::Result<OwnedHandle> {
    // SAFETY: anonymous, non-inheritable, fully configured before CreateProcessW.
    unsafe {
        let job = owned(CreateJobObjectW(null(), null()))?;
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        check(SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&raw const info).cast(),
            size_of_val(&info) as u32,
        ))?;
        Ok(job)
    }
}

struct Attributes(Vec<usize>);
impl Attributes {
    fn new(count: u32) -> io::Result<Self> {
        let mut size = 0;
        // SAFETY: the first call requests size only. Heap allocation stays
        // aligned and stable until DeleteProcThreadAttributeList.
        unsafe {
            InitializeProcThreadAttributeList(null_mut(), count, 0, &mut size);
            if size == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut buf = vec![0usize; size.div_ceil(size_of::<usize>())];
            check(InitializeProcThreadAttributeList(
                buf.as_mut_ptr().cast(),
                count,
                0,
                &mut size,
            ))?;
            Ok(Self(buf))
        }
    }
    fn ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.0.as_mut_ptr().cast()
    }
    // SAFETY: the typed value must match key and outlive the attribute list.
    unsafe fn insert<T>(&mut self, key: u32, value: &T) -> io::Result<()> {
        unsafe {
            check(UpdateProcThreadAttribute(
                self.ptr(),
                0,
                key as usize,
                (value as *const T).cast(),
                size_of::<T>(),
                null_mut(),
                null(),
            ))
        }
    }
}
impl Drop for Attributes {
    fn drop(&mut self) {
        unsafe {
            DeleteProcThreadAttributeList(self.ptr());
        }
    }
}

fn inherit(pipe: &impl AsRawHandle) -> io::Result<OwnedHandle> {
    let mut h = null_mut();
    // SAFETY: duplicate only the child end, never mark the parent end inheritable.
    unsafe {
        check(DuplicateHandle(
            GetCurrentProcess(),
            pipe.as_raw_handle(),
            GetCurrentProcess(),
            &mut h,
            0,
            1,
            DUPLICATE_SAME_ACCESS,
        ))?;
        owned(h)
    }
}

fn command(image: &Path, args: &[OsString]) -> io::Result<Vec<u16>> {
    // Quote every argument using the Windows CRT backslash-before-quote rules.
    let mut line = Vec::new();
    for word in std::iter::once(image.as_os_str()).chain(args.iter().map(OsString::as_os_str)) {
        if !line.is_empty() {
            line.push(32);
        }
        line.push(34);
        let mut slashes = 0;
        for c in word.encode_wide() {
            if c == 0 {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            if c == 92 {
                slashes += 1;
                continue;
            }
            let count = if c == 34 { slashes * 2 + 1 } else { slashes };
            line.extend(std::iter::repeat_n(92, count));
            line.push(c);
            slashes = 0;
        }
        line.extend(std::iter::repeat_n(92, slashes * 2));
        line.push(34);
    }
    line.push(0);
    Ok(line)
}

pub(crate) struct Process {
    // Declaration order matters: close the kill-on-close job before the desktop.
    job: Option<OwnedHandle>,
    _desktop: Option<Desktop>,
    handle: OwnedHandle,
    pub(crate) stdin: Option<PipeWriter>,
    pub(crate) stdout: Option<PipeReader>,
    pub(crate) stderr: Option<PipeReader>,
}

impl Process {
    pub(crate) fn wait(&self, timeout: Duration) -> io::Result<u32> {
        let millis = timeout.as_millis().min(u128::from(u32::MAX - 1)) as u32;
        // SAFETY: the process handle is alive for both calls.
        unsafe {
            match WaitForSingleObject(self.handle.as_raw_handle(), millis) {
                WAIT_OBJECT_0 => {
                    let mut code = 0;
                    check(GetExitCodeProcess(self.handle.as_raw_handle(), &mut code))?;
                    Ok(code)
                }
                WAIT_TIMEOUT => Err(io::ErrorKind::TimedOut.into()),
                _ => Err(io::Error::last_os_error()),
            }
        }
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        // Exercise the same kill-on-close path on normal drop and host death.
        // Allow mappings to drain before the snapshot guard removes the tree.
        drop(self.job.take());
        unsafe {
            WaitForSingleObject(self.handle.as_raw_handle(), 500);
        }
    }
}

pub(crate) fn spawn(
    sid: &Sid,
    root: &Path,
    cwd: &Path,
    args: &[OsString],
    interactive: bool,
) -> io::Result<Process> {
    let image = root.join("bin/agy.exe");
    let mut line = command(&image, args)?;
    let env = crate::policy::environment(root, |k| std::env::var(k).ok())?;
    let mut vars = env.into_iter().collect::<Vec<_>>();
    vars.sort_by_key(|(key, _)| key.to_ascii_uppercase());
    let mut block = Vec::new();
    for (key, value) in vars {
        block.extend(wide(format!("{key}={value}"))?);
    }
    block.push(0);

    let job = job()?;
    let jobs = [job.as_raw_handle()];
    let mut info = STARTUPINFOEXW::default();
    info.StartupInfo.cb = size_of_val(&info) as u32;
    let mut flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT;
    let (mut stdin, mut stdout, mut stderr) = (None, None, None);
    let mut desktop = None;
    let desktop_path;
    let pipes;
    let mut handles = [null_mut(); 3];
    if !interactive {
        flags |= CREATE_NO_WINDOW;
        let desk = Desktop::new(sid)?;
        desktop_path = wide(format!("Winsta0\\{}", desk.name))?;
        info.StartupInfo.lpDesktop = desktop_path.as_ptr().cast_mut();
        desktop = Some(desk);
        let (input, tx) = io::pipe()?;
        let (rx, output) = io::pipe()?;
        let (err_rx, error) = io::pipe()?;
        pipes = [inherit(&input)?, inherit(&output)?, inherit(&error)?];
        handles = pipes.each_ref().map(AsRawHandle::as_raw_handle);
        info.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        [
            info.StartupInfo.hStdInput,
            info.StartupInfo.hStdOutput,
            info.StartupInfo.hStdError,
        ] = handles;
        (stdin, stdout, stderr) = (Some(tx), Some(rx), Some(err_rx));
    }
    let mut internet = [0u32; 32];
    let mut length = size_of_val(&internet) as u32;
    let cap_sid = internet.as_mut_ptr().cast();
    // SAFETY: the aligned SID buffer and all referenced values live until
    // after the attribute list is deleted. No other capabilities are added.
    unsafe {
        check(CreateWellKnownSid(
            WinCapabilityInternetClientSid,
            null_mut(),
            cap_sid,
            &mut length,
        ))?;
        if sid_string(cap_sid)? != "S-1-15-3-1" {
            return Err(io::Error::other("invalid capability"));
        }
        let mut cap = SID_AND_ATTRIBUTES {
            Sid: cap_sid,
            Attributes: 4,
        };
        let caps = SECURITY_CAPABILITIES {
            AppContainerSid: sid.0,
            Capabilities: &mut cap,
            CapabilityCount: 1,
            Reserved: 0,
        };
        let mut attrs = Attributes::new(if interactive { 2 } else { 3 })?;
        attrs.insert(PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &caps)?;
        attrs.insert(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)?;
        if !interactive {
            attrs.insert(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &handles)?;
        }
        info.lpAttributeList = attrs.ptr();
        let mut pi = PROCESS_INFORMATION::default();
        check(CreateProcessW(
            wide(image)?.as_ptr(),
            line.as_mut_ptr(),
            null(),
            null(),
            i32::from(!interactive),
            flags,
            block.as_ptr().cast(),
            wide(cwd)?.as_ptr(),
            &info.StartupInfo,
            &mut pi,
        ))?;
        let handle = owned(pi.hProcess)?;
        drop(owned(pi.hThread)?);
        Ok(Process {
            job: Some(job),
            _desktop: desktop,
            handle,
            stdin,
            stdout,
            stderr,
        })
    }
}

#[cfg(test)]
pub(crate) mod probes {
    use super::*;
    use windows_sys::Win32::UI::WindowsAndMessaging::GetDesktopWindow;

    pub(crate) fn cleanup(name: &str) -> io::Result<()> {
        let sid = Sid::derive(name)?;
        if sid.registered()? {
            delete_profile(name)?;
        }
        assert!(!sid.registered()?);
        Ok(())
    }
    /// The read-only directory ACL with one defect: an extra principal, or
    /// (`"inherit"`) an unprotected DACL that merges the parent's ACEs.
    pub(crate) fn poisoned(sid: &Sid, extra: &str) -> io::Result<Acl> {
        let sddl = Acl::filesystem(sid, false, true)?.canonical()?;
        assert!(sddl.starts_with("D:P("));
        Acl::parse(&match extra {
            "inherit" => sddl.replacen("D:P(", "D:(", 1),
            _ => sddl.replace("S:", &format!("(A;OICI;FA;;;{extra})S:")),
        })
    }
    pub(crate) fn descriptor(path: &Path) -> io::Result<String> {
        let mut ptr = null_mut();
        let result = unsafe {
            GetNamedSecurityInfoW(
                wide(path)?.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut ptr,
            )
        };
        if result != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(result as i32));
        }
        Acl(Local(ptr)).canonical()
    }
    pub(crate) fn inheritable(file: &File) -> io::Result<OwnedHandle> {
        inherit(file)
    }
    pub(crate) fn report_read_error(raw: usize) -> ! {
        use windows_sys::Win32::System::Diagnostics::Debug::{
            EXCEPTION_POINTERS, SetUnhandledExceptionFilter,
        };
        // Strict handle checks can raise an exception instead of returning an
        // error. Translate just that exception in this disposable probe so the
        // OS does not write a crash dump for the expected failure.
        unsafe extern "system" fn translate(info: *const EXCEPTION_POINTERS) -> i32 {
            unsafe {
                let status = (*(*info).ExceptionRecord).ExceptionCode;
                if status == STATUS_INVALID_HANDLE {
                    ExitProcess(RtlNtStatusToDosError(status));
                }
            }
            0
        }
        let mut byte = 0;
        let mut n = 0;
        // A numeric value supplied by the parent, never wrapped as an owned handle.
        unsafe {
            SetUnhandledExceptionFilter(Some(translate));
            if ReadFile(raw as HANDLE, &mut byte, 1, &mut n, null_mut()) == 0 {
                ExitProcess(GetLastError());
            }
            ExitProcess(0)
        }
    }
    pub(crate) fn desktop() -> io::Result<String> {
        let mut buf = [0u16; 256];
        unsafe {
            assert!(!GetDesktopWindow().is_null());
            let desk = GetThreadDesktop(GetCurrentThreadId());
            let mut len = 0;
            check(GetUserObjectInformationW(
                desk,
                UOI_NAME,
                buf.as_mut_ptr().cast(),
                size_of_val(&buf) as u32,
                &mut len,
            ))?;
            Ok(String::from_utf16_lossy(&buf[..(len as usize / 2) - 1]))
        }
    }
    pub(crate) fn desktop_exists(name: &str) -> io::Result<bool> {
        let desk = unsafe { OpenDesktopW(wide(name)?.as_ptr(), 0, 0, DESKTOP_READOBJECTS) };
        if desk.is_null() {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) {
                return Ok(false);
            }
            return Err(error);
        }
        unsafe {
            check(CloseDesktop(desk))?;
        }
        Ok(true)
    }
    pub(crate) fn observe(pid: u32) -> io::Result<OwnedHandle> {
        unsafe { owned(OpenProcess(PROCESS_SYNCHRONIZE, 0, pid)) }
    }
    pub(crate) fn exited(process: &OwnedHandle, ms: u32) -> bool {
        unsafe { WaitForSingleObject(process.as_raw_handle(), ms) == WAIT_OBJECT_0 }
    }
}
