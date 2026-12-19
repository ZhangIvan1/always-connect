//! Binary verification, unprivileged spawning over stdin pipe, authenticated
//! loopback readiness verification, bounded error mapping, and process cleanup
//! (spec/sing-box-proxy.md §3, §6).

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::split_proxy::protocol::socks5_hello;

/// Root-owned install path of the bundled minimal proxy engine.
pub const BUNDLED_BIN: &str =
    "/Library/Application Support/AlwaysConnect-proxy-engine/bin/alwaysconnect-proxy";

/// Legacy Hysteria2 runtime directory removed on startup for clean upgrades (§7).
pub const LEGACY_HYSTERIA_RUNTIME_DIR: &str = "/Library/Application Support/AlwaysConnect-hysteria";

/// Same failure of the same proxy is logged once per 10 minutes (§117).
const REPEAT_WINDOW: Duration = Duration::from_secs(600);
const MAX_STDERR_LINE_BYTES: usize = 512;

#[derive(Default)]
pub(crate) struct Repeats(Mutex<HashMap<usize, (String, Instant, u64)>>);

impl Repeats {
    pub(crate) fn admit(&self, proxy: usize, reason: &str, now: Instant) -> Option<u64> {
        let mut seen = self.0.lock().unwrap();
        match seen.get_mut(&proxy) {
            Some((last, since, folded))
                if last == reason && now.duration_since(*since) < REPEAT_WINDOW =>
            {
                *folded += 1;
                None
            }
            Some(entry) => {
                let folded = if entry.0 == reason { entry.2 } else { 0 };
                *entry = (reason.to_owned(), now, 0);
                Some(folded)
            }
            None => {
                seen.insert(proxy, (reason.to_owned(), now, 0));
                Some(0)
            }
        }
    }
}

pub(super) static REPEATS: std::sync::LazyLock<Repeats> = std::sync::LazyLock::new(Repeats::default);

pub(super) fn random_hex(bytes: usize) -> std::io::Result<String> {
    let mut f = std::fs::File::open("/dev/urandom")?;
    let mut buf = vec![0u8; bytes];
    f.read_exact(&mut buf)?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

pub(super) fn free_loopback_ports(count: usize) -> std::io::Result<Vec<u16>> {
    // Hold listeners until all ports are reserved so two entrances never pick the same port.
    let mut listeners = Vec::with_capacity(count);
    let mut ports = Vec::with_capacity(count);
    for _ in 0..count {
        let l = crate::child_io::creation(|| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)))?;
        ports.push(l.local_addr()?.port());
        listeners.push(l);
    }
    drop(listeners);
    Ok(ports)
}

/// Checks the bundled engine's code signature against this service's own certificate.
pub type Verifier = extern "C" fn(*const std::os::raw::c_char) -> bool;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileIdentity {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl FileIdentity {
    fn of(meta: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        FileIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.size(),
            mtime: (meta.mtime(), meta.mtime_nsec()),
            ctime: (meta.ctime(), meta.ctime_nsec()),
        }
    }
}

#[derive(Clone, Debug)]
struct BinaryConfig {
    path: PathBuf,
    verifier: Option<Verifier>,
    verified: Option<FileIdentity>,
    test_mode: bool,
}

static BINARY_CONFIG: OnceLock<Mutex<BinaryConfig>> = OnceLock::new();

fn binary_config() -> &'static Mutex<BinaryConfig> {
    BINARY_CONFIG.get_or_init(|| {
        Mutex::new(BinaryConfig {
            path: PathBuf::from(BUNDLED_BIN),
            verifier: None,
            verified: None,
            test_mode: false,
        })
    })
}

pub fn configure_binary(path: PathBuf, verifier: Option<Verifier>, test_mode: bool) {
    let mut cfg = binary_config().lock().unwrap();
    *cfg = BinaryConfig { path, verifier, verified: None, test_mode };
}

fn root_private_ancestors(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    path.ancestors()
        .skip(1)
        .filter(|p| !p.as_os_str().is_empty())
        .all(|dir| {
            std::fs::symlink_metadata(dir)
                .is_ok_and(|m| m.file_type().is_dir() && m.uid() == 0 && (m.mode() & 0o022) == 0)
        })
}

/// Resolves and verifies the bundled engine binary before execution (DESIGN §36.3, spec §6).
pub(super) fn resolve_verified_binary() -> Result<PathBuf, &'static str> {
    use std::os::unix::fs::MetadataExt;
    let mut cfg = binary_config().lock().unwrap();
    let is_root = unsafe { libc::geteuid() } == 0;
    if is_root && !cfg.test_mode {
        let meta = std::fs::symlink_metadata(&cfg.path)
            .map_err(|_| "未找到代理组件，请重新安装或更新后台服务")?;
        if !meta.file_type().is_file() || meta.uid() != 0 || (meta.mode() & 0o022) != 0 {
            return Err("代理组件权限异常，已拒绝启动");
        }
        if !root_private_ancestors(&cfg.path) {
            return Err("代理组件目录权限异常，已拒绝启动");
        }
        let identity = FileIdentity::of(&meta);
        if cfg.verified != Some(identity) {
            cfg.verified = None;
            let Some(verifier) = cfg.verifier else {
                return Err("未找到已验证签名的代理组件，请重新安装或更新后台服务");
            };
            let Ok(c_path) =
                std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(cfg.path.as_os_str()))
            else {
                return Err("代理组件路径无效");
            };
            if !verifier(c_path.as_ptr()) {
                return Err("代理组件签名不对，已拒绝启动，请重新安装或更新后台服务");
            }
            let after = std::fs::symlink_metadata(&cfg.path).map(|m| FileIdentity::of(&m));
            if after.ok() != Some(identity) {
                return Err("代理组件在检查时被改动，已拒绝启动");
            }
            cfg.verified = Some(identity);
        }
        return Ok(cfg.path.clone());
    }
    if cfg.path.is_file() {
        return Ok(cfg.path.clone());
    }
    if let Ok(env_path) = std::env::var("ALWAYSCONNECT_TEST_PROXY_ENGINE") {
        let p = PathBuf::from(env_path);
        if p.is_file() {
            return Ok(p);
        }
    }
    Err("未找到代理组件")
}

pub(super) fn nobody_ids() -> Option<(u32, u32)> {
    if unsafe { libc::geteuid() } != 0 {
        return None;
    }
    let pw = unsafe { libc::getpwnam(c"nobody".as_ptr()) };
    if pw.is_null() {
        return None;
    }
    Some(unsafe { ((*pw).pw_uid, (*pw).pw_gid) })
}

/// Removes legacy per-run Hysteria2 config dirs left by older versions (spec §7).
pub fn clean_legacy_runtime_dir() {
    let dir = Path::new(LEGACY_HYSTERIA_RUNTIME_DIR);
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if entry.file_name().to_str().is_some_and(|n| n.starts_with("run-")) {
                let _ = std::fs::remove_dir_all(path);
            }
        }
    }
}

/// Spawns `alwaysconnect-proxy run -c stdin`, drops privileges (clearing
/// supplementary groups), feeds the JSON config via private pipe, and closes stdin.
pub(super) fn spawn_engine(
    bin: &Path,
    config_json: &str,
    as_nobody: Option<(u32, u32)>,
) -> std::io::Result<Child> {
    use std::os::unix::process::CommandExt;
    let mut cmd = Command::new(bin);
    cmd.args(["run", "-c", "stdin"])
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    if let Some((uid, gid)) = as_nobody {
        cmd.uid(uid).gid(gid);
        // Clear supplementary groups when dropping from root (spec §6).
        unsafe {
            cmd.pre_exec(move || {
                #[cfg(any(target_os = "macos", target_os = "ios"))]
                let rc = libc::setgroups(0, std::ptr::null());
                #[cfg(target_os = "linux")]
                let rc = libc::setgroups(0, std::ptr::null());
                if rc != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    crate::reset_child_signals(&mut cmd);
    let mut child = crate::child_io::spawn(&mut cmd)?;
    if let Some(mut stdin) = child.stdin.take() {
        let write_res = stdin.write_all(config_json.as_bytes());
        drop(stdin);
        if let Err(err) = write_res {
            terminate_child(&mut child);
            return Err(err);
        }
    }
    Ok(child)
}

pub(super) fn terminate_child(child: &mut Child) {
    let pid = child.id() as i32;
    if pid > 0 {
        unsafe { libc::kill(pid, libc::SIGTERM) };
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if let Ok(Some(_)) = child.try_wait() {
            return;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Holds a running engine child process alive while active streams reference it;
/// terminates and reaps the child as soon as the last reference is dropped.
pub struct GenerationLease {
    pub generation: u64,
    child: Mutex<Option<Child>>,
}

impl GenerationLease {
    pub(super) fn new(generation: u64, child: Child) -> Arc<Self> {
        Arc::new(GenerationLease { generation, child: Mutex::new(Some(child)) })
    }

    #[cfg(test)]
    pub(crate) fn dummy_for_test() -> Arc<Self> {
        Arc::new(GenerationLease { generation: 0, child: Mutex::new(None) })
    }

    pub(super) fn is_alive(&self) -> bool {
        let mut guard = self.child.lock().unwrap();
        let Some(child) = guard.as_mut() else {
            return false;
        };
        match child.try_wait() {
            Ok(Some(_)) => {
                *guard = None;
                false
            }
            Ok(None) => true,
            Err(_) => false,
        }
    }

    pub(super) fn try_exited(&self) -> Option<std::process::ExitStatus> {
        let mut guard = self.child.lock().unwrap();
        let child = guard.as_mut()?;
        match child.try_wait() {
            Ok(Some(status)) => {
                *guard = None;
                Some(status)
            }
            _ => None,
        }
    }

    pub(super) fn terminate_now(&self) {
        if let Some(mut child) = self.child.lock().unwrap().take() {
            terminate_child(&mut child);
        }
    }
}

impl Drop for GenerationLease {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.lock().unwrap().take() {
            terminate_child(&mut child);
        }
    }
}

/// Maps bounded stderr output to a fixed plain-Chinese error class without
/// ever echoing credentials, URLs, or raw lines.
pub(super) fn classify_stderr_line(line: &str) -> Option<&'static str> {
    let lower = line.to_ascii_lowercase();
    if lower.contains("address already in use") {
        return Some("port-conflict");
    }
    if lower.contains("permission denied") || lower.contains("operation not permitted") {
        return Some("代理组件权限不足，无法启动");
    }
    if lower.contains("certificate sha256 mismatch")
        || lower.contains("x509:")
        || lower.contains("bad certificate")
        || lower.contains("reality verification failed")
    {
        return Some("证书对不上（服务端证书校验失败）");
    }
    if lower.contains("authentication failed") || lower.contains("unexpected status: 403") {
        return Some("认证失败（密码或凭据不对）");
    }
    if lower.contains("decode config") || lower.contains("validate config") {
        return Some("代理配置校验未通过");
    }
    None
}

/// Reads stderr line by line with bounded memory so the child can never block
/// on a full pipe, recording only mapped error classes.
pub(super) fn drain_stderr(
    stderr: std::process::ChildStderr,
    last_error: Arc<Mutex<Option<&'static str>>>,
) {
    std::thread::Builder::new()
        .name("ac-proxy-stderr".into())
        .spawn(move || {
            let mut reader = BufReader::new(stderr);
            let mut buf = Vec::with_capacity(MAX_STDERR_LINE_BYTES);
            loop {
                buf.clear();
                let mut take = reader.by_ref().take(MAX_STDERR_LINE_BYTES as u64);
                match take.read_until(b'\n', &mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let line = String::from_utf8_lossy(&buf);
                        if let Some(mapped) = classify_stderr_line(&line) {
                            *last_error.lock().unwrap() = Some(mapped);
                        }
                    }
                }
            }
        })
        .ok();
}

/// Verifies every local SOCKS5 entrance by completing an authenticated SOCKS5
/// greeting with its exact random credentials (spec §3).
pub(super) fn verify_entrances_ready(
    lease: &GenerationLease,
    entrances: &[(u16, String, String)],
    last_error: &Mutex<Option<&'static str>>,
    timeout: Duration,
) -> Result<(), &'static str> {
    let deadline = Instant::now() + timeout;
    let mut confirmed = vec![false; entrances.len()];
    while Instant::now() < deadline {
        if lease.try_exited().is_some() {
            if let Some(err) = *last_error.lock().unwrap() {
                return Err(err);
            }
            return Err("代理组件意外退出");
        }
        let mut all_ok = true;
        for (i, (port, user, pass)) in entrances.iter().enumerate() {
            if confirmed[i] {
                continue;
            }
            let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, *port));
            if let Ok(mut stream) = crate::child_io::tcp_connect(&addr, Duration::from_millis(250)) {
                let _ = stream.set_read_timeout(Some(Duration::from_millis(400)));
                let _ = stream.set_write_timeout(Some(Duration::from_millis(400)));
                let auth = (user.clone(), pass.clone());
                if socks5_hello(&mut stream, Some(&auth)).is_ok() {
                    confirmed[i] = true;
                    continue;
                }
            }
            all_ok = false;
        }
        if all_ok {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    if let Some(err) = *last_error.lock().unwrap() {
        return Err(err);
    }
    Err("代理组件启动超时")
}
