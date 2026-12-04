use super::*;
use std::io::Read;
/// The credential owner has outbound-only network policy. SIWC requires an IPv4
/// loopback listener, which must not be created inside that broker. Until an
/// independently reviewed receiving-process boundary exists, reject before bind,
/// browser launch, HTTP or storage. No environment/IPC override or redirect fallback.
pub(super) fn broker_callback_listener() -> Result<loopback::Bound> {
    Err(Error::SecurityGate)
}
/// Fixed-origin native HTTPS. Constructed lazily; constructing the client performs no request.
pub(super) struct Https;
impl Https {
    fn request(&self, url: &str, body: Option<&str>) -> Result<Response> {
        if !auth_url(url)
            || !(matches!(url, DISCOVERY | JWKS | TOKEN)
                || url.starts_with("https://auth.openai.com/api/accounts/"))
        {
            return Err(Error::Metadata);
        }
        if body.is_some_and(|b| b.len() > 32768) {
            return Err(Error::Transport);
        }
        use std::{
            io::Write,
            process::{Command, Stdio},
            thread,
        };
        let args = request_args(url, body.is_some());
        let mut child = Command::new("/usr/bin/curl")
            .args(args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| Error::Transport)?;
        let input = Zeroizing::new(body.unwrap_or("").as_bytes().to_vec());
        let mut stdin = child.stdin.take().ok_or(Error::Transport)?;
        let writer = thread::spawn(move || stdin.write_all(&input).map_err(|_| Error::Transport));
        let stdout = child.stdout.take().ok_or(Error::Transport)?;
        let reader = thread::spawn(move || {
            let mut b = Zeroizing::new(Vec::new());
            stdout
                .take((MAX_BODY + 7) as u64)
                .read_to_end(&mut b)
                .map_err(|_| Error::Transport)?;
            Ok::<_, Error>(b)
        });
        let deadline = Instant::now() + Duration::from_secs(12);
        let status = loop {
            match child.try_wait() {
                Ok(Some(s)) => break s,
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = writer.join();
                    let _ = reader.join();
                    return Err(Error::Transport);
                }
            }
        };
        let written = writer.join().map_err(|_| Error::Transport)?;
        let mut bytes = reader.join().map_err(|_| Error::Transport)??;
        if !status.success() || written.is_err() || bytes.len() > MAX_BODY + 4 {
            return Err(Error::Transport);
        }
        let split = bytes.len().checked_sub(4).ok_or(Error::Transport)?;
        if bytes[split] != b'\n' {
            return Err(Error::Transport);
        }
        let status = std::str::from_utf8(&bytes[split + 1..])
            .map_err(|_| Error::Transport)?
            .parse()
            .map_err(|_| Error::Transport)?;
        bytes.truncate(split);
        if status != 200 {
            return Ok(Response {
                status,
                body: Zeroizing::new(String::new()),
            });
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| Error::Transport)?;
        Ok(Response {
            status,
            body: Zeroizing::new(text.to_owned()),
        })
    }
}
impl Http for Https {
    fn get(&self, url: &str) -> Result<Response> {
        self.request(url, None)
    }
    fn post(&self, url: &str, body: &str) -> Result<Response> {
        self.request(url, Some(body))
    }
}
// No request body, token, cookie, HOME/config path or arbitrary executable enters argv.
fn request_args(url: &str, post: bool) -> Vec<&str> {
    let mut args = vec![
        "--disable",
        "--silent",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--tlsv1.2",
        "--proxy",
        "",
        "--noproxy",
        "*",
        "--max-redirs",
        "0",
        "--connect-timeout",
        "3",
        "--max-time",
        "10",
        "--max-filesize",
        "65536",
        "--header",
        "Accept: application/json",
        "--write-out",
        "\n%{http_code}",
        "--url",
        url,
    ];
    if post {
        args.extend([
            "--request",
            "POST",
            "--header",
            "Content-Type: application/x-www-form-urlencoded",
            "--data-binary",
            "@-",
        ]);
    }
    args
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixed_https_arguments_disable_configuration_proxy_redirects_and_keep_body_on_stdin() {
        let a = request_args(TOKEN, true);
        assert_eq!(a[0], "--disable");
        assert!(a.windows(2).any(|x| x == ["--data-binary", "@-"]));
        assert!(a.windows(2).any(|x| x == ["--proto", "=https"]));
        assert!(a.windows(2).any(|x| x == ["--max-redirs", "0"]));
        assert!(a.windows(2).any(|x| x == ["--proxy", ""]));
        assert!(!a.contains(&"--location"));
        assert!(!a.iter().any(|x| x.contains("synthetic-access")));
        assert!(!request_args(JWKS, false).contains(&"--data-binary"));
    }
}
pub(super) struct SystemBrowser;
impl Browser for SystemBrowser {
    fn open(&self, url: &Url) -> Result<()> {
        if url.scheme() != "https"
            || url.host_str() != Some("auth.openai.com")
            || url.path() != "/api/accounts/authorize"
            || url.port().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
        {
            return Err(Error::Metadata);
        }
        #[cfg(target_os = "macos")]
        {
            use core_foundation::{
                base::TCFType,
                string::CFString,
                url::{CFURLCreateWithString, CFURLRef, CFURL},
            };
            #[link(name = "CoreServices", kind = "framework")]
            unsafe extern "C" {
                fn LSOpenCFURLRef(url: CFURLRef, launched: *mut CFURLRef) -> i32;
            }
            // LaunchServices opens the default system browser. No shell/argv, URL logging or Node.
            let value = CFString::new(url.as_str());
            let raw = unsafe {
                CFURLCreateWithString(
                    std::ptr::null(),
                    value.as_concrete_TypeRef(),
                    std::ptr::null(),
                )
            };
            if raw.is_null() {
                return Err(Error::Transport);
            }
            let cf = unsafe { CFURL::wrap_under_create_rule(raw) };
            if unsafe { LSOpenCFURLRef(cf.as_concrete_TypeRef(), std::ptr::null_mut()) } != 0 {
                return Err(Error::Transport);
            }
            Ok(())
        }
        #[cfg(not(target_os = "macos"))]
        Err(Error::Disabled)
    }
}
