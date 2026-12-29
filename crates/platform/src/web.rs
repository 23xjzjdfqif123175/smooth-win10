//! Fetching documents over HTTPS only, with TLS 1.2+, no cookies, and safe redirect validation.
//! Compiled with `--features offline`, WinHTTP is excluded completely and all requests fail closed.
use windows::core::*;
use windows::Win32::Foundation::E_INVALIDARG;

#[cfg(not(feature = "offline"))]
mod net {
    use super::*;
    use std::ffi::c_void;
    use std::net::IpAddr;
    use windows::Win32::Foundation::ERROR_FILE_TOO_LARGE;
    use windows::Win32::Networking::WinHttp::*;

    struct Handle(*mut c_void);
    impl Handle {
        fn new(p: *mut c_void) -> Result<Handle> {
            if p.is_null() {
                Err(Error::from_thread())
            } else {
                Ok(Handle(p))
            }
        }
    }
    impl Drop for Handle {
        fn drop(&mut self) {
            unsafe {
                let _ = WinHttpCloseHandle(self.0);
            }
        }
    }

    const LIMIT: usize = 8 << 20;
    const MAX_REDIRECTS: usize = 5;

    pub(super) fn get(url: &str) -> Result<String> {
        get_up_to(url, LIMIT)
    }

    pub(super) fn get_up_to(url: &str, limit: usize) -> Result<String> {
        fetch(url, limit, |_| {}).map(|b| String::from_utf8_lossy(&b).into_owned())
    }

    /// Reject loopback, link-local, private, CGNAT, and unspecified IP literals / local hostnames (SSRF defense).
    pub(super) fn is_blocked_host(host: &str) -> bool {
        let h = host.trim().trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
        if h.is_empty() || h == "localhost" || h.ends_with(".localhost") || h.ends_with(".local") {
            return true;
        }
        if let Ok(ip) = h.parse::<IpAddr>() {
            return match ip {
                IpAddr::V4(v4) => {
                    let o = v4.octets();
                    let cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
                    v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast() || cgnat
                }
                IpAddr::V6(v6) => {
                    v6.is_loopback()
                        || v6.is_unspecified()
                        || v6.is_multicast()
                        || (v6.segments()[0] & 0xfe00) == 0xfc00
                        || (v6.segments()[0] & 0xffc0) == 0xfe80
                        || v6.to_ipv4_mapped().is_some_and(|m| {
                            let o = m.octets();
                            let cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
                            m.is_loopback() || m.is_private() || m.is_link_local() || m.is_unspecified() || cgnat
                        })
                }
            };
        }
        false
    }

    /// What follows the host in a URL, as the path of a request: `:port` is dropped, a missing path
    /// becomes `/` (also before a query), and the `#fragment` is never sent.
    pub(super) fn request_path(rest: &[u16]) -> Vec<u16> {
        let rest = rest.strip_prefix(&[b':' as u16]).map_or(rest, |r| {
            let n = r.iter().take_while(|c| (b'0' as u16..=b'9' as u16).contains(c)).count();
            &r[n..]
        });
        let rest = &rest[..rest.iter().position(|c| *c == b'#' as u16).unwrap_or(rest.len())];
        let mut out = vec![];
        if rest.first() != Some(&(b'/' as u16)) {
            out.push(b'/' as u16);
        }
        out.extend_from_slice(rest);
        out
    }

    /// Resolve a redirect `Location` safely against `base`, staying on HTTPS.
    pub(super) fn resolve_redirect(base_host: &str, base_port: u16, location: &str) -> Result<String> {
        let loc = location.trim();
        if loc.starts_with("https://") {
            Ok(loc.to_string())
        } else if loc.starts_with('/') && !loc.starts_with("//") {
            let port = if base_port == 443 { String::new() } else { format!(":{base_port}") };
            Ok(format!("https://{base_host}{port}{loc}"))
        } else {
            Err(E_INVALIDARG.into())
        }
    }

    /// What is longer than `limit` bytes is an error: a part of it could be taken for the whole. `so_far` hears how many there are.
    pub(super) fn fetch(url: &str, limit: usize, mut so_far: impl FnMut(usize)) -> Result<Vec<u8>> {
        let mut current = url.to_string();
        for _ in 0..=MAX_REDIRECTS {
            unsafe {
                let wide: Vec<u16> = current.encode_utf16().collect();
                // A length of 0 tells WinHTTP to look for a terminating NUL, which wide does not have.
                if wide.is_empty() {
                    return Err(E_INVALIDARG.into());
                }
                let mut u = URL_COMPONENTS {
                    dwStructSize: size_of::<URL_COMPONENTS>() as u32,
                    dwHostNameLength: u32::MAX,
                    dwUrlPathLength: u32::MAX,
                    dwUserNameLength: u32::MAX,
                    dwPasswordLength: u32::MAX,
                    ..Default::default()
                };
                WinHttpCrackUrl(&wide, 0, &mut u)?;
                // Nothing the shell fetches has a reason to travel unencrypted or carry URL credentials.
                if u.nScheme != WINHTTP_INTERNET_SCHEME_HTTPS || u.lpszHostName.is_null() || u.dwUserNameLength > 0 || u.dwPasswordLength > 0 {
                    return Err(E_INVALIDARG.into());
                }
                let base = wide.as_ptr() as usize;
                let end = base + wide.len() * size_of::<u16>();
                let host_addr = u.lpszHostName.0 as usize;
                if host_addr < base || host_addr > end || !(host_addr - base).is_multiple_of(2) {
                    return Err(E_INVALIDARG.into());
                }
                let host_len = u.dwHostNameLength as usize;
                if host_len > (end - host_addr) / 2 {
                    return Err(E_INVALIDARG.into());
                }
                let host = HSTRING::from_wide(std::slice::from_raw_parts(u.lpszHostName.0 as *const u16, host_len));
                let host_str = host.to_string();
                if is_blocked_host(&host_str) {
                    return Err(E_INVALIDARG.into());
                }
                // SAFETY: host pointer lies inside `wide`, checked above.
                let after = u.lpszHostName.0.offset_from(wide.as_ptr()) as usize + host_len;
                let path = HSTRING::from_wide(&request_path(&wide[after..]));
                let agent = HSTRING::from(concat!("Smooth/", env!("CARGO_PKG_VERSION")));
                let s = Handle::new(WinHttpOpen(&agent, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, None, None, 0))?;
                WinHttpSetTimeouts(s.0, 5000, 5000, 5000, 10000)?;
                let tls = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
                if WinHttpSetOption(Some(s.0), WINHTTP_OPTION_SECURE_PROTOCOLS, Some(&tls.to_ne_bytes())).is_err() {
                    let tls12 = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
                    WinHttpSetOption(Some(s.0), WINHTTP_OPTION_SECURE_PROTOCOLS, Some(&tls12.to_ne_bytes()))?;
                }
                let c = Handle::new(WinHttpConnect(s.0, &host, u.nPort, 0))?;
                // No compression: with it, reading fails on some machines, and the documents are small.
                let r = Handle::new(WinHttpOpenRequest(c.0, w!("GET"), &path, None, None, std::ptr::null(), WINHTTP_FLAG_SECURE))?;
                let disable = WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_REDIRECTS;
                WinHttpSetOption(Some(r.0), WINHTTP_OPTION_DISABLE_FEATURE, Some(&disable.to_ne_bytes()))?;
                WinHttpSendRequest(r.0, None, None, 0, 0, 0)?;
                WinHttpReceiveResponse(r.0, std::ptr::null_mut())?;
                let (mut code, mut n) = (0u32, 4u32);
                WinHttpQueryHeaders(r.0, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, None, Some(&mut code as *mut _ as _), &mut n, std::ptr::null_mut())?;
                if matches!(code, 301 | 302 | 303 | 307 | 308) {
                    let mut len = 0u32;
                    let _ = WinHttpQueryHeaders(r.0, WINHTTP_QUERY_LOCATION, None, None, &mut len, std::ptr::null_mut());
                    if len == 0 || len > 8192 {
                        return Err(E_INVALIDARG.into());
                    }
                    let mut buf = vec![0u16; (len as usize / 2) + 1];
                    WinHttpQueryHeaders(r.0, WINHTTP_QUERY_LOCATION, None, Some(buf.as_mut_ptr() as _), &mut len, std::ptr::null_mut())?;
                    let loc = crate::util::text(&buf);
                    current = resolve_redirect(&host_str, u.nPort, &loc)?;
                    continue;
                }
                if code != 200 {
                    return Err(Error::new(status(code), format!("HTTP {code}")));
                }
                let mut out = vec![];
                let mut b = [0u8; 16384];
                loop {
                    let mut n = 0;
                    WinHttpReadData(r.0, b.as_mut_ptr() as _, b.len() as u32, &mut n)?;
                    if n == 0 {
                        break;
                    }
                    if out.len().saturating_add(n as usize) > limit {
                        return Err(ERROR_FILE_TOO_LARGE.into());
                    }
                    out.extend_from_slice(&b[..n as usize]);
                    so_far(out.len());
                }
                return Ok(out);
            }
        }
        Err(E_INVALIDARG.into())
    }
}

/// The server has answered that there is no such thing.
pub fn missing(e: &Error) -> bool {
    e.code() == status(404)
}
fn status(code: u32) -> HRESULT {
    HRESULT(0x8019_0000u32 as i32 | code as i32)
}

#[cfg(not(feature = "offline"))]
pub fn get(url: &str) -> Result<String> {
    net::get(url)
}

#[cfg(not(feature = "offline"))]
pub fn get_up_to(url: &str, limit: usize) -> Result<String> {
    net::get_up_to(url, limit)
}

#[cfg(not(feature = "offline"))]
pub fn fetch(url: &str, limit: usize, so_far: impl FnMut(usize)) -> Result<Vec<u8>> {
    net::fetch(url, limit, so_far)
}

#[cfg(feature = "offline")]
pub fn get(_url: &str) -> Result<String> {
    Err(E_INVALIDARG.into())
}

#[cfg(feature = "offline")]
pub fn get_up_to(_url: &str, _limit: usize) -> Result<String> {
    Err(E_INVALIDARG.into())
}

#[cfg(feature = "offline")]
pub fn fetch(_url: &str, _limit: usize, _so_far: impl FnMut(usize)) -> Result<Vec<u8>> {
    Err(E_INVALIDARG.into())
}

#[cfg(all(test, not(feature = "offline")))]
mod tests {
    use super::net::*;
    fn path(s: &str) -> String {
        String::from_utf16(&request_path(&s.encode_utf16().collect::<Vec<_>>())).unwrap()
    }
    #[test]
    fn a_missing_path_is_the_root() {
        assert_eq!(path(""), "/");
        assert_eq!(path("?ics=1"), "/?ics=1");
        assert_eq!(path(":8443"), "/");
        assert_eq!(path(":8443?x=1#f"), "/?x=1");
    }
    #[test]
    fn paths_stay_and_fragments_go() {
        assert_eq!(path("/a/b?x=1#frag"), "/a/b?x=1");
        assert_eq!(path(":443/cal.ics#top"), "/cal.ics");
    }
    #[test]
    fn only_https_is_fetched() {
        assert!(fetch("http://example.com/a", 10, |_| {}).is_err());
        assert!(fetch("https://user:pass@example.com/a", 10, |_| {}).is_err());
        assert!(fetch("", 10, |_| {}).is_err());
    }
    #[test]
    fn blocks_local_and_private_hosts() {
        for h in ["localhost", "127.0.0.1", "10.0.0.1", "192.168.1.1", "172.16.0.1", "169.254.169.254", "100.64.0.1", "::1", "[::1]", "foo.local"] {
            assert!(is_blocked_host(h), "should block {h}");
        }
        assert!(!is_blocked_host("api.open-meteo.com"));
        assert!(!is_blocked_host("api.github.com"));
    }
    #[test]
    fn redirect_stays_on_https() {
        assert_eq!(resolve_redirect("github.com", 443, "/rel").unwrap(), "https://github.com/rel");
        assert!(resolve_redirect("github.com", 443, "http://github.com/rel").is_err());
        assert!(resolve_redirect("github.com", 443, "//evil.example/rel").is_err());
    }
}

#[cfg(all(test, feature = "offline"))]
mod offline_tests {
    use super::*;
    #[test]
    fn offline_build_refuses_all_requests() {
        assert!(get("https://api.github.com/repos/fursonek/smooth/releases/latest").is_err());
        assert!(get_up_to("https://example.com/cal.ics", 1024).is_err());
        assert!(fetch("https://example.com/file", 1024, |_| {}).is_err());
    }
}
