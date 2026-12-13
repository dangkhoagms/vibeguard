//! HTTP có ngân sách: mọi request của `vibeguard web` đi qua đây để giới hạn số lượng, tốc độ,
//! dung lượng đọc, và ghi lại nhật ký (test dùng để kiểm không gửi request ngoài danh sách).

use anyhow::{Result, bail};
use std::io::Read;
use std::time::{Duration, Instant};
use url::Url;

pub fn user_agent() -> String {
    format!("vibeguard/{} (+https://github.com/dangkhoagms/vibeguard#vibeguard-web)", env!("CARGO_PKG_VERSION"))
}

#[derive(Debug, Clone)]
pub struct Resp {
    pub url: Url,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Resp {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
    pub fn headers_all(&self, name: &str) -> Vec<&str> {
        self.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str()).collect()
    }
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    pub fn is_html(&self) -> bool {
        self.header("content-type").is_some_and(|c| c.contains("html"))
    }
    pub fn is_redirect(&self) -> bool {
        matches!(self.status, 301 | 302 | 303 | 307 | 308)
    }
    pub fn location(&self) -> Option<Url> {
        self.header("location").and_then(|l| self.url.join(l).ok())
    }
}

#[derive(Debug, Clone)]
pub struct LogEntry {
    pub method: &'static str,
    pub url: String,
    pub status: Option<u16>,
}

pub struct Http {
    agent: ureq::Agent,
    pub max_requests: usize,
    pub min_interval: Duration,
    last: Option<Instant>,
    pub log: Vec<LogEntry>,
}

/// Host trên máy mình: không cần giãn cách request (dùng khi dev và trong test).
pub fn is_loopback_host(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    h == "localhost" || h.ends_with(".localhost") || h == "::1" || h.starts_with("127.")
}

impl Http {
    pub fn new(max_requests: usize, min_interval: Duration) -> Http {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(20)))
            .timeout_connect(Some(Duration::from_secs(8)))
            .user_agent(user_agent())
            .build()
            .into();
        Http { agent, max_requests, min_interval, last: None, log: Vec::new() }
    }

    pub fn sent(&self) -> usize {
        self.log.len()
    }

    pub fn remaining(&self) -> usize {
        self.max_requests.saturating_sub(self.log.len())
    }

    fn pace(&mut self, url: &Url) -> Result<()> {
        if self.log.len() >= self.max_requests {
            bail!("hết ngân sách {} request", self.max_requests);
        }
        let loopback = url.host_str().is_some_and(is_loopback_host);
        if let Some(t) = self.last
            && !loopback
        {
            let el = t.elapsed();
            if el < self.min_interval {
                std::thread::sleep(self.min_interval - el);
            }
        }
        self.last = Some(Instant::now());
        Ok(())
    }

    /// GET một URL (không tự đi theo chuyển hướng), đọc tối đa `limit` byte thân.
    pub fn get(&mut self, url: &Url, limit: u64, headers: &[(&str, &str)]) -> Result<Resp> {
        self.request("GET", url, limit, headers, None)
    }

    pub fn post(&mut self, url: &Url, limit: u64, headers: &[(&str, &str)], body: &str) -> Result<Resp> {
        self.request("POST", url, limit, headers, Some(body))
    }

    fn request(&mut self, method: &'static str, url: &Url, limit: u64, headers: &[(&str, &str)], body: Option<&str>) -> Result<Resp> {
        if !matches!(url.scheme(), "http" | "https") {
            bail!("chỉ hỗ trợ http/https");
        }
        self.pace(url)?;
        let idx = self.log.len();
        self.log.push(LogEntry { method, url: url.to_string(), status: None });
        let res = match body {
            None => {
                let mut rb = self.agent.get(url.as_str());
                for (k, v) in headers {
                    rb = rb.header(*k, *v);
                }
                rb.call()
            }
            Some(b) => {
                let mut rb = self.agent.post(url.as_str());
                for (k, v) in headers {
                    rb = rb.header(*k, *v);
                }
                rb.send(b)
            }
        };
        let mut resp = res?;
        let status = resp.status().as_u16();
        self.log[idx].status = Some(status);
        let hs: Vec<(String, String)> = resp
            .headers()
            .iter()
            .map(|(k, v)| (k.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned()))
            .collect();
        let mut buf = Vec::new();
        let _ = resp.body_mut().as_reader().take(limit).read_to_end(&mut buf);
        Ok(Resp { url: url.clone(), status, headers: hs, body: buf })
    }

    /// GET rồi đi theo chuyển hướng (tối đa 5 lần) nếu `allow(url)` cho phép.
    pub fn get_follow(&mut self, url: &Url, limit: u64, allow: &dyn Fn(&Url) -> bool) -> Result<(Resp, Vec<Url>)> {
        let mut chain = vec![url.clone()];
        let mut cur = url.clone();
        for _ in 0..6 {
            let r = self.get(&cur, limit, &[])?;
            if r.is_redirect()
                && let Some(next) = r.location()
            {
                if !allow(&next) || chain.contains(&next) {
                    return Ok((r, chain));
                }
                chain.push(next.clone());
                cur = next;
                continue;
            }
            return Ok((r, chain));
        }
        bail!("chuyển hướng quá nhiều lần")
    }
}
