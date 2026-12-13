//! Kiểm chứng chỉ TLS: bắt tay một lần, ghi lại chứng chỉ và kết quả xác thực của webpki,
//! rồi đóng kết nối (không gửi request HTTP nào).

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::io::Write;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug, Clone, Default)]
pub struct TlsInfo {
    /// Lỗi xác thực chuỗi chứng chỉ (hết hạn, sai tên, CA lạ), None nếu hợp lệ.
    pub verify_error: Option<String>,
    pub not_after_unix: Option<i64>,
    pub days_left: Option<i64>,
    pub subject_names: Vec<String>,
    pub protocol: Option<String>,
}

#[derive(Debug)]
struct Recorder {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
    cert: Mutex<Option<Vec<u8>>>,
    error: Mutex<Option<String>>,
}

impl ServerCertVerifier for Recorder {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        *self.cert.lock().unwrap() = Some(end_entity.as_ref().to_vec());
        if let Err(e) = self.inner.verify_server_cert(end_entity, intermediates, server_name, ocsp, now) {
            *self.error.lock().unwrap() = Some(e.to_string());
        }
        // Chỉ để đọc chứng chỉ: không gửi dữ liệu nào qua kết nối này.
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(m, c, d)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(m, c, d)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

pub fn inspect(host: &str, port: u16) -> anyhow::Result<TlsInfo> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build()?;
    let rec = Arc::new(Recorder { inner, cert: Mutex::new(None), error: Mutex::new(None) });
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(rec.clone())
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_string())?;
    let mut conn = rustls::ClientConnection::new(Arc::new(cfg), name)?;
    let addr = (host, port).to_socket_addrs()?.next().ok_or_else(|| anyhow::anyhow!("không phân giải được {host}"))?;
    let mut sock = TcpStream::connect_timeout(&addr, Duration::from_secs(8))?;
    sock.set_read_timeout(Some(Duration::from_secs(8)))?;
    sock.set_write_timeout(Some(Duration::from_secs(8)))?;
    while conn.is_handshaking() {
        conn.complete_io(&mut sock)?;
    }
    let protocol = conn.protocol_version().map(|v| format!("{v:?}"));
    conn.send_close_notify();
    let _ = conn.complete_io(&mut sock);
    let _ = sock.flush();

    let mut info = TlsInfo { verify_error: rec.error.lock().unwrap().clone(), protocol, ..Default::default() };
    if let Some(der) = rec.cert.lock().unwrap().as_ref()
        && let Ok((_, cert)) = x509_parser::parse_x509_certificate(der)
    {
        let na = cert.validity().not_after.timestamp();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
        info.not_after_unix = Some(na);
        info.days_left = Some((na - now).div_euclid(86_400));
        if let Ok(Some(san)) = cert.subject_alternative_name() {
            for gn in &san.value.general_names {
                if let x509_parser::extensions::GeneralName::DNSName(d) = gn {
                    info.subject_names.push(d.to_string());
                }
            }
        }
    }
    Ok(info)
}

/// Ngày dạng YYYY-MM-DD từ thời điểm unix (UTC), không cần thư viện ngày giờ.
pub fn ymd(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    // Thuật toán civil_from_days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    format!("{:04}-{:02}-{:02}", if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    #[test]
    fn ymd() {
        assert_eq!(super::ymd(0), "1970-01-01");
        assert_eq!(super::ymd(1_798_761_600), "2027-01-01");
    }
}
