use std::collections::BTreeMap;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, Error)]
pub enum HttpError {
    #[error("unsupported URL (expected http://host[:port]/path): {0}")]
    InvalidUrl(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("request timed out")]
    Timeout,
    #[error("malformed HTTP response: {0}")]
    BadResponse(String),
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

fn parse_http_url(url: &str) -> Result<(String, u16, String), HttpError> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| HttpError::InvalidUrl(url.to_string()))?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (host, port) = if authority.starts_with('[') {
        let end = authority
            .find(']')
            .ok_or_else(|| HttpError::InvalidUrl(url.to_string()))?;
        let h = &authority[1..end];
        let p = authority[end + 1..]
            .strip_prefix(':')
            .map(|s| s.parse::<u16>())
            .transpose()
            .map_err(|_| HttpError::InvalidUrl(url.to_string()))?
            .unwrap_or(80);
        (h.to_string(), p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str
            .parse::<u16>()
            .map_err(|_| HttpError::InvalidUrl(url.to_string()))?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), 80)
    };
    Ok((host, port, path))
}

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>, HttpError> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = data.windows(2).position(|w| w == b"\r\n") else {
            return Err(HttpError::BadResponse("truncated chunk header".into()));
        };
        let line = std::str::from_utf8(&data[..pos])
            .map_err(|_| HttpError::BadResponse("non-utf8 chunk size".into()))?;
        let size_hex = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| HttpError::BadResponse(format!("bad chunk size '{size_hex}'")))?;
        data = &data[pos + 2..];
        if size == 0 {
            break;
        }
        if data.len() < size + 2 {
            return Err(HttpError::BadResponse("truncated chunk body".into()));
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
    Ok(out)
}

pub async fn post_binary(
    url: &str,
    content_type: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<HttpResponse, HttpError> {
    let (host, port, path) = parse_http_url(url)?;
    let addr = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let host_hdr = if port == 80 {
        host.clone()
    } else {
        format!("{host}:{port}")
    };

    tokio::time::timeout(timeout, async move {
        let mut stream = TcpStream::connect(&addr).await?;
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: AirControl Agent v1.0\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(req.as_bytes()).await?;
        stream.write_all(body).await?;
        stream.flush().await?;

        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await?;
        let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
            return Err(HttpError::BadResponse("missing header terminator".into()));
        };
        let hdr_text = std::str::from_utf8(&buf[..hdr_end])
            .map_err(|_| HttpError::BadResponse("non-utf8 headers".into()))?;
        let mut lines = hdr_text.split("\r\n");
        let status_line = lines
            .next()
            .ok_or_else(|| HttpError::BadResponse("empty response".into()))?;
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .ok_or_else(|| HttpError::BadResponse(format!("bad status line '{status_line}'")))?
            .parse()
            .map_err(|_| HttpError::BadResponse(format!("bad status code in '{status_line}'")))?;

        let mut headers = BTreeMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        let raw_body = &buf[hdr_end + 4..];
        let body = if headers
            .get("transfer-encoding")
            .map(|v| v.to_ascii_lowercase().contains("chunked"))
            .unwrap_or(false)
        {
            decode_chunked(raw_body)?
        } else if let Some(cl) = headers.get("content-length").and_then(|v| v.parse::<usize>().ok())
        {
            raw_body[..raw_body.len().min(cl)].to_vec()
        } else {
            raw_body.to_vec()
        };

        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    })
    .await
    .map_err(|_| HttpError::Timeout)?
}
