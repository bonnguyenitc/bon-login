//! Loopback relay in front of Chromium's CDP port for automation clients (agent-browser, Puppeteer).
//! While a client has `Runtime.enable` on, V8 captures up to 200 frames per `new Error`, and pages
//! time that against call depth to spot automation. The guard follows every `Runtime.enable` with
//! `Runtime.setMaxCallStackSizeToCapture {size: 0}` on the same session, which turns the capture off.

use anyhow::Result;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinSet;

/// Id of the injected call; its reply is dropped so clients never see an id they did not send.
const GUARD_ID: u64 = 1_999_999_999;
const INSPECT_MAX: u64 = 1024;

pub struct CdpGuard {
    local_port: u16,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl CdpGuard {
    /// Runs on its own thread and runtime, so callers that block their runtime on sync CDP calls
    /// through the guard can never starve it.
    pub fn start(cdp_port: u16) -> Result<Self> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let local_port = listener.local_addr()?.port();
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        std::thread::Builder::new().name("cdp-guard".into()).spawn(move || {
            rt.block_on(async move {
                let Ok(listener) = TcpListener::from_std(listener) else { return };
                let mut join_set = JoinSet::new();
                loop {
                    tokio::select! {
                        _ = &mut shutdown_rx => break,
                        Ok((client, _)) = listener.accept() => {
                            // Errors are a peer hanging up; nothing to report.
                            join_set.spawn(async move { let _ = handle_client(client, cdp_port).await; });
                        }
                        Some(_) = join_set.join_next(), if !join_set.is_empty() => {}
                    }
                }
            });
        })?;
        Ok(Self { local_port, shutdown_tx: Some(shutdown_tx) })
    }

    pub fn local_port(&self) -> u16 {
        self.local_port
    }
}

impl Drop for CdpGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

async fn handle_client(mut client: TcpStream, cdp_port: u16) -> Result<()> {
    let _ = client.set_nodelay(true);
    let (head, early) = tokio::time::timeout(
        Duration::from_secs(10),
        crate::proxy_tunnel::read_until_double_crlf(&mut client),
    )
    .await??;
    let mut upstream = TcpStream::connect(("127.0.0.1", cdp_port)).await?;
    let _ = upstream.set_nodelay(true);
    upstream.write_all(&head).await?;
    // Plain HTTP (`/json/list`...) passes untouched; Chromium builds its ws URLs from our Host header.
    if !head.to_ascii_lowercase().windows(9).any(|w| w == b"websocket") {
        upstream.write_all(&early).await?;
        tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
        return Ok(());
    }
    let (reply, early_up) = crate::proxy_tunnel::read_until_double_crlf(&mut upstream).await?;
    client.write_all(&reply).await?;
    if !reply.starts_with(b"HTTP/1.1 101") {
        client.write_all(&early_up).await?;
        tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
        return Ok(());
    }
    let (cr, mut cw) = client.into_split();
    let (ur, mut uw) = upstream.into_split();
    let mut cr = early.as_slice().chain(cr);
    let mut ur = early_up.as_slice().chain(ur);
    // Either side ending tears the whole connection down, so dropping the other mid-frame loses nothing.
    tokio::select! {
        r = relay(&mut cr, &mut uw, true) => r,
        r = relay(&mut ur, &mut cw, false) => r,
    }
}

/// Relays WebSocket frames one way. Small frames are inspected: a client `Runtime.enable` is
/// followed by the capture cap, and the browser's reply to that injected call is dropped.
// shortcut: fragmented or >1 KiB frames pass uninspected, upgrade if a client sends Runtime.enable that way.
async fn relay<R, W>(r: &mut R, w: &mut W, from_client: bool) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        let mut head = [0u8; 14];
        r.read_exact(&mut head[..2]).await?;
        let mut n = 2;
        let len = match head[1] & 0x7f {
            126 => {
                r.read_exact(&mut head[2..4]).await?;
                n = 4;
                u16::from_be_bytes([head[2], head[3]]) as u64
            }
            127 => {
                r.read_exact(&mut head[2..10]).await?;
                n = 10;
                u64::from_be_bytes(head[2..10].try_into()?)
            }
            l => l as u64,
        };
        let masked = head[1] & 0x80 != 0;
        if masked {
            r.read_exact(&mut head[n..n + 4]).await?;
            n += 4;
        }
        if len > INSPECT_MAX {
            w.write_all(&head[..n]).await?;
            tokio::io::copy(&mut (&mut *r).take(len), w).await?;
            continue;
        }
        let mut out = head[..n].to_vec();
        out.resize(n + len as usize, 0);
        r.read_exact(&mut out[n..]).await?;
        let mut text = out[n..].to_vec();
        if masked {
            for (i, b) in text.iter_mut().enumerate() {
                *b ^= head[n - 4 + i % 4];
            }
        }
        let msg: serde_json::Value = serde_json::from_slice(&text).unwrap_or_default();
        if !from_client && msg["id"] == GUARD_ID {
            continue;
        }
        if from_client && msg["method"] == "Runtime.enable" {
            let mut cap = serde_json::json!({
                "id": GUARD_ID,
                "method": "Runtime.setMaxCallStackSizeToCapture",
                "params": { "size": 0 },
            });
            if let Some(session) = msg.get("sessionId") {
                cap["sessionId"] = session.clone();
            }
            let body = cap.to_string();
            out.push(0x81);
            if body.len() < 126 {
                out.push(0x80 | body.len() as u8);
            } else {
                out.push(0x80 | 126);
                out.extend((body.len() as u16).to_be_bytes());
            }
            // Zero mask key: masked as the protocol requires, payload bytes unchanged.
            out.extend([0u8; 4]);
            out.extend(body.as_bytes());
        }
        w.write_all(&out).await?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(text: &str, mask: Option<[u8; 4]>) -> Vec<u8> {
        let mut f = vec![0x81];
        let m = if mask.is_some() { 0x80 } else { 0 };
        if text.len() < 126 {
            f.push(m | text.len() as u8);
        } else {
            f.push(m | 126);
            f.extend((text.len() as u16).to_be_bytes());
        }
        let key = mask.unwrap_or_default();
        if mask.is_some() {
            f.extend(key);
        }
        f.extend(text.bytes().enumerate().map(|(i, b)| b ^ key[i % 4]));
        f
    }

    #[tokio::test]
    async fn caps_stack_capture_after_runtime_enable_and_hides_the_reply() {
        let enable = r#"{"id":7,"method":"Runtime.enable","sessionId":"S1"}"#;
        let other = r#"{"id":8,"method":"Page.enable"}"#;
        let mut input = frame(enable, Some([1, 2, 3, 4]));
        input.extend(frame(other, Some([9, 9, 9, 9])));
        let mut to_browser = Vec::new();
        let _ = relay(&mut input.as_slice(), &mut to_browser, true).await;
        let cap = r#"{"id":1999999999,"method":"Runtime.setMaxCallStackSizeToCapture","params":{"size":0},"sessionId":"S1"}"#;
        let mut want = frame(enable, Some([1, 2, 3, 4]));
        want.extend(frame(cap, Some([0; 4])));
        want.extend(frame(other, Some([9, 9, 9, 9])));
        assert_eq!(to_browser, want);

        let event = r#"{"method":"Runtime.executionContextCreated","params":{}}"#;
        let big = format!(r#"{{"id":9,"result":"{}"}}"#, "x".repeat(3000));
        let mut from_browser = frame(r#"{"id":1999999999,"result":{},"sessionId":"S1"}"#, None);
        from_browser.extend(frame(event, None));
        from_browser.extend(frame(&big, None));
        let mut to_client = Vec::new();
        let _ = relay(&mut from_browser.as_slice(), &mut to_client, false).await;
        let mut want = frame(event, None);
        want.extend(frame(&big, None));
        assert_eq!(to_client, want);
    }
}
