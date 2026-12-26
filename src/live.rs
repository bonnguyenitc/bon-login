//! One profile in the Live view: its tab list, a JPEG screencast of the current tab, and mouse/keyboard input.
//! Each profile has its own socket and threads, so nothing is shared between profiles.
//! Only Target/Page/Input/Browser calls: never `Runtime.enable` or `Emulation.*`.

use anyhow::{Context as _, Result};
use gpui_kit::{Image, ImageFormat, RenderImage, SvgRenderer};
use serde_json::{Value, json};
use std::net::TcpStream;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use crate::launcher::{CdpClient, connect_focused_page, encode_ws_client_text_frame};

// Replies that matter get a fixed id; every other reply is dropped.
const ID_IGNORED: u64 = 1;
const ID_DISCOVERED: u64 = 2;
const ID_WINDOW: u64 = 3;
const ID_BACK: u64 = 4;
const ID_FORWARD: u64 = 5;

/// Unfocused tiles wait this long before asking for the next frame (about 10 fps).
const IDLE_FRAME_GAP: Duration = Duration::from_millis(90);

#[derive(Debug, Clone, PartialEq)]
pub struct LiveTab {
    pub id: String,
    pub title: String,
    pub url: String,
}

/// Size of the tile in device pixels, and whether the user is working in it.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct View {
    pub width: u32,
    pub height: u32,
    pub focused: bool,
}

#[derive(Default)]
pub struct LiveState {
    pub tabs: Vec<LiveTab>,
    pub current: Option<String>,
    pub frame: Option<Arc<RenderImage>>,
    /// Page viewport in CSS pixels, the space `Input.*` coordinates live in.
    pub viewport: (f64, f64),
    pub error: Option<String>,
    /// CDP session of `current` once attached.
    session: Option<String>,
    discovered: bool,
    view: View,
    /// Chromium window id and its outer height.
    window: Option<(i64, f64)>,
    /// Height of the browser's own toolbar area, measured once.
    chrome_height: Option<f64>,
}

#[derive(Default)]
struct Step {
    send: Vec<String>,
    /// Base64 JPEG and the ack that asks for the next frame.
    frame: Option<(String, String)>,
    /// The visible tab may have changed: find it.
    follow: bool,
}

fn request(id: u64, method: &str, params: Value, session: Option<&str>) -> String {
    let mut req = json!({ "id": id, "method": method, "params": params });
    if let Some(s) = session {
        req["sessionId"] = s.into();
    }
    req.to_string()
}

impl LiveState {
    fn attach(&mut self, target_id: &str) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(old) = self.session.take() {
            out.push(request(ID_IGNORED, "Target.detachFromTarget", json!({ "sessionId": old }), None));
        }
        self.current = Some(target_id.to_string());
        let params = json!({ "targetId": target_id, "flatten": true });
        out.push(request(ID_IGNORED, "Target.attachToTarget", params, None));
        out
    }

    fn show(&mut self, target_id: &str) -> Vec<String> {
        let mut out = self.attach(target_id);
        out.push(request(ID_IGNORED, "Target.activateTarget", json!({ "targetId": target_id }), None));
        out
    }

    fn start_cast(&self) -> Option<String> {
        let View { width, height, focused } = self.view;
        let session = self.session.as_deref()?;
        (width > 0 && height > 0).then(|| {
            let params = json!({
                "format": "jpeg", "quality": if focused { 85 } else { 65 },
                "maxWidth": width, "maxHeight": height, "everyNthFrame": if focused { 2 } else { 4 },
            });
            request(ID_IGNORED, "Page.startScreencast", params, Some(session))
        })
    }

    fn handle(&mut self, msg: &Value) -> Step {
        let mut step = Step::default();
        let params = &msg["params"];
        let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
        let from_current = msg["sessionId"].is_string() && msg["sessionId"].as_str() == self.session.as_deref();
        match msg["method"].as_str() {
            Some("Target.targetCreated" | "Target.targetInfoChanged") => {
                let info = &params["targetInfo"];
                let url = text(&info["url"]);
                if info["type"] != "page" || url.starts_with("devtools://") {
                    return step;
                }
                let tab = LiveTab { id: text(&info["targetId"]), title: text(&info["title"]), url };
                if let Some(known) = self.tabs.iter_mut().find(|t| t.id == tab.id) {
                    *known = tab;
                    return step;
                }
                // A tab the page or an agent just opened is the one Chromium shows now.
                if self.discovered {
                    step.send = self.attach(&tab.id);
                }
                self.tabs.push(tab);
            }
            Some("Target.targetDestroyed") => {
                let id = text(&params["targetId"]);
                self.tabs.retain(|t| t.id != id);
                if self.current.as_deref() == Some(&id) {
                    self.current = None;
                    self.session = None;
                    // Chromium shows no tab at all for about a second here, so choose one instead of looking.
                    if let Some(next) = self.tabs.last().map(|t| t.id.clone()) {
                        step.send = self.show(&next);
                    }
                }
            }
            Some("Target.attachedToTarget") => {
                let session = text(&params["sessionId"]);
                if self.session.is_some() || params["targetInfo"]["targetId"].as_str() != self.current.as_deref() {
                    step.send.push(request(ID_IGNORED, "Target.detachFromTarget", json!({ "sessionId": session }), None));
                    return step;
                }
                self.session = Some(session);
                let target = json!({ "targetId": self.current });
                step.send.push(request(ID_WINDOW, "Browser.getWindowForTarget", target, None));
                step.send.extend(self.start_cast());
            }
            Some("Page.screencastVisibilityChanged") if from_current && params["visible"] == false => {
                step.follow = true;
            }
            Some("Page.screencastFrame") if from_current => {
                let meta = &params["metadata"];
                let size = |k: &str| meta[k].as_f64().unwrap_or(0.0);
                self.viewport = (size("deviceWidth"), size("deviceHeight"));
                self.measure_chrome();
                let ack = json!({ "sessionId": params["sessionId"] });
                let ack = request(ID_IGNORED, "Page.screencastFrameAck", ack, self.session.as_deref());
                step.frame = Some((text(&params["data"]), ack));
            }
            Some(_) => {}
            None => match msg["id"].as_u64() {
                Some(ID_DISCOVERED) => self.discovered = true,
                Some(ID_WINDOW) => {
                    let result = &msg["result"];
                    self.window = result["windowId"].as_i64().zip(result["bounds"]["height"].as_f64());
                    self.measure_chrome();
                }
                Some(id @ (ID_BACK | ID_FORWARD)) => {
                    let result = &msg["result"];
                    let at = result["currentIndex"].as_u64().unwrap_or(0) as usize;
                    let to = if id == ID_BACK { at.checked_sub(1) } else { Some(at + 1) };
                    if let Some(entry) = to.and_then(|i| result["entries"][i]["id"].as_i64()) {
                        let params = json!({ "entryId": entry });
                        step.send.push(request(ID_IGNORED, "Page.navigateToHistoryEntry", params, self.session.as_deref()));
                    }
                }
                _ => {}
            },
        }
        step
    }

    fn measure_chrome(&mut self) {
        if let (None, Some((_, outer)), true) = (self.chrome_height, self.window, self.viewport.1 > 0.0) {
            self.chrome_height = Some((outer - self.viewport.1).max(0.0));
        }
    }
}

struct Shared {
    state: Mutex<LiveState>,
    socket: Mutex<Option<TcpStream>>,
    stopped: std::sync::atomic::AtomicBool,
    changed: tokio::sync::Notify,
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, LiveState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Dropping it closes the socket, which also stops the screencast in the browser.
pub struct LiveSession {
    shared: Arc<Shared>,
    tx: Sender<String>,
}

impl Drop for LiveSession {
    fn drop(&mut self) {
        self.shared.stopped.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Ok(socket) = self.shared.socket.lock()
            && let Some(s) = socket.as_ref()
        {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
    }
}

impl LiveSession {
    pub fn start(cdp_port: u16, ws_url: String, svg: SvgRenderer) -> Self {
        let (tx, rx) = channel();
        let shared = Arc::new(Shared {
            state: Mutex::default(),
            socket: Mutex::new(None),
            stopped: false.into(),
            changed: tokio::sync::Notify::new(),
        });
        let (sh, reader_tx) = (shared.clone(), tx.clone());
        let spawned = std::thread::Builder::new().name("live-view".into()).spawn(move || {
            if let Err(e) = run(&sh, cdp_port, &ws_url, reader_tx, rx, svg) {
                sh.state().error = Some(e.to_string());
                sh.changed.notify_one();
            }
        });
        if let Err(e) = spawned {
            shared.state().error = Some(e.to_string());
        }
        Self { shared, tx }
    }

    pub fn state(&self) -> MutexGuard<'_, LiveState> {
        self.shared.state()
    }

    /// Resolves after the state changed; changes that pile up count once.
    pub fn changed(&self) -> impl Future<Output = ()> + use<> {
        let shared = self.shared.clone();
        async move { shared.changed.notified().await }
    }

    fn send(&self, messages: impl IntoIterator<Item = String>) {
        for m in messages {
            let _ = self.tx.send(m);
        }
    }

    /// Sends a call to the current tab.
    pub fn page(&self, method: &str, params: Value) {
        self.page_with_id(ID_IGNORED, method, params);
    }

    fn page_with_id(&self, id: u64, method: &str, params: Value) {
        let session = self.state().session.clone();
        if let Some(s) = session {
            self.send([request(id, method, params, Some(&s))]);
        }
    }

    pub fn back(&self) {
        self.page_with_id(ID_BACK, "Page.getNavigationHistory", json!({}));
    }

    pub fn forward(&self) {
        self.page_with_id(ID_FORWARD, "Page.getNavigationHistory", json!({}));
    }

    pub fn show_tab(&self, id: &str) {
        let messages = self.state().show(id);
        self.send(messages);
    }

    pub fn new_tab(&self) {
        self.send([request(ID_IGNORED, "Target.createTarget", json!({ "url": "chrome://newtab/" }), None)]);
    }

    pub fn close_tab(&self, id: &str) {
        self.send([request(ID_IGNORED, "Target.closeTarget", json!({ "targetId": id }), None)]);
    }

    /// Restarts the screencast when the tile was resized or gained/lost focus.
    pub fn set_view(&self, view: View) {
        let mut state = self.state();
        if state.view == view {
            return;
        }
        state.view = view;
        let messages = state.start_cast().map(|start| {
            [request(ID_IGNORED, "Page.stopScreencast", json!({}), state.session.as_deref()), start]
        });
        drop(state);
        self.send(messages.into_iter().flatten());
    }

    /// Puts the page of the hidden window at screen point (`x`, `y`), so native menus, dialogs and
    /// dropdowns open over the tile. `size` also resizes the page. `false` = the window is not measured yet.
    pub fn place(&self, x: f64, y: f64, size: Option<(f64, f64)>) -> bool {
        let state = self.state();
        let (Some((window_id, _)), Some(chrome)) = (state.window, state.chrome_height) else {
            return false;
        };
        drop(state);
        let mut bounds = json!({ "left": x.round() as i64, "top": (y - chrome).round() as i64 });
        if let Some((w, h)) = size {
            bounds["width"] = json!(w.round() as i64);
            bounds["height"] = json!((h + chrome).round() as i64);
        }
        let params = json!({ "windowId": window_id, "bounds": bounds });
        self.send([request(ID_IGNORED, "Browser.setWindowBounds", params, None)]);
        true
    }
}

fn run(
    shared: &Shared,
    cdp_port: u16,
    ws_url: &str,
    tx: Sender<String>,
    rx: Receiver<String>,
    svg: SvgRenderer,
) -> Result<()> {
    use base64::Engine;
    use std::io::Write;

    let (first, _) = connect_focused_page(cdp_port).context("The browser has no open page")?;
    let mut cdp = CdpClient::connect(cdp_port, ws_url)?;
    let mut writer = cdp.stream_clone()?;
    writer.set_read_timeout(None)?;
    writer.set_write_timeout(None)?;
    if let Ok(mut socket) = shared.socket.lock() {
        *socket = Some(cdp.stream_clone()?);
    }
    // Dropped while connecting: `Drop` found no socket to close.
    if shared.stopped.load(std::sync::atomic::Ordering::SeqCst) {
        return Ok(());
    }
    // Input must not wait for a frame being decoded, so writes have their own thread.
    std::thread::Builder::new().name("live-view-tx".into()).spawn(move || {
        while let Ok(msg) = rx.recv() {
            if writer.write_all(&encode_ws_client_text_frame(&msg)).is_err() {
                break;
            }
        }
    })?;
    let send = |messages: Vec<String>| messages.into_iter().try_for_each(|m| tx.send(m));

    send(vec![request(ID_DISCOVERED, "Target.setDiscoverTargets", json!({ "discover": true }), None)])?;
    let attach = shared.state().attach(&first);
    send(attach)?;
    loop {
        let msg = match cdp.read_message() {
            Ok(Some(msg)) => msg,
            Ok(None) => continue,
            Err(_) if shared.stopped.load(std::sync::atomic::Ordering::SeqCst) => return Ok(()),
            Err(e) => return Err(e.context("Lost the connection to the browser")),
        };
        let step = shared.state().handle(&msg);
        send(step.send)?;
        if let Some((data, ack)) = step.frame {
            let image = base64::engine::general_purpose::STANDARD
                .decode(data)
                .ok()
                .and_then(|jpeg| Image::from_bytes(ImageFormat::Jpeg, jpeg).to_image_data(svg.clone()).ok());
            if image.is_some() {
                shared.state().frame = image;
                shared.changed.notify_one();
            }
            if !shared.state().view.focused {
                std::thread::sleep(IDLE_FRAME_GAP);
            }
            tx.send(ack)?;
            continue;
        }
        // An agent switched tabs; the new one may take a moment to report itself visible.
        for _ in 0..if step.follow { 10 } else { 0 } {
            if let Ok((id, _)) = connect_focused_page(cdp_port)
                && shared.state().current.as_deref() != Some(id.as_str())
            {
                let attach = shared.state().attach(&id);
                send(attach)?;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        shared.changed.notify_one();
    }
}

/// What the address bar opens for typed text: a URL as is, a bare host over HTTPS, anything else as a search.
pub fn address_to_url(text: &str) -> Option<String> {
    let t = text.trim();
    if t.is_empty() {
        return None;
    }
    let has_scheme = ["://", "about:", "data:", "chrome:"].iter().any(|s| t.contains(s)) && !t.contains(' ');
    if has_scheme {
        return Some(t.to_string());
    }
    let host = t.split(['/', '?', '#']).next().unwrap_or_default();
    let name = host.split(':').next().unwrap_or_default();
    if name == "localhost" || name.parse::<std::net::Ipv4Addr>().is_ok() {
        return Some(format!("http://{t}"));
    }
    if !t.contains(' ') && name.contains('.') && !name.starts_with('.') && !name.ends_with('.') {
        return Some(format!("https://{t}"));
    }
    let mut url = reqwest::Url::parse("https://www.google.com/search").ok()?;
    url.query_pairs_mut().append_pair("q", t);
    Some(url.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn created(id: &str, kind: &str) -> Value {
        json!({"method": "Target.targetCreated", "params": {"targetInfo": {"targetId": id, "type": kind, "title": id, "url": "https://a.b"}}})
    }

    fn attached(id: &str, session: &str) -> Value {
        json!({"method": "Target.attachedToTarget", "params": {"sessionId": session, "targetInfo": {"targetId": id}}})
    }

    #[test]
    fn follows_new_tabs_and_ignores_stale_sessions() {
        let mut s = LiveState { view: View { width: 800, height: 600, focused: true }, ..Default::default() };
        s.attach("A");
        assert!(s.handle(&created("A", "page")).send.is_empty());
        s.handle(&created("W", "service_worker"));
        assert_eq!(s.tabs.len(), 1);
        s.handle(&json!({"id": ID_DISCOVERED, "result": {}}));
        assert!(s.handle(&attached("A", "sA")).send.iter().any(|m| m.contains("startScreencast")));

        // A popup becomes the current tab, and the old session's late frame is not shown.
        assert!(s.handle(&created("B", "page")).send.iter().any(|m| m.contains("attachToTarget") && m.contains("\"B\"")));
        let late = json!({"method": "Page.screencastFrame", "sessionId": "sA", "params": {"data": "x", "sessionId": 1, "metadata": {}}});
        assert!(s.handle(&late).frame.is_none());
        // An attach that lost the race is let go.
        assert!(s.handle(&attached("A", "sA2")).send[0].contains("detachFromTarget"));
        s.handle(&attached("B", "sB"));
        assert_eq!(s.session.as_deref(), Some("sB"));

        let closed = s.handle(&json!({"method": "Target.targetDestroyed", "params": {"targetId": "B"}}));
        assert!(closed.send.iter().any(|m| m.contains("activateTarget") && m.contains("\"A\"")));
        assert_eq!((s.tabs.len(), s.current.as_deref()), (1, Some("A")));
    }

    #[test]
    fn frames_carry_the_viewport_and_history_steps_stay_in_range() {
        let mut s = LiveState { session: Some("s".into()), ..Default::default() };
        s.handle(&json!({"id": ID_WINDOW, "result": {"windowId": 7, "bounds": {"height": 800}}}));
        let frame = json!({"method": "Page.screencastFrame", "sessionId": "s", "params": {
            "data": "abc", "sessionId": 3, "metadata": {"deviceWidth": 1200, "deviceHeight": 679}}});
        let (data, ack) = s.handle(&frame).frame.unwrap();
        assert_eq!((data.as_str(), s.viewport, s.chrome_height), ("abc", (1200.0, 679.0), Some(121.0)));
        assert!(ack.contains("screencastFrameAck") && ack.contains("\"sessionId\":3"));

        let history = |id: u64| json!({"id": id, "result": {"currentIndex": 0, "entries": [{"id": 5}, {"id": 9}]}});
        assert!(s.handle(&history(ID_BACK)).send.is_empty());
        assert!(s.handle(&history(ID_FORWARD)).send[0].contains("\"entryId\":9"));
    }

    #[test]
    fn address_bar_text_becomes_a_url() {
        for (text, url) in [
            ("https://x.com/a b", "https://www.google.com/search?q=https%3A%2F%2Fx.com%2Fa+b"),
            ("https://x.com/a", "https://x.com/a"),
            ("browserscan.net/x?y=1", "https://browserscan.net/x?y=1"),
            ("localhost:3000", "http://localhost:3000"),
            ("127.0.0.1:19820/a", "http://127.0.0.1:19820/a"),
            ("about:blank", "about:blank"),
            ("mua gì hôm nay?", "https://www.google.com/search?q=mua+g%C3%AC+h%C3%B4m+nay%3F"),
            ("v1.", "https://www.google.com/search?q=v1."),
        ] {
            assert_eq!(address_to_url(text).as_deref(), Some(url));
        }
        assert_eq!(address_to_url("  "), None);
    }
}
