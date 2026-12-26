//! Live view: running profiles as live tiles in one window. The browsers stay separate processes whose
//! real windows are hidden; each tile draws its page and sends mouse, keyboard and IME input back.

use std::ops::Range;
use std::sync::Arc;
use std::time::Duration;

use gpui_kit::component::input::{Copy, Cut, Escape, Input, InputEvent, InputState, Paste, Redo, SelectAll, Undo};
use gpui_kit::component::{button::*, *};
use gpui_kit::*;
use serde_json::{Value, json};

use super::{
    BonLoginApp, CloseWindowOrModal, DeleteSelectedAction, FocusSearchAction, LaunchOrStopSelectedAction,
    RefreshWorkspaceAction, ToggleDetailDrawerAction, WorkspaceView,
};
use crate::live::{LiveSession, LiveTab, View, address_to_url};
use crate::models::{Profile, ProfileStatus, RuntimeInfo};
use crate::ui::theme::{BonTheme, SfSymbol};

/// Where the hidden window's page goes on screen, and the stream size that fits the tile.
#[derive(Clone, Copy, PartialEq, Default)]
struct Placement {
    view: View,
    origin: (f64, f64),
    /// Page size to apply, only for the single-profile layout.
    resize: Option<(f64, f64)>,
}

pub struct LiveTile {
    session: LiveSession,
    pub ws_url: String,
    solo: bool,
    docked: bool,
    tabs: Vec<LiveTab>,
    current: Option<String>,
    error: Option<String>,
    frame: Option<Arc<RenderImage>>,
    /// Still referenced by the scene on screen when a new frame arrives, so it is freed one frame later.
    old_frame: Option<Arc<RenderImage>>,
    viewport: (f64, f64),
    picture: Bounds<Pixels>,
    wanted: Placement,
    placed: Option<Placement>,
    layout_task: Option<Task<()>>,
    focus: FocusHandle,
    address: Entity<InputState>,
    modifiers: Modifiers,
    /// Button held down inside the page. A page must never see a release it saw no press for.
    pressed: Option<MouseButton>,
    /// Key of the last key press that went on to the text input system.
    text_key: Option<String>,
    /// Pressed keys and the `keyUp` each still owes the page.
    held: Vec<(String, Value)>,
    marked: Option<String>,
    _subscriptions: Vec<Subscription>,
    _updates: Task<()>,
}

/// Largest centred rectangle with the page's aspect ratio.
fn fit(area: Bounds<Pixels>, (vw, vh): (f64, f64)) -> Bounds<Pixels> {
    let (aw, ah) = (area.size.width.as_f32() as f64, area.size.height.as_f32() as f64);
    if vw <= 0.0 || vh <= 0.0 || aw <= 0.0 || ah <= 0.0 {
        return area;
    }
    let scale = (aw / vw).min(ah / vh);
    let fitted = size(px((vw * scale) as f32), px((vh * scale) as f32));
    let gap = point((area.size.width - fitted.width) / 2., (area.size.height - fitted.height) / 2.);
    Bounds::new(area.origin + gap, fitted)
}

/// Window position to page CSS pixels, clamped so a drag that leaves the picture ends at its edge.
fn page_point(pos: Point<Pixels>, picture: Bounds<Pixels>, (vw, vh): (f64, f64)) -> (f64, f64) {
    let at = |p: Pixels, start: Pixels, len: Pixels, max: f64| {
        let ratio = f64::from((p - start).as_f32()) / f64::from(len.as_f32().max(1.0));
        (ratio * max).clamp(0.0, (max - 1.0).max(0.0))
    };
    (
        at(pos.x, picture.origin.x, picture.size.width, vw),
        at(pos.y, picture.origin.y, picture.size.height, vh),
    )
}

/// The shortcut key of this system: Cmd on macOS, Ctrl elsewhere.
const PRIMARY: Modifiers = Modifiers {
    control: !cfg!(target_os = "macos"),
    alt: false,
    shift: false,
    platform: cfg!(target_os = "macos"),
    function: false,
};

fn is_primary(m: &Modifiers) -> bool {
    if cfg!(target_os = "macos") { m.platform } else { m.control }
}

fn modifier_bits(m: &Modifiers) -> i32 {
    i32::from(m.alt) | i32::from(m.control) << 1 | i32::from(m.platform) << 2 | i32::from(m.shift) << 3
}

/// DOM `key`, `code` and Windows key code of a key that types no character.
fn special_key(key: &str) -> Option<(&'static str, &'static str, i32)> {
    Some(match key {
        "enter" => ("Enter", "Enter", 13),
        "tab" => ("Tab", "Tab", 9),
        "backspace" => ("Backspace", "Backspace", 8),
        "delete" => ("Delete", "Delete", 46),
        "escape" => ("Escape", "Escape", 27),
        "left" => ("ArrowLeft", "ArrowLeft", 37),
        "up" => ("ArrowUp", "ArrowUp", 38),
        "right" => ("ArrowRight", "ArrowRight", 39),
        "down" => ("ArrowDown", "ArrowDown", 40),
        "home" => ("Home", "Home", 36),
        "end" => ("End", "End", 35),
        "pageup" => ("PageUp", "PageUp", 33),
        "pagedown" => ("PageDown", "PageDown", 34),
        "f1" => ("F1", "F1", 112),
        "f2" => ("F2", "F2", 113),
        "f3" => ("F3", "F3", 114),
        "f4" => ("F4", "F4", 115),
        "f5" => ("F5", "F5", 116),
        "f6" => ("F6", "F6", 117),
        "f7" => ("F7", "F7", 118),
        "f8" => ("F8", "F8", 119),
        "f9" => ("F9", "F9", 120),
        "f10" => ("F10", "F10", 121),
        "f11" => ("F11", "F11", 122),
        "f12" => ("F12", "F12", 123),
        _ => return None,
    })
}

/// Editor command a native window would derive from the shortcut; CDP key events do not trigger one by themselves.
fn edit_command(key: &str, m: &Modifiers) -> Option<String> {
    let mac = cfg!(target_os = "macos");
    if is_primary(m) && !m.alt {
        match key {
            "a" => return Some("selectAll".into()),
            "c" => return Some("copy".into()),
            "x" => return Some("cut".into()),
            "v" => return Some(if m.shift { "pasteAndMatchStyle" } else { "paste" }.into()),
            "z" => return Some(if m.shift { "redo" } else { "undo" }.into()),
            "backspace" if mac => return Some("deleteToBeginningOfLine".into()),
            _ => {}
        }
    }
    if !mac {
        return None;
    }
    let base = match (key, m.platform, m.alt) {
        ("left", true, _) => "moveToBeginningOfLine",
        ("right", true, _) => "moveToEndOfLine",
        ("up", true, _) => "moveToBeginningOfDocument",
        ("down", true, _) => "moveToEndOfDocument",
        ("left", _, true) => "moveWordLeft",
        ("right", _, true) => "moveWordRight",
        ("backspace", _, true) => return Some("deleteWordBackward".into()),
        ("delete", _, true) => return Some("deleteWordForward".into()),
        _ => return None,
    };
    Some(if m.shift { format!("{base}AndModifySelection") } else { base.into() })
}

impl LiveTile {
    pub fn new(info: &RuntimeInfo, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let session = LiveSession::start(info.cdp_port, info.ws_url.clone(), cx.svg_renderer());
        let focus = cx.focus_handle();
        let address = cx.new(|cx| InputState::new(window, cx).placeholder("Search or enter address"));
        let subscriptions = vec![
            cx.subscribe_in(&address, window, |tile, address, ev: &InputEvent, window, cx| {
                if matches!(ev, InputEvent::PressEnter { .. })
                    && let Some(url) = address_to_url(&address.read(cx).value())
                {
                    tile.session.page("Page.navigate", json!({ "url": url }));
                    window.focus(&tile.focus, cx);
                }
            }),
            cx.on_focus(&focus, window, |_, _, cx| cx.notify()),
            cx.on_blur(&focus, window, |tile, _, cx| {
                tile.release_keys();
                cx.notify();
            }),
            cx.observe_window_activation(window, |tile, window, _| {
                if !window.is_window_active() {
                    tile.release_keys();
                }
            }),
            // Repaint, so the hidden window follows when BonLogin moves.
            cx.observe_window_bounds(window, |_, _, cx| cx.notify()),
            cx.on_release_in(window, |tile, window, _| {
                for image in tile.frame.take().into_iter().chain(tile.old_frame.take()) {
                    let _ = window.drop_image(image);
                }
            }),
        ];
        let updates = cx.spawn_in(window, async move |this, cx| {
            loop {
                let Ok(changed) = this.read_with(cx, |tile, _| tile.session.changed()) else { break };
                changed.await;
                if this.update_in(cx, |tile, window, cx| tile.pull_state(window, cx)).is_err() {
                    break;
                }
            }
        });
        Self {
            session,
            ws_url: info.ws_url.clone(),
            solo: false,
            docked: info.docked,
            tabs: Vec::new(),
            current: None,
            error: None,
            frame: None,
            old_frame: None,
            viewport: (0.0, 0.0),
            picture: Bounds::default(),
            wanted: Placement::default(),
            placed: None,
            layout_task: None,
            focus,
            address,
            modifiers: Modifiers::default(),
            pressed: None,
            text_key: None,
            held: Vec::new(),
            marked: None,
            _subscriptions: subscriptions,
            _updates: updates,
        }
    }

    fn pull_state(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let (tabs, current, error, frame, viewport) = {
            let mut s = self.session.state();
            (s.tabs.clone(), s.current.clone(), s.error.clone(), s.frame.take(), s.viewport)
        };
        if let Some(frame) = frame {
            if let Some(done) = self.old_frame.take() {
                let _ = window.drop_image(done);
            }
            self.old_frame = self.frame.replace(frame);
        }
        let url_of = |tabs: &[LiveTab], id: &Option<String>| {
            tabs.iter().find(|t| Some(&t.id) == id.as_ref()).map(|t| t.url.clone()).unwrap_or_default()
        };
        let url = url_of(&tabs, &current);
        if url != url_of(&self.tabs, &self.current) || self.tabs.is_empty() {
            let shown = if url.starts_with("chrome://new") { String::new() } else { url };
            self.address.update(cx, |input, cx| {
                if !input.focus_handle(cx).is_focused(window) {
                    input.set_value(shown, window, cx);
                }
            });
        }
        (self.tabs, self.current, self.error, self.viewport) = (tabs, current, error, viewport);
        cx.notify();
    }

    /// Runs on every paint. Returns where the page picture goes.
    fn layout(&mut self, area: Bounds<Pixels>, window: &mut Window, cx: &mut Context<Self>) -> Bounds<Pixels> {
        self.picture = fit(area, self.viewport);
        let screen = window.display(cx).map(|d| d.bounds().origin).unwrap_or_default();
        // Alone, the page is resized to fill the tile: sharp text, and native menus open in the right place.
        let target = if self.solo { area } else { self.picture };
        let origin = screen + window.bounds().origin + target.origin;
        let scale = window.scale_factor();
        let px64 = |p: Pixels| f64::from(p.as_f32()).round();
        let device = |p: Pixels| (p.as_f32() * scale).round().max(0.0) as u32;
        self.wanted = Placement {
            view: View {
                width: device(target.size.width),
                height: device(target.size.height),
                focused: self.solo || self.focus.is_focused(window),
            },
            origin: (px64(origin.x), px64(origin.y)),
            resize: self.solo.then(|| (px64(target.size.width), px64(target.size.height))),
        };
        // Debounced: a window drag or resize would otherwise flood the browser with new sizes.
        if self.placed != Some(self.wanted) && self.layout_task.is_none() {
            self.layout_task = Some(cx.spawn(async move |this, cx| {
                cx.background_executor().timer(Duration::from_millis(120)).await;
                let _ = this.update(cx, |tile, _| {
                    tile.layout_task = None;
                    let want = tile.wanted;
                    tile.session.set_view(want.view);
                    // The real window is the user's to move while it is shown.
                    if !tile.docked || tile.session.place(want.origin.0, want.origin.1, want.resize) {
                        tile.placed = Some(want);
                    }
                });
            }));
        }
        self.picture
    }

    /// The app calls this each render with what it knows about the profile.
    pub fn set_mode(&mut self, solo: bool, docked: bool) {
        if (self.solo, self.docked) != (solo, docked) {
            (self.solo, self.docked) = (solo, docked);
            self.placed = None;
        }
    }

    fn mouse(&self, kind: &str, pos: Point<Pixels>, button: Option<MouseButton>, clicks: usize, m: &Modifiers) {
        let (name, mask) = match button {
            Some(MouseButton::Left) => ("left", 1),
            Some(MouseButton::Right) => ("right", 2),
            Some(MouseButton::Middle) => ("middle", 4),
            _ => ("none", 0),
        };
        let (x, y) = page_point(pos, self.picture, self.viewport);
        self.session.page("Input.dispatchMouseEvent", json!({
            "type": kind, "x": x, "y": y, "button": name,
            "buttons": if kind == "mouseReleased" { 0 } else { mask },
            "clickCount": clicks, "modifiers": modifier_bits(m),
        }));
    }

    fn mouse_down(&mut self, ev: &MouseDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        window.focus(&self.focus, cx);
        match ev.button {
            MouseButton::Navigate(NavigationDirection::Back) => self.session.back(),
            MouseButton::Navigate(NavigationDirection::Forward) => self.session.forward(),
            // Clicks on the empty border around the page are not page clicks.
            button if self.picture.contains(&ev.position) => {
                self.pressed = Some(button);
                self.mouse("mousePressed", ev.position, Some(button), ev.click_count, &ev.modifiers);
            }
            _ => {}
        }
    }

    fn mouse_up(&mut self, ev: &MouseUpEvent, _: &mut Window, _: &mut Context<Self>) {
        if self.pressed.take_if(|b| *b == ev.button).is_some() {
            self.mouse("mouseReleased", ev.position, Some(ev.button), ev.click_count, &ev.modifiers);
        }
    }

    fn wheel(&mut self, ev: &ScrollEvent, _: &mut Window, cx: &mut Context<Self>) {
        let delta = ev.delta.pixel_delta(px(40.));
        let (x, y) = page_point(ev.position, self.picture, self.viewport);
        self.session.page("Input.dispatchMouseEvent", json!({
            "type": "mouseWheel", "x": x, "y": y, "modifiers": modifier_bits(&ev.modifiers),
            "deltaX": -delta.x.as_f32(), "deltaY": -delta.y.as_f32(),
        }));
        cx.stop_propagation();
    }

    /// `keyDown` now, `keyUp` when the physical key `phys` comes up, so the page sees the real hold time.
    fn press(&mut self, phys: &str, key: &str, code: &str, vk: i32, text: &str, command: Option<String>) {
        let m = self.modifiers;
        let modifiers = modifier_bits(&m);
        let repeat = self.held.iter().any(|(k, _)| k == phys);
        self.session.page("Input.dispatchKeyEvent", json!({
            "type": if text.is_empty() { "rawKeyDown" } else { "keyDown" },
            "key": key, "code": code, "windowsVirtualKeyCode": vk, "nativeVirtualKeyCode": vk,
            "text": text, "unmodifiedText": text, "modifiers": modifiers, "autoRepeat": repeat,
            "commands": command.into_iter().collect::<Vec<_>>(),
        }));
        // macOS never reports the release of a key pressed with Cmd, in a native window either.
        if !repeat && !(cfg!(target_os = "macos") && m.platform) {
            let up = json!({
                "type": "keyUp", "key": key, "code": code,
                "windowsVirtualKeyCode": vk, "nativeVirtualKeyCode": vk, "modifiers": modifiers,
            });
            self.held.push((phys.to_string(), up));
        }
    }

    /// Any key that is not plain text. `false` = plain text, left to the text input system.
    fn press_special(&mut self, key: &str, m: Modifiers) -> bool {
        let special = special_key(key);
        // Text keystrokes come without Shift ("!" is already shifted), so they must not reset it.
        if special.is_none() && !m.platform && !m.control {
            return false;
        }
        self.set_modifiers(m);
        let command = edit_command(key, &m);
        if let Some((name, code, vk)) = special {
            let text = if key == "enter" { "\r" } else { "" };
            self.press(key, name, code, vk, text, command);
            return true;
        }
        let mut chars = key.chars();
        if let (Some(ch), None) = (chars.next(), chars.next())
            && let Some((code, vk, _)) = crate::human::us_key(ch)
        {
            self.press(key, key, &code, vk, "", command);
        }
        true
    }

    fn key_down(&mut self, ev: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        let k = &ev.keystroke;
        let handled = match k.key.as_str() {
            "t" if is_primary(&k.modifiers) => {
                self.session.new_tab();
                true
            }
            "[" if is_primary(&k.modifiers) => {
                self.session.back();
                true
            }
            "]" if is_primary(&k.modifiers) => {
                self.session.forward();
                true
            }
            "l" if is_primary(&k.modifiers) => {
                self.focus_address(window, cx);
                true
            }
            key => self.press_special(key, k.modifiers),
        };
        if handled {
            cx.stop_propagation();
        } else {
            self.text_key = Some(k.key.clone());
        }
    }

    fn key_up(&mut self, ev: &KeyUpEvent, _: &mut Window, _: &mut Context<Self>) {
        match self.held.iter().position(|(k, _)| *k == ev.keystroke.key) {
            Some(i) => {
                let (_, up) = self.held.remove(i);
                self.session.page("Input.dispatchKeyEvent", up);
            }
            // Shift released first renames the key ("!" went down, "1" comes up).
            None => self.release_held(),
        }
    }

    fn release_held(&mut self) {
        for (_, up) in self.held.drain(..) {
            self.session.page("Input.dispatchKeyEvent", up);
        }
    }

    fn release_keys(&mut self) {
        self.release_held();
        self.set_modifiers(Modifiers::default());
    }

    fn set_modifiers(&mut self, new: Modifiers) {
        let old = std::mem::replace(&mut self.modifiers, new);
        for (was, is, key, code, vk) in [
            (old.shift, new.shift, "Shift", "ShiftLeft", 16),
            (old.control, new.control, "Control", "ControlLeft", 17),
            (old.alt, new.alt, "Alt", "AltLeft", 18),
            (old.platform, new.platform, "Meta", "MetaLeft", 91),
        ] {
            if was != is {
                self.session.page("Input.dispatchKeyEvent", json!({
                    "type": if is { "rawKeyDown" } else { "keyUp" }, "key": key, "code": code,
                    "windowsVirtualKeyCode": vk, "nativeVirtualKeyCode": vk, "modifiers": modifier_bits(&new),
                }));
            }
        }
    }

    fn focus_address(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.solo {
            self.address.update(cx, |input, cx| input.focus(window, cx));
        }
    }

    /// A shortcut the app binds globally; inside the page it belongs to the page.
    fn shortcut(&mut self, key: &str) {
        self.press_special(key, PRIMARY);
        self.set_modifiers(Modifiers::default());
    }

    fn render_browser_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let tabs = h_flex().w_full().gap_1().overflow_hidden().children(self.tabs.iter().enumerate().map(|(i, tab)| {
            let active = self.current.as_ref() == Some(&tab.id);
            let (show, close) = (tab.id.clone(), tab.id.clone());
            let title = if tab.title.is_empty() { tab.url.clone() } else { tab.title.clone() };
            h_flex()
                .id(("live-tab", i))
                .min_w_0()
                .max_w(px(200.))
                .px_2()
                .py_1()
                .gap_1p5()
                .rounded_md()
                .cursor_pointer()
                .bg(if active { BonTheme::bg_elevated() } else { BonTheme::bg_well() })
                .text_xs()
                .text_color(if active { BonTheme::text_primary() } else { BonTheme::text_secondary() })
                .on_click(cx.listener(move |tile, _, _, _| tile.session.show_tab(&show)))
                .child(div().min_w_0().truncate().child(title))
                .child(
                    div()
                        .id(("live-tab-close", i))
                        .flex_shrink_0()
                        .text_color(BonTheme::text_muted())
                        .hover(|s| s.text_color(BonTheme::text_primary()))
                        .on_click(cx.listener(move |tile, _, _, cx| {
                            cx.stop_propagation();
                            tile.session.close_tab(&close);
                        }))
                        .child(SfSymbol::XMARK),
                )
        }));
        let nav = |id: &'static str, icon: IconName, tip: &'static str, run: fn(&LiveSession)| {
            Button::new(id).ghost().small().icon(icon).tooltip(tip).on_click(cx.listener(move |tile, _, _, _| run(&tile.session)))
        };
        v_flex()
            .w_full()
            .flex_shrink_0()
            .gap_1p5()
            .p_1p5()
            .child(
                h_flex().w_full().gap_1().child(tabs.flex_1().min_w_0()).child(nav(
                    "live-new-tab",
                    IconName::Plus,
                    "New tab",
                    LiveSession::new_tab,
                )),
            )
            .child(
                h_flex()
                    .w_full()
                    .gap_1()
                    .child(nav("live-back", IconName::ArrowLeft, "Back", LiveSession::back))
                    .child(nav("live-forward", IconName::ArrowRight, "Forward", LiveSession::forward))
                    .child(nav("live-reload", IconName::RefreshCw, "Reload", |s| s.page("Page.reload", json!({}))))
                    .child(div().flex_1().min_w_0().child(Input::new(&self.address).small())),
            )
    }
}

impl Render for LiveTile {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let entity = cx.entity();
        let focus = self.focus.clone();
        let frame = self.frame.clone();
        let message = match (&self.error, &self.frame) {
            (Some(e), _) => Some(e.clone()),
            (None, None) => Some("Connecting...".to_string()),
            _ => None,
        };
        let picture = canvas(
            |_, _, _| (),
            move |area, (), window, cx| {
                let picture = entity.update(cx, |tile, cx| tile.layout(area, window, cx));
                if let Some(frame) = frame {
                    let _ = window.paint_image(picture, picture, Corners::default(), frame, 0, false);
                }
                window.handle_input(&focus, ElementInputHandler::new(picture, entity.clone()), cx);
            },
        )
        .absolute()
        .size_full();
        let page = div()
            .id("live-page")
            .relative()
            .flex_1()
            .min_h_0()
            .w_full()
            .overflow_hidden()
            .bg(BonTheme::bg_well())
            .track_focus(&self.focus)
            .on_any_mouse_down(cx.listener(Self::mouse_down))
            .on_mouse_up(MouseButton::Left, cx.listener(Self::mouse_up))
            .on_mouse_up(MouseButton::Right, cx.listener(Self::mouse_up))
            .on_mouse_up(MouseButton::Middle, cx.listener(Self::mouse_up))
            .on_mouse_up_out(MouseButton::Left, cx.listener(Self::mouse_up))
            .on_mouse_up_out(MouseButton::Right, cx.listener(Self::mouse_up))
            .on_mouse_up_out(MouseButton::Middle, cx.listener(Self::mouse_up))
            .on_mouse_move(cx.listener(|tile, ev: &MouseMoveEvent, _, _| {
                if tile.pressed.is_some() || tile.picture.contains(&ev.position) {
                    tile.mouse("mouseMoved", ev.position, tile.pressed, 0, &ev.modifiers);
                }
            }))
            .on_scroll(cx.listener(Self::wheel))
            .on_key_down(cx.listener(Self::key_down))
            .on_key_up(cx.listener(Self::key_up))
            .on_modifiers_changed(cx.listener(|tile, ev: &ModifiersChangedEvent, _, _| tile.set_modifiers(ev.modifiers)))
            .on_action(cx.listener(|tile, _: &Escape, _, _| {
                tile.press_special("escape", Modifiers::default());
            }))
            .on_action(cx.listener(|tile, _: &RefreshWorkspaceAction, _, _| tile.session.page("Page.reload", json!({}))))
            .on_action(cx.listener(|tile, _: &CloseWindowOrModal, _, _| {
                if let Some(id) = &tile.current {
                    tile.session.close_tab(id);
                }
            }))
            .on_action(cx.listener(|tile, _: &LaunchOrStopSelectedAction, window, cx| tile.focus_address(window, cx)))
            .on_action(cx.listener(|tile, _: &DeleteSelectedAction, _, _| tile.shortcut("backspace")))
            .on_action(cx.listener(|tile, _: &FocusSearchAction, _, _| tile.shortcut("f")))
            .on_action(cx.listener(|tile, _: &ToggleDetailDrawerAction, _, _| tile.shortcut("b")))
            .on_action(cx.listener(|tile, _: &Copy, _, _| tile.shortcut("c")))
            .on_action(cx.listener(|tile, _: &Cut, _, _| tile.shortcut("x")))
            .on_action(cx.listener(|tile, _: &Paste, _, _| tile.shortcut("v")))
            .on_action(cx.listener(|tile, _: &SelectAll, _, _| tile.shortcut("a")))
            .on_action(cx.listener(|tile, _: &Undo, _, _| tile.shortcut("z")))
            .on_action(cx.listener(|tile, _: &Redo, _, _| {
                tile.press_special("z", Modifiers { shift: true, ..PRIMARY });
                tile.set_modifiers(Modifiers::default());
            }))
            .child(picture)
            .children(message.map(|m| {
                div()
                    .absolute()
                    .size_full()
                    .flex()
                    .items_center()
                    .justify_center()
                    .p_4()
                    .text_xs()
                    .text_color(BonTheme::text_secondary())
                    .child(m)
            }));
        v_flex()
            .size_full()
            .border_1()
            .border_color(if self.focus.is_focused(window) { BonTheme::accent() } else { BonTheme::border() })
            .children(self.solo.then(|| self.render_browser_bar(cx)))
            .child(page)
    }
}

/// Text from the keyboard or an input method (Vietnamese Telex, Pinyin...). The page owns the text, so
/// ranges are never known here and only the composition itself is tracked.
impl EntityInputHandler for LiveTile {
    fn text_for_range(&mut self, _: Range<usize>, _: &mut Option<Range<usize>>, _: &mut Window, _: &mut Context<Self>) -> Option<String> {
        None
    }

    fn selected_text_range(&mut self, _: bool, _: &mut Window, _: &mut Context<Self>) -> Option<UTF16Selection> {
        let end = self.marked.as_ref().map_or(0, |m| m.encode_utf16().count());
        Some(UTF16Selection { range: end..end, reversed: false })
    }

    fn marked_text_range(&self, _: &mut Window, _: &mut Context<Self>) -> Option<Range<usize>> {
        self.marked.as_ref().map(|m| 0..m.encode_utf16().count())
    }

    fn unmark_text(&mut self, _: &mut Window, _: &mut Context<Self>) {
        if let Some(text) = self.marked.take() {
            self.session.page("Input.insertText", json!({ "text": text }));
        }
    }

    fn replace_text_in_range(&mut self, _: Option<Range<usize>>, text: &str, _: &mut Window, _: &mut Context<Self>) {
        let composing = self.marked.take().is_some();
        let phys = self.text_key.take();
        let mut chars = text.chars();
        if let (false, Some(ch), None) = (composing, chars.next(), chars.next())
            && let Some((code, vk, _)) = crate::human::us_key(ch)
        {
            self.press(phys.as_deref().unwrap_or(text), text, &code, vk, text, None);
            return;
        }
        self.session.page("Input.insertText", json!({ "text": text }));
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        _: Option<Range<usize>>,
        new_text: &str,
        selected: Option<Range<usize>>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) {
        let end = new_text.encode_utf16().count();
        let selected = selected.unwrap_or(end..end);
        self.session.page("Input.imeSetComposition", json!({
            "text": new_text, "selectionStart": selected.start, "selectionEnd": selected.end,
        }));
        self.marked = (!new_text.is_empty()).then(|| new_text.to_string());
    }

    fn bounds_for_range(&mut self, _: Range<usize>, picture: Bounds<Pixels>, window: &mut Window, _: &mut Context<Self>) -> Option<Bounds<Pixels>> {
        // The caret's place in the page is unknown; the last click is usually next to it.
        let at = window.mouse_position();
        Some(Bounds::new(if picture.contains(&at) { at } else { picture.origin }, size(px(1.), px(18.))))
    }

    fn character_index_for_point(&mut self, _: Point<Pixels>, _: &mut Window, _: &mut Context<Self>) -> Option<usize> {
        None
    }
}

/// Columns of the grid for `count` tiles.
fn grid_columns(count: usize) -> usize {
    (count as f64).sqrt().ceil().clamp(1.0, 4.0) as usize
}

impl BonLoginApp {
    pub(crate) fn running_profiles(&self) -> Vec<(Profile, RuntimeInfo)> {
        self.profiles
            .iter()
            .filter_map(|p| match self.statuses.get(&p.id) {
                Some(ProfileStatus::Running(info)) => Some((p.clone(), info.clone())),
                _ => None,
            })
            .collect()
    }

    pub(crate) fn render_live_view(&mut self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let running = self.running_profiles();
        if !running.iter().any(|(p, _)| Some(&p.id) == self.live_solo.as_ref()) {
            self.live_solo = None;
        }
        let solo = self.live_solo.clone();
        let shown: Vec<_> = running.iter().filter(|(p, _)| solo.as_ref().is_none_or(|s| *s == p.id)).collect();
        self.live_tiles.retain(|id, tile| {
            shown.iter().any(|(p, info)| p.id == *id && info.ws_url == tile.read(cx).ws_url)
        });
        if running.is_empty() {
            return v_flex()
                .size_full()
                .items_center()
                .justify_center()
                .gap_3()
                .text_sm()
                .text_color(BonTheme::text_secondary())
                .child("No profile is running. Launch one and it opens here.")
                .child(
                    Button::new("live-go-profiles")
                        .with_variant(BonTheme::outline_blue(cx))
                        .small()
                        .label("Choose a profile")
                        .on_click(cx.listener(|app, _, _, cx| {
                            app.active_view = WorkspaceView::Profiles;
                            cx.notify();
                        })),
                )
                .into_any_element();
        }

        let mut tiles = Vec::with_capacity(shown.len());
        for (profile, info) in shown {
            let tile = self
                .live_tiles
                .entry(profile.id.clone())
                .or_insert_with(|| cx.new(|cx| LiveTile::new(info, window, cx)))
                .clone();
            tile.update(cx, |t, _| t.set_mode(solo.is_some(), info.docked));
            tiles.push(self.render_live_tile(profile, info, solo.is_some(), tile, cx));
        }

        let picker = h_flex()
            .w_full()
            .flex_shrink_0()
            .flex_wrap()
            .gap_1p5()
            .child(
                Button::new("live-grid")
                    .with_variant(BonTheme::toggle_pill(cx, solo.is_none()))
                    .small()
                    .label(format!("All ({})", running.len()))
                    .on_click(cx.listener(|app, _, _, cx| {
                        app.live_solo = None;
                        cx.notify();
                    })),
            )
            .children(running.iter().map(|(p, _)| {
                let id = p.id.clone();
                Button::new(SharedString::from(format!("live-pick-{id}")))
                    .with_variant(BonTheme::toggle_pill(cx, solo.as_ref() == Some(&p.id)))
                    .small()
                    .label(p.name.clone())
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.live_solo = Some(id.clone());
                        cx.notify();
                    }))
            }));

        let columns = grid_columns(tiles.len());
        let mut rows = Vec::new();
        let mut tiles = tiles.into_iter().peekable();
        while tiles.peek().is_some() {
            let row: Vec<_> = tiles.by_ref().take(columns).collect();
            let blanks = columns - row.len();
            rows.push(
                h_flex()
                    .w_full()
                    .flex_1()
                    .min_h(px(240.))
                    .gap_2p5()
                    .children(row)
                    .children((0..blanks).map(|_| div().flex_1())),
            );
        }
        v_flex()
            .w_full()
            .flex_1()
            .min_h_0()
            .gap_2p5()
            .child(picker)
            .child(v_flex().id("live-grid-scroll").w_full().flex_1().min_h_0().gap_2p5().overflow_y_scroll().children(rows))
            .into_any_element()
    }

    fn render_live_tile(
        &self,
        profile: &Profile,
        info: &RuntimeInfo,
        solo: bool,
        tile: Entity<LiveTile>,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let (id_solo, id_window, id_stop) = (profile.id.clone(), profile.id.clone(), profile.id.clone());
        let docked = info.docked;
        let name = |s: &str| SharedString::from(format!("live-{s}-{}", profile.id));
        v_flex()
            .flex_1()
            .min_w_0()
            .h_full()
            .gap_1()
            .child(
                h_flex()
                    .w_full()
                    .flex_shrink_0()
                    .gap_1()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_xs()
                            .font_semibold()
                            .text_color(BonTheme::text_primary())
                            .child(profile.name.clone()),
                    )
                    .child(
                        Button::new(name("solo"))
                            .ghost()
                            .xsmall()
                            .label(if solo { "Back to grid" } else { "Expand" })
                            .on_click(cx.listener(move |app, _, _, cx| {
                                app.live_solo = (!solo).then(|| id_solo.clone());
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new(name("window"))
                            .ghost()
                            .xsmall()
                            .label(if docked { "Show window" } else { "Hide window" })
                            .tooltip(if docked {
                                "Show the real browser window, for extension popups and permission prompts"
                            } else {
                                "Keep this browser inside the Live view only"
                            })
                            .on_click(cx.listener(move |app, _, _, cx| {
                                if docked {
                                    app.focus_profile_browser(&id_window, cx);
                                } else {
                                    app.dock_profile_browser(&id_window, cx);
                                }
                            })),
                    )
                    .child(
                        Button::new(name("stop"))
                            .ghost()
                            .xsmall()
                            .label("Stop")
                            .on_click(cx.listener(move |app, _, _, cx| app.stop_profile(&id_stop, cx))),
                    ),
            )
            .child(div().w_full().flex_1().min_h_0().child(tile))
    }
}

#[cfg(test)]
mod tests {
    use super::{Modifiers, PRIMARY, edit_command, fit, grid_columns, page_point};
    use gpui_kit::{Bounds, point, px, size};

    #[test]
    fn page_points_follow_the_letterboxed_picture() {
        let area = Bounds::new(point(px(100.), px(50.)), size(px(600.), px(600.)));
        let picture = fit(area, (1200.0, 600.0));
        assert_eq!(picture, Bounds::new(point(px(100.), px(200.)), size(px(600.), px(300.))));
        let at = |x: f32, y: f32| page_point(point(px(x), px(y)), picture, (1200.0, 600.0));
        assert_eq!(at(100., 200.), (0.0, 0.0));
        assert_eq!(at(400., 350.), (600.0, 300.0));
        assert_eq!(at(9999., 0.), (1199.0, 0.0));
        assert_eq!(fit(area, (0.0, 0.0)), area);
    }

    #[test]
    fn shortcuts_map_to_editor_commands() {
        assert_eq!(edit_command("v", &PRIMARY).as_deref(), Some("paste"));
        assert_eq!(edit_command("z", &Modifiers { shift: true, ..PRIMARY }).as_deref(), Some("redo"));
        assert_eq!(edit_command("v", &Modifiers::default()), None);
        #[cfg(target_os = "macos")]
        {
            assert_eq!(edit_command("left", &Modifiers::alt()).as_deref(), Some("moveWordLeft"));
            let select = Modifiers { shift: true, ..Modifiers::command() };
            assert_eq!(edit_command("right", &select).as_deref(), Some("moveToEndOfLineAndModifySelection"));
        }
    }

    #[test]
    fn grid_stays_close_to_square() {
        assert_eq!([1, 2, 4, 5, 9, 10, 40].map(grid_columns), [1, 2, 2, 3, 3, 4, 4]);
    }
}
