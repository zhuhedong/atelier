use serde::{Deserialize, Serialize};

/// PS/2 Set 1 (XT/AT) scancode event for RDP Fast-Path keyboard injection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyAction {
    pub press: bool,
    pub scancode: u8,
    pub extended: bool,
}

impl KeyAction {
    pub const fn press(scancode: u8, extended: bool) -> Self {
        Self {
            press: true,
            scancode,
            extended,
        }
    }

    pub const fn release(scancode: u8, extended: bool) -> Self {
        Self {
            press: false,
            scancode,
            extended,
        }
    }
}

/// Mouse button identifiers for RDP Fast-Path mouse injection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RdpMouseButton {
    Left,
    Middle,
    Right,
}

/// Unified live input event sent from the Host `CanvasFrameSurface` to an active `LiveIronRdpSession`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RdpInputEvent {
    KeyActions(Vec<KeyAction>),
    /// Modifier-synchronized key event (automatically syncs Ctrl/Shift/Alt/Win + supports Unicode/Chinese!).
    SyncKey {
        key: String,
        key_char: Option<String>,
        modifiers: HostKeyModifiers,
        press: bool,
    },
    /// Synchronize standalone modifier state changes (`ModifiersChangedEvent`).
    SyncModifiers(HostKeyModifiers),
    /// Release all currently pressed keys and mouse buttons (on window blur / Alt+Tab).
    ReleaseAllKeys,
    /// Type an entire UTF-8 / Chinese string directly via RDP Unicode Fast-Path events.
    TypeUnicodeString(String),
    UnicodeChar {
        ch: char,
        press: bool,
    },
    MouseMove {
        x: u16,
        y: u16,
    },
    MouseButton {
        button: RdpMouseButton,
        press: bool,
    },
    MouseWheel {
        vertical: bool,
        delta: i16,
    },
    /// Request remote Windows desktop resize via `MS-RDPEDISP` dynamic virtual channel.
    RequestResize {
        width: u16,
        height: u16,
    },
    /// Update clipboard policy live inside an active session.
    UpdateClipboardEnabled(bool),
    /// Update keymap (`mac_cmd_to_ctrl`) live inside an active session.
    UpdateKeymap(RdpKeymapConfig),
    /// Immediately synchronize local OS clipboard (text + image) to the remote session.
    PollClipboardNow,
}

/// Canonical PS/2 Set 1 scancodes used across RDP keyboard mapping.
pub mod scancodes {
    pub const ESC: u8 = 0x01;
    pub const KEY_1: u8 = 0x02;
    pub const KEY_2: u8 = 0x03;
    pub const KEY_3: u8 = 0x04;
    pub const KEY_4: u8 = 0x05;
    pub const KEY_5: u8 = 0x06;
    pub const KEY_6: u8 = 0x07;
    pub const KEY_7: u8 = 0x08;
    pub const KEY_8: u8 = 0x09;
    pub const KEY_9: u8 = 0x0A;
    pub const KEY_0: u8 = 0x0B;
    pub const MINUS: u8 = 0x0C;
    pub const EQUALS: u8 = 0x0D;
    pub const BACKSPACE: u8 = 0x0E;
    pub const TAB: u8 = 0x0F;
    pub const ENTER: u8 = 0x1C;
    pub const LCTRL: u8 = 0x1D;
    pub const LBRACKET: u8 = 0x1A;
    pub const RBRACKET: u8 = 0x1B;
    pub const SEMICOLON: u8 = 0x27;
    pub const QUOTE: u8 = 0x28;
    pub const GRAVE: u8 = 0x29;
    pub const LSHIFT: u8 = 0x2A;
    pub const BACKSLASH: u8 = 0x2B;
    pub const COMMA: u8 = 0x33;
    pub const PERIOD: u8 = 0x34;
    pub const SLASH: u8 = 0x35;
    pub const LALT: u8 = 0x38;
    pub const SPACE: u8 = 0x39;
    pub const CAPSLOCK: u8 = 0x3A;
    pub const F1: u8 = 0x3B;
    pub const F2: u8 = 0x3C;
    pub const F3: u8 = 0x3D;
    pub const F4: u8 = 0x3E;
    pub const F5: u8 = 0x3F;
    pub const F6: u8 = 0x40;
    pub const F7: u8 = 0x41;
    pub const F8: u8 = 0x42;
    pub const F9: u8 = 0x43;
    pub const F10: u8 = 0x44;
    pub const NUMLOCK: u8 = 0x45;
    pub const SCROLLLOCK: u8 = 0x46;
    pub const F11: u8 = 0x57;
    pub const F12: u8 = 0x58;
    pub const PRINTSCREEN_EXT: u8 = 0x37;
    pub const HOME_EXT: u8 = 0x47;
    pub const UP_EXT: u8 = 0x48;
    pub const PAGEUP_EXT: u8 = 0x49;
    pub const LEFT_EXT: u8 = 0x4B;
    pub const RIGHT_EXT: u8 = 0x4D;
    pub const END_EXT: u8 = 0x4F;
    pub const DOWN_EXT: u8 = 0x50;
    pub const PAGEDOWN_EXT: u8 = 0x51;
    pub const INSERT_EXT: u8 = 0x52;
    pub const DELETE_EXT: u8 = 0x53;
    pub const LWIN_EXT: u8 = 0x5B;
    pub const CONTEXTMENU_EXT: u8 = 0x5D;

    pub const KEY_Q: u8 = 0x10;
    pub const KEY_W: u8 = 0x11;
    pub const KEY_E: u8 = 0x12;
    pub const KEY_R: u8 = 0x13;
    pub const KEY_T: u8 = 0x14;
    pub const KEY_Y: u8 = 0x15;
    pub const KEY_U: u8 = 0x16;
    pub const KEY_I: u8 = 0x17;
    pub const KEY_O: u8 = 0x18;
    pub const KEY_P: u8 = 0x19;
    pub const KEY_A: u8 = 0x1E;
    pub const KEY_S: u8 = 0x1F;
    pub const KEY_D: u8 = 0x20;
    pub const KEY_F: u8 = 0x21;
    pub const KEY_G: u8 = 0x22;
    pub const KEY_H: u8 = 0x23;
    pub const KEY_J: u8 = 0x24;
    pub const KEY_K: u8 = 0x25;
    pub const KEY_L: u8 = 0x26;
    pub const KEY_Z: u8 = 0x2C;
    pub const KEY_X: u8 = 0x2D;
    pub const KEY_C: u8 = 0x2E;
    pub const KEY_V: u8 = 0x2F;
    pub const KEY_B: u8 = 0x30;
    pub const KEY_N: u8 = 0x31;
    pub const KEY_M: u8 = 0x32;
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostKeyModifiers {
    pub cmd: bool,
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
}

/// RFC-05 keymap configuration.
/// Default on macOS: `mac_cmd_to_ctrl = true` so `Cmd+C/V/X/A/Z/S/F` map seamlessly to remote `Ctrl+...`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdpKeymapConfig {
    pub mac_cmd_to_ctrl: bool,
}

#[allow(clippy::derivable_impls)]
impl Default for RdpKeymapConfig {
    fn default() -> Self {
        Self {
            mac_cmd_to_ctrl: cfg!(target_os = "macos"),
        }
    }
}

/// Map a logical key name (e.g. `"c"`, `"v"`, `"Enter"`, `"Tab"`) to PS/2 Set 1 `(scancode, extended)`.
pub fn logical_key_to_scancode(key: &str) -> Option<(u8, bool)> {
    let lower = key.trim().to_ascii_lowercase();
    let pair = match lower.as_str() {
        "a" => (scancodes::KEY_A, false),
        "b" => (scancodes::KEY_B, false),
        "c" => (scancodes::KEY_C, false),
        "d" => (scancodes::KEY_D, false),
        "e" => (scancodes::KEY_E, false),
        "f" => (scancodes::KEY_F, false),
        "g" => (scancodes::KEY_G, false),
        "h" => (scancodes::KEY_H, false),
        "i" => (scancodes::KEY_I, false),
        "j" => (scancodes::KEY_J, false),
        "k" => (scancodes::KEY_K, false),
        "l" => (scancodes::KEY_L, false),
        "m" => (scancodes::KEY_M, false),
        "n" => (scancodes::KEY_N, false),
        "o" => (scancodes::KEY_O, false),
        "p" => (scancodes::KEY_P, false),
        "q" => (scancodes::KEY_Q, false),
        "r" => (scancodes::KEY_R, false),
        "s" => (scancodes::KEY_S, false),
        "t" => (scancodes::KEY_T, false),
        "u" => (scancodes::KEY_U, false),
        "v" => (scancodes::KEY_V, false),
        "w" => (scancodes::KEY_W, false),
        "x" => (scancodes::KEY_X, false),
        "y" => (scancodes::KEY_Y, false),
        "z" => (scancodes::KEY_Z, false),
        "0" | ")" => (scancodes::KEY_0, false),
        "1" | "!" => (scancodes::KEY_1, false),
        "2" | "@" => (scancodes::KEY_2, false),
        "3" | "#" => (scancodes::KEY_3, false),
        "4" | "$" => (scancodes::KEY_4, false),
        "5" | "%" => (scancodes::KEY_5, false),
        "6" | "^" => (scancodes::KEY_6, false),
        "7" | "&" => (scancodes::KEY_7, false),
        "8" | "*" => (scancodes::KEY_8, false),
        "9" | "(" => (scancodes::KEY_9, false),
        "-" | "_" => (scancodes::MINUS, false),
        "=" | "+" => (scancodes::EQUALS, false),
        "[" | "{" => (scancodes::LBRACKET, false),
        "]" | "}" => (scancodes::RBRACKET, false),
        "\\" | "|" => (scancodes::BACKSLASH, false),
        ";" | ":" => (scancodes::SEMICOLON, false),
        "'" | "\"" => (scancodes::QUOTE, false),
        "`" | "~" => (scancodes::GRAVE, false),
        "," | "<" => (scancodes::COMMA, false),
        "." | ">" => (scancodes::PERIOD, false),
        "/" | "?" => (scancodes::SLASH, false),
        "backspace" => (scancodes::BACKSPACE, false),
        "esc" | "escape" => (scancodes::ESC, false),
        "tab" => (scancodes::TAB, false),
        "enter" | "return" => (scancodes::ENTER, false),
        "space" | " " => (scancodes::SPACE, false),
        "up" | "arrowup" => (scancodes::UP_EXT, true),
        "down" | "arrowdown" => (scancodes::DOWN_EXT, true),
        "left" | "arrowleft" => (scancodes::LEFT_EXT, true),
        "right" | "arrowright" => (scancodes::RIGHT_EXT, true),
        "home" => (scancodes::HOME_EXT, true),
        "end" => (scancodes::END_EXT, true),
        "pageup" => (scancodes::PAGEUP_EXT, true),
        "pagedown" => (scancodes::PAGEDOWN_EXT, true),
        "insert" => (scancodes::INSERT_EXT, true),
        "delete" | "del" => (scancodes::DELETE_EXT, true),
        "f1" => (scancodes::F1, false),
        "f2" => (scancodes::F2, false),
        "f3" => (scancodes::F3, false),
        "f4" => (scancodes::F4, false),
        "f5" => (scancodes::F5, false),
        "f6" => (scancodes::F6, false),
        "f7" => (scancodes::F7, false),
        "f8" => (scancodes::F8, false),
        "f9" => (scancodes::F9, false),
        "f10" => (scancodes::F10, false),
        "f11" => (scancodes::F11, false),
        "f12" => (scancodes::F12, false),
        "control" | "ctrl" => (scancodes::LCTRL, false),
        "alt" | "option" => (scancodes::LALT, false),
        "shift" => (scancodes::LSHIFT, false),
        "win" | "super" | "meta" => (scancodes::LWIN_EXT, true),
        "capslock" => (scancodes::CAPSLOCK, false),
        "numlock" => (scancodes::NUMLOCK, false),
        "scrolllock" => (scancodes::SCROLLLOCK, false),
        "printscreen" | "print" => (scancodes::PRINTSCREEN_EXT, true),
        "contextmenu" | "apps" => (scancodes::CONTEXTMENU_EXT, true),
        _ => return None,
    };
    Some(pair)
}

/// Keys that receive macOS `Cmd` -> Windows `Ctrl` ergonomics translation.
fn is_mac_ergonomic_cmd_shortcut(key_lower: &str) -> bool {
    matches!(
        key_lower,
        "a" | "c" | "f" | "l" | "n" | "p" | "r" | "s" | "t" | "v" | "w" | "x" | "y" | "z"
    )
}

/// Translate a host keyboard chord into an ordered press+release PS/2 scancode sequence for Windows RDP.
pub fn translate_chord(
    cfg: RdpKeymapConfig,
    key: &str,
    mods: HostKeyModifiers,
) -> Option<Vec<KeyAction>> {
    let key_lower = key.trim().to_ascii_lowercase();
    let (key_sc, key_ext) = logical_key_to_scancode(&key_lower)?;

    let map_cmd_to_ctrl = cfg.mac_cmd_to_ctrl && mods.cmd && is_mac_ergonomic_cmd_shortcut(&key_lower);
    let send_ctrl = mods.ctrl || map_cmd_to_ctrl;
    let send_win = mods.cmd && !map_cmd_to_ctrl;
    let send_alt = mods.alt;
    let send_shift = mods.shift;

    let mut press_mods = Vec::new();
    if send_ctrl {
        press_mods.push((scancodes::LCTRL, false));
    }
    if send_alt {
        press_mods.push((scancodes::LALT, false));
    }
    if send_shift {
        press_mods.push((scancodes::LSHIFT, false));
    }
    if send_win {
        press_mods.push((scancodes::LWIN_EXT, true));
    }

    let mut seq = Vec::with_capacity(press_mods.len() * 2 + 2);
    for &(sc, ext) in &press_mods {
        seq.push(KeyAction::press(sc, ext));
    }
    seq.push(KeyAction::press(key_sc, key_ext));
    seq.push(KeyAction::release(key_sc, key_ext));
    for &(sc, ext) in press_mods.iter().rev() {
        seq.push(KeyAction::release(sc, ext));
    }
    Some(seq)
}

/// One-click toolbar macro for sending `Ctrl+Alt+Del` to remote Windows.
pub fn ctrl_alt_del_sequence() -> Vec<KeyAction> {
    vec![
        KeyAction::press(scancodes::LCTRL, false),
        KeyAction::press(scancodes::LALT, false),
        KeyAction::press(scancodes::DELETE_EXT, true),
        KeyAction::release(scancodes::DELETE_EXT, true),
        KeyAction::release(scancodes::LALT, false),
        KeyAction::release(scancodes::LCTRL, false),
    ]
}

/// One-click toolbar macro for tapping the remote `Win` key (Start Menu).
pub fn win_key_sequence() -> Vec<KeyAction> {
    vec![
        KeyAction::press(scancodes::LWIN_EXT, true),
        KeyAction::release(scancodes::LWIN_EXT, true),
    ]
}
