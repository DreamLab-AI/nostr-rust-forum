//! The browser's two storage areas by key.
//!
//! Off the browser (the native test builds) they are two maps of the test's
//! thread, so the code that decides what is kept for which account runs in an
//! ordinary `cargo test`.

use serde::{de::DeserializeOwned, Serialize};

/// A storage area. Both outlive a reload; a failure to write is not an error
/// here (the browser may refuse storage altogether).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Area {
    /// `localStorage`: shared by every window, kept until removed.
    Local,
    /// `sessionStorage`: this window's own, gone when it closes.
    Session,
}

#[cfg(target_arch = "wasm32")]
impl Area {
    fn storage(self) -> Option<web_sys::Storage> {
        let window = web_sys::window()?;
        match self {
            Self::Local => window.local_storage(),
            Self::Session => window.session_storage(),
        }
        .ok()
        .flatten()
    }

    /// The value at `key`.
    pub fn get(self, key: &str) -> Option<String> {
        self.storage()?.get_item(key).ok().flatten()
    }

    /// Store `value` at `key`.
    pub fn set(self, key: &str, value: &str) {
        if let Some(storage) = self.storage() {
            let _ = storage.set_item(key, value);
        }
    }

    /// Remove `key`.
    pub fn remove(self, key: &str) {
        if let Some(storage) = self.storage() {
            let _ = storage.remove_item(key);
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
thread_local! {
    static AREAS: std::cell::RefCell<std::collections::HashMap<(Area, String), String>> =
        std::cell::RefCell::default();
}

#[cfg(not(target_arch = "wasm32"))]
impl Area {
    /// The value at `key`.
    pub fn get(self, key: &str) -> Option<String> {
        AREAS.with(|a| a.borrow().get(&(self, key.to_string())).cloned())
    }

    /// Store `value` at `key`.
    pub fn set(self, key: &str, value: &str) {
        AREAS.with(|a| {
            a.borrow_mut()
                .insert((self, key.to_string()), value.to_string())
        });
    }

    /// Remove `key`.
    pub fn remove(self, key: &str) {
        AREAS.with(|a| a.borrow_mut().remove(&(self, key.to_string())));
    }
}

/// Everything stored, in order, for tests that compare before and after.
#[cfg(test)]
pub(crate) fn everything() -> Vec<((Area, String), String)> {
    let mut all: Vec<_> = AREAS.with(|a| a.borrow().clone().into_iter().collect());
    all.sort_by_key(|((area, key), _)| (*area == Area::Session, key.clone()));
    all
}

impl Area {
    /// The value at `key`, read as JSON (as `gloo::storage` writes it).
    pub fn get_json<T: DeserializeOwned>(self, key: &str) -> Option<T> {
        serde_json::from_str(&self.get(key)?).ok()
    }

    /// Store `value` at `key` as JSON (as `gloo::storage` writes it).
    pub fn set_json<T: Serialize + ?Sized>(self, key: &str, value: &T) {
        if let Ok(json) = serde_json::to_string(value) {
            self.set(key, &json);
        }
    }
}
