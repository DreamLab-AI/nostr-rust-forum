//! The installed app's key record off the browser, where there is no IndexedDB.

use super::{boot_profile, write_boot_profile, BakeError, Stored};
use std::cell::Cell;
use zeroize::Zeroizing;

/// A stored key, and the number of the record it is in.
type Record = ([u8; 32], u32);
thread_local! {
    static RECORD: Cell<Option<Record>> = const { Cell::new(None) };
    static RECORDS: Cell<u32> = const { Cell::new(0) };
    /// The key cannot be read, though there is a record.
    static UNREADABLE: Cell<bool> = const { Cell::new(false) };
    /// How long the database takes to open, milliseconds.
    static OPENS_AFTER: Cell<i32> = const { Cell::new(0) };
    /// What another window does while the key is being read, or made.
    static MEANWHILE: Cell<Option<fn()>> = const { Cell::new(None) };
}
fn meanwhile_now() {
    if let Some(meanwhile) = MEANWHILE.with(Cell::take) {
        meanwhile();
    }
}
fn next_number() -> u32 {
    RECORDS.with(|n| n.replace(n.get() + 1))
}
fn read() -> Option<Zeroizing<[u8; 32]>> {
    if UNREADABLE.with(Cell::get) {
        return None;
    }
    RECORD
        .with(Cell::get)
        .map(|(secret, _)| Zeroizing::new(secret))
}
fn look() -> Stored {
    Stored {
        record: RECORD.with(Cell::get).map(|(_, number)| number.to_string()),
        profile: boot_profile(),
    }
}

/// A secret, and the number of the record it is to be in.
pub(super) type Wrapped = Record;

pub(super) async fn wrap(secret: &[u8; 32]) -> Result<Wrapped, BakeError> {
    meanwhile_now();
    Ok((*secret, next_number()))
}

pub(super) struct Records;

impl Records {
    pub(super) async fn open() -> Result<Self, BakeError> {
        let ms = OPENS_AFTER.with(Cell::get);
        if ms > 0 {
            crate::utils::host::within(ms, std::future::pending::<()>()).await;
        }
        Ok(Self)
    }
    pub(super) async fn look(&self) -> Result<Stored, BakeError> {
        Ok(look())
    }
    pub(super) async fn read(
        &self,
    ) -> Result<Option<(String, Option<Zeroizing<[u8; 32]>>)>, BakeError> {
        let there = look().record.map(|record| (record, read()));
        meanwhile_now();
        Ok(there)
    }
    pub(super) async fn replace(
        &self,
        key: &Wrapped,
        may: impl FnOnce(&Stored) -> Result<String, BakeError>,
    ) -> Result<(), BakeError> {
        write_boot_profile(&may(&look())?)?;
        RECORD.with(|r| r.set(Some(*key)));
        Ok(())
    }
    pub(super) async fn delete(&self, record: &str) -> Result<(), BakeError> {
        if look().record.as_deref() == Some(record) {
            RECORD.with(|r| r.set(None));
        }
        Ok(())
    }
}

/// The stored key, readable or not.
#[cfg(test)]
pub(crate) fn raw() -> Option<[u8; 32]> {
    RECORD.with(Cell::get).map(|(secret, _)| secret)
}
/// Let reading the key fail, or work again.
#[cfg(test)]
pub(crate) fn unreadable(is: bool) {
    UNREADABLE.with(|u| u.set(is));
}
/// Let another window do this the next time a key is read or made.
#[cfg(test)]
pub(crate) fn meanwhile(does: fn()) {
    MEANWHILE.with(|m| m.set(Some(does)));
}
/// Make `secret` the stored key.
#[cfg(test)]
pub(crate) fn store(secret: Option<[u8; 32]>) {
    RECORD.with(|r| r.set(secret.map(|secret| (secret, next_number()))));
}
/// Let the database take `ms` to open.
#[cfg(test)]
pub(crate) fn opens_after(ms: i32) {
    OPENS_AFTER.with(|o| o.set(ms));
}
