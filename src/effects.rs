//! File mutations, helper process launches and UAC have a common deny/observe point.
//! The preview runs with writes denied even in the production binary.
use std::cell::Cell;
use std::io;
use std::path::Path;

thread_local! { static READ_ONLY: Cell<bool> = const { Cell::new(false) }; }

pub fn read_only<T>(run: impl FnOnce() -> T) -> T {
    struct Reset(bool);
    impl Drop for Reset {
        fn drop(&mut self) {
            READ_ONLY.set(self.0);
        }
    }
    let _reset = Reset(READ_ONLY.replace(true));
    run()
}

pub fn check(operation: &'static str, path: &Path) -> io::Result<()> {
    #[cfg(test)]
    let observed = observer::record(operation, path);
    #[cfg(not(test))]
    let observed = false;
    if observed || READ_ONLY.get() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "Предварительный просмотр: {operation} запрещено ({})",
                path.display()
            ),
        ));
    }
    Ok(())
}

/// Used by recovery to exclusively create its own new record or stage.
pub fn create_new(path: &Path, options: &mut std::fs::OpenOptions) -> io::Result<std::fs::File> {
    check("create", path)?;
    options.create_new(true).open(path)
}

pub fn remove_file(path: &Path) -> io::Result<()> {
    check("remove", path)?;
    std::fs::remove_file(path)
}

#[cfg(test)]
pub mod observer {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};
    pub type Attempts = Vec<(&'static str, PathBuf)>;
    thread_local! { static EVENTS: RefCell<Option<(bool, Attempts)>> = const { RefCell::new(None) }; }
    pub(super) fn record(op: &'static str, path: &Path) -> bool {
        EVENTS.with_borrow_mut(|log| match log {
            Some((deny, events)) => {
                events.push((op, path.to_owned()));
                *deny
            }
            None => false,
        })
    }
    pub fn observe<T>(deny: bool, f: impl FnOnce() -> T) -> (T, Attempts) {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                EVENTS.take();
            }
        }
        assert!(EVENTS.replace(Some((deny, Vec::new()))).is_none());
        let _reset = Reset;
        let result = f();
        (result, EVENTS.take().unwrap().1)
    }
}
