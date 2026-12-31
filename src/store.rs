use std::collections::HashMap;
use std::future::{Future, ready};
use std::pin::Pin;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

use crate::clock::{Clock, clock_or_system};

const CLEAN_AT: usize = 1024;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
pub type StoreError = Box<dyn std::error::Error + Send + Sync>;

pub trait SeenStore: Send + Sync {
    fn add<'a>(&'a self, id: &'a str, until: SystemTime)
    -> BoxFuture<'a, Result<bool, StoreError>>;

    fn remove<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<(), StoreError>>;
}

struct Seen {
    until: HashMap<String, SystemTime>,
    clean: usize,
}

pub struct MemoryStore {
    seen: Mutex<Seen>,
    now: Clock,
}

opaque!(MemoryStore);

impl MemoryStore {
    pub fn new(now: Option<Clock>) -> Self {
        let seen = Seen {
            until: HashMap::new(),
            clean: CLEAN_AT,
        };
        Self {
            seen: Mutex::new(seen),
            now: clock_or_system(now),
        }
    }

    fn insert(&self, id: &str, until: SystemTime) -> bool {
        let now = (self.now)();
        let mut seen = locked(&self.seen);
        if seen.until.get(id).is_some_and(|end| now < *end) {
            return false;
        }
        if seen.until.len() >= seen.clean {
            seen.until.retain(|_, end| now < *end);
            seen.clean = CLEAN_AT.max(2 * seen.until.len());
        }
        seen.until.insert(id.to_owned(), until);
        true
    }
}

impl Default for MemoryStore {
    fn default() -> Self {
        Self::new(None)
    }
}

impl SeenStore for MemoryStore {
    fn add<'a>(
        &'a self,
        id: &'a str,
        until: SystemTime,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(ready(Ok(self.insert(id, until))))
    }

    fn remove<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<(), StoreError>> {
        locked(&self.seen).until.remove(id);
        Box::pin(ready(Ok(())))
    }
}

pub(crate) fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
