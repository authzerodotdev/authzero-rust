use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

pub(crate) const LATEST: f64 = (1_u64 << 40) as f64;
pub(crate) const SECOND: i64 = 1_000;
pub(crate) const MINUTE: i64 = 60 * SECOND;

pub(crate) fn clock_or_system(given: Option<Clock>) -> Clock {
    given.unwrap_or_else(|| Arc::new(SystemTime::now))
}

pub(crate) fn millis(at: SystemTime) -> i64 {
    let since = at.duration_since(UNIX_EPOCH).unwrap_or_default();
    i64::try_from(since.as_millis()).unwrap_or(i64::MAX)
}

pub(crate) fn moment(seconds: i64) -> Option<SystemTime> {
    UNIX_EPOCH.checked_add(Duration::from_secs(u64::try_from(seconds).ok()?))
}
