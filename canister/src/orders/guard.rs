use std::{cell::RefCell, collections::BTreeSet};

use super::Error;
use crate::model::OrderId;

/// What one call at a time may drive.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Lock {
    Order(OrderId),
    /// A treasury withdrawal, which keeps orders from reserving anchors while it signs.
    Treasury,
}

thread_local! {
    static HELD: RefCell<BTreeSet<Lock>> = RefCell::default();
}

/// Holds a `Lock` until dropped. ic-cdk drops a call's future, and so its guards, when a callback
/// traps; a trap before the first await rolls the whole message back.
#[derive(Debug)]
pub struct Guard(Lock);

impl Guard {
    pub fn acquire(lock: Lock) -> Result<Self, Error> {
        if HELD.with_borrow_mut(|held| held.insert(lock)) {
            Ok(Self(lock))
        } else {
            Err(Error::Busy)
        }
    }

    pub fn is_held(lock: Lock) -> bool {
        HELD.with_borrow(|held| held.contains(&lock))
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        HELD.with_borrow_mut(|held| held.remove(&self.0));
    }
}
