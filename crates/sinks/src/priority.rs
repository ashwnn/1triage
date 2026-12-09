use crate::types::{DeliveryContext, Severity};
use chrono::{DateTime, Utc};
use std::cmp::Ordering;

/// Ordering key suitable for a max-priority outbox queue.
///
/// Ordering is deterministic:
///
/// 1. higher severity rank first;
/// 2. older enqueue time first;
/// 3. lower monotonically assigned sequence first.
///
/// `BinaryHeap<DeliveryPriority>` pops the most urgent delivery first because
/// `BinaryHeap` is a max-heap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliveryPriority {
    /// Normalized severity.
    pub severity: Severity,
    /// Original outbox enqueue time.
    pub enqueued_at: DateTime<Utc>,
    /// Stable tie-breaker assigned by the outbox when the row was inserted.
    pub sequence: u64,
}

impl DeliveryPriority {
    /// Construct a priority key.
    pub fn new(severity: Severity, enqueued_at: DateTime<Utc>, sequence: u64) -> Self {
        Self {
            severity,
            enqueued_at,
            sequence,
        }
    }

    /// Construct a priority key from delivery context and an outbox sequence.
    pub fn from_context(context: &DeliveryContext, sequence: u64) -> Self {
        Self::new(context.severity, context.enqueued_at, sequence)
    }
}

impl Ord for DeliveryPriority {
    fn cmp(&self, other: &Self) -> Ordering {
        self.severity
            .rank()
            .cmp(&other.severity.rank())
            .then_with(|| other.enqueued_at.cmp(&self.enqueued_at))
            .then_with(|| other.sequence.cmp(&self.sequence))
    }
}

impl PartialOrd for DeliveryPriority {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Compare two priorities in outbox order.
///
/// `Ordering::Greater` means `left` should be sent before `right` in a
/// max-priority queue.
pub fn compare_outbox_priority(left: &DeliveryPriority, right: &DeliveryPriority) -> Ordering {
    left.cmp(right)
}

/// A generic item plus its outbox priority.
///
/// Only the priority participates in ordering. The wrapped item is opaque, so
/// the outbox can use delivery row ids, payload references, or full rows as the
/// item type.
#[derive(Debug, Clone)]
pub struct PrioritizedDelivery<T> {
    /// Scheduling key.
    pub priority: DeliveryPriority,
    /// Opaque outbox item.
    pub item: T,
}

impl<T> PrioritizedDelivery<T> {
    /// Attach a priority to an item.
    pub fn new(priority: DeliveryPriority, item: T) -> Self {
        Self { priority, item }
    }

    /// Consume and return the wrapped item.
    pub fn into_item(self) -> T {
        self.item
    }
}

impl<T> PartialEq for PrioritizedDelivery<T> {
    fn eq(&self, other: &Self) -> bool {
        self.priority == other.priority
    }
}

impl<T> Eq for PrioritizedDelivery<T> {}

impl<T> PartialOrd for PrioritizedDelivery<T> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<T> Ord for PrioritizedDelivery<T> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.priority.cmp(&other.priority)
    }
}
