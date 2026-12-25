use super::{GUARD_QUEUE_CAPACITY, RuGuardClient, RuGuardCmd, mpsc};
impl RuGuardClient {
    pub(in crate::shell) fn saturated_for_test() -> (Self, SaturatedGuardHold) {
        let (tx, rx) = mpsc::sync_channel::<RuGuardCmd>(GUARD_QUEUE_CAPACITY);
        for _ in 0..GUARD_QUEUE_CAPACITY {
            let (reply, _r) = mpsc::sync_channel(1);
            let _ = tx.try_send(RuGuardCmd::AuditJson { reply });
        }
        (
            Self {
                tx,
                lifetime: std::sync::Weak::new(),
            },
            SaturatedGuardHold(rx),
        )
    }
}

pub(in crate::shell) struct SaturatedGuardHold(mpsc::Receiver<RuGuardCmd>);

impl SaturatedGuardHold {
    pub(in crate::shell) fn drain_count(&self) -> usize {
        self.0.try_iter().count()
    }
}
