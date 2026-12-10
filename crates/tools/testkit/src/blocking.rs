//! The blocking port that runs each job immediately.

use pqauth_core::ports::{Blocking, BlockingJob, BoxFuture};

/// A blocking port that runs each job in the thread of the caller.
#[derive(Debug, Clone, Copy, Default)]
pub struct InlineBlocking;

impl Blocking for InlineBlocking {
    fn run(&self, job: BlockingJob) -> BoxFuture<'_, ()> {
        job();
        Box::pin(async {})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::now_or_never;
    use pqauth_core::ports::Blocking;
    use std::sync::{Arc, Mutex};

    #[test]
    fn qa_11_the_inline_blocking_port_runs_the_job_before_its_future_completes() {
        let blocking = InlineBlocking;
        let result = Arc::new(Mutex::new(0_u32));
        let slot = Arc::clone(&result);
        let future = blocking.run(Box::new(move || *slot.lock().unwrap() = 9));
        now_or_never(future).unwrap();
        assert_eq!(*result.lock().unwrap(), 9);
    }
}
