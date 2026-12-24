//! Keeps all requests of one piece of work on one chain source.
//!
//! A transport with several sources may answer each request from another one.
//! That is wrong for a wallet sync, which compares answers with each other.
use std::future::Future;

tokio::task_local! {
    static SOURCE: usize;
}

/// Run `work` with every request it makes on this task bound to `source`.
pub async fn within<F: Future>(source: usize, work: F) -> F::Output {
    SOURCE.scope(source, work).await
}

/// The source this task is bound to, if any.
pub fn current() -> Option<usize> {
    SOURCE.try_with(|source| *source).ok()
}
