//! Changes that may have to start again.

/// How one attempt of a change ended: done, or with a grant that changed hands while the attempt waited for its locks,
/// so the change starts again from what is stored now. An attempt takes nothing but locks before it knows, so starting
/// again undoes nothing, and each new start follows a request that got its answer.
pub(crate) enum Attempt<T> {
    Done(T),
    Again,
}
