//! Bounded collection of the output that a finished process left behind.

use std::time::Duration;

use tokio::{
    sync::mpsc::{Receiver, error::TryRecvError},
    time::Instant,
};

/// Reads the last chunks of a process that has exited.
///
/// A background process that it left behind can write faster than the chunks are read, so an empty
/// channel may never be seen. After the window, only the chunks that are already in the channel
/// count: they can come from the process itself.
pub(crate) struct ExitDrain {
    deadline: Instant,
    /// How many chunks are still read. `None` during the window.
    remaining: Option<usize>,
}

/// What [`ExitDrain::next`] found.
pub(crate) enum DrainStep<T> {
    Chunk(T),
    /// Every writer closed the output.
    Closed,
    /// The output is still open, but no more of it is read.
    WindowOver,
}

impl ExitDrain {
    pub(crate) fn new(window: Duration) -> Self {
        Self {
            deadline: Instant::now() + window,
            remaining: None,
        }
    }

    pub(crate) async fn next<T>(&mut self, chunks: &mut Receiver<T>) -> DrainStep<T> {
        if self.remaining.is_none() {
            tokio::select! {
                biased;

                () = tokio::time::sleep_until(self.deadline) => {}
                chunk = chunks.recv() => {
                    return chunk.map_or(DrainStep::Closed, DrainStep::Chunk);
                }
            }
        }

        let remaining = self.remaining.unwrap_or(chunks.len());
        self.remaining = Some(remaining.saturating_sub(1));

        if remaining == 0 {
            return DrainStep::WindowOver;
        }

        match chunks.try_recv() {
            Ok(chunk) => DrainStep::Chunk(chunk),
            Err(TryRecvError::Disconnected) => DrainStep::Closed,
            Err(TryRecvError::Empty) => DrainStep::WindowOver,
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::sync::mpsc;

    use super::*;

    const WINDOW: Duration = Duration::from_millis(50);

    async fn drain_all(chunks: &mut Receiver<u32>) -> (Vec<u32>, bool) {
        let mut drain = ExitDrain::new(WINDOW);
        let mut seen = Vec::new();
        loop {
            match drain.next(chunks).await {
                DrainStep::Chunk(chunk) => seen.push(chunk),
                DrainStep::Closed => return (seen, true),
                DrainStep::WindowOver => return (seen, false),
            }
        }
    }

    #[tokio::test]
    async fn a_writer_that_never_stops_does_not_hold_up_the_drain() {
        let (chunk_tx, mut chunk_rx) = mpsc::channel(256);
        let writer = tokio::spawn(async move { while chunk_tx.send(0).await.is_ok() {} });

        let drained = tokio::time::timeout(Duration::from_secs(10), drain_all(&mut chunk_rx)).await;
        writer.abort();

        let (seen, complete) = drained.expect("the drain must end while the writer still writes");
        assert_ne!(seen, Vec::<u32>::new());
        assert!(!complete);
    }

    #[tokio::test]
    async fn chunks_that_were_already_queued_are_kept_after_the_window() {
        let (chunk_tx, mut chunk_rx) = mpsc::channel(8);
        for chunk in 0..3 {
            chunk_tx.send(chunk).await.expect("room in the channel");
        }

        let mut drain = ExitDrain::new(Duration::ZERO);
        tokio::time::sleep(Duration::from_millis(5)).await;
        let mut seen = Vec::new();
        while let DrainStep::Chunk(chunk) = drain.next(&mut chunk_rx).await {
            seen.push(chunk);
        }
        assert_eq!(seen, [0, 1, 2]);
    }

    #[tokio::test]
    async fn the_drain_reports_a_closed_output_as_complete() {
        let (chunk_tx, mut chunk_rx) = mpsc::channel(8);
        chunk_tx.send(7).await.expect("room in the channel");
        drop(chunk_tx);
        assert_eq!(drain_all(&mut chunk_rx).await, (vec![7], true));
    }
}
