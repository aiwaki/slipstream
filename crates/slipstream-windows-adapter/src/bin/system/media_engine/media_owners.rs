//! One bounded reader per paired desktop session. Take a fresh TCP
//! snapshot for waiters already present, never for a later connection.
use std::{net::SocketAddrV4, sync::Arc};
use tokio::{
    sync::{mpsc, oneshot},
    time::{timeout_at, Duration, Instant},
};

type Tuple = (SocketAddrV4, SocketAddrV4);
const LIMIT: usize = 256;
const WINDOW: Duration = Duration::from_millis(500);

struct Request {
    pair: Tuple,
    deadline: Instant,
    reply: oneshot::Sender<Option<u32>>,
}

impl Request {
    fn pending(&self) -> bool {
        !self.reply.is_closed() && Instant::now() < self.deadline
    }
}

#[derive(Clone)]
pub(crate) struct MediaOwners(mpsc::Sender<Request>);

impl MediaOwners {
    pub(crate) fn start(
        read: impl Fn(&[Tuple]) -> Option<Vec<Option<u32>>> + Send + Sync + 'static,
    ) -> Self {
        let (sender, mut queue) = mpsc::channel::<Request>(LIMIT);
        let read = Arc::new(read);
        tokio::spawn(async move {
            let mut batch = Vec::new();
            while queue.recv_many(&mut batch, LIMIT).await != 0 {
                batch.retain(Request::pending);
                if batch.is_empty() {
                    continue;
                }
                // Await this job even when its callers timed out. A Windows
                // table read cannot be interrupted. Never detach a backlog
                // of blocking jobs ahead of Gateway DNS and ownership.
                let query = Arc::clone(&read);
                let mut requests = std::mem::take(&mut batch);
                let _ = tokio::task::spawn_blocking(move || {
                    requests.retain(Request::pending);
                    if requests.is_empty() {
                        return;
                    }
                    let tuples: Vec<_> = requests.iter().map(|r| r.pair).collect();
                    let Some(results) = query(&tuples) else {
                        return;
                    };
                    if results.len() != requests.len() {
                        return;
                    }
                    for (request, pid) in requests.into_iter().zip(results) {
                        if request.pending() {
                            let _ = request.reply.send(pid);
                        }
                    }
                })
                .await;
            }
        });
        Self(sender)
    }

    pub(crate) async fn lookup(&self, source: SocketAddrV4, peer: SocketAddrV4) -> Option<u32> {
        let deadline = Instant::now() + WINDOW;
        let (reply, result) = oneshot::channel();
        self.0
            .try_send(Request {
                pair: (source, peer),
                deadline,
                reply,
            })
            .ok()?;
        let pid = timeout_at(deadline, result).await.ok()?.ok()??;
        (pid != 0 && Instant::now() < deadline).then_some(pid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        net::Ipv4Addr,
        sync::{
            atomic::{AtomicUsize, Ordering},
            mpsc as sync,
        },
    };

    fn addr(port: u16) -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)
    }

    #[tokio::test]
    async fn media_owners_group_only_current_tuples_without_reusing_results() {
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let table = MediaOwners::start(move |batch| {
            let id = count.fetch_add(1, Ordering::SeqCst);
            Some(
                batch
                    .iter()
                    .map(|(src, peer)| {
                        if *peer != addr(443) {
                            None
                        } else if src.port() == 1 {
                            Some(0)
                        } else {
                            Some(u32::from(src.port()) + id as u32)
                        }
                    })
                    .collect(),
            )
        });
        // All four futures enqueue before this single-thread runtime yields.
        let results = tokio::join!(
            table.lookup(addr(100), addr(443)),
            table.lookup(addr(200), addr(443)),
            table.lookup(addr(1), addr(443)),
            table.lookup(addr(100), addr(444)),
        );
        assert_eq!(results, (Some(100), Some(200), None, None));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(table.lookup(addr(100), addr(443)).await, Some(101));
    }

    #[tokio::test]
    async fn media_owners_stalled_reader_never_reuses_a_snapshot_or_runs_cancelled_work() {
        let (entered, mut started) = mpsc::unbounded_channel();
        let (release, wait) = sync::channel();
        let wait = std::sync::Mutex::new(wait);
        let table = MediaOwners::start(move |batch| {
            let port = batch[0].0.port();
            entered.send((port, batch.len())).unwrap();
            if port == 100 {
                wait.lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap();
            }
            Some(vec![Some(u32::from(port))])
        });
        let query = |port| {
            let reader = table.clone();
            tokio::spawn(async move { reader.lookup(addr(port), addr(443)).await })
        };
        let first = query(100);
        assert_eq!(started.recv().await, Some((100, 1)));
        let cancelled = query(200);
        tokio::task::yield_now().await;
        cancelled.abort();
        assert!(cancelled.await.unwrap_err().is_cancelled());
        assert_eq!(first.await.unwrap(), None);
        // Its caller expired. A second request still cannot start a second
        // read ahead of the blocked one, or inherit its result.
        let later = query(300);
        tokio::task::yield_now().await;
        assert!(started.try_recv().is_err());
        release.send(()).unwrap();
        assert_eq!(later.await.unwrap(), Some(300));
        assert_eq!(started.try_recv(), Ok((300, 1)));
    }

    #[tokio::test]
    async fn media_owners_reject_unreadable_or_incomplete_snapshots() {
        for result in [None, Some(vec![]), Some(vec![Some(1), Some(2)])] {
            let table = MediaOwners::start(move |_| result.clone());
            assert_eq!(table.lookup(addr(100), addr(443)).await, None);
        }
    }
}
