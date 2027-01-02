//! Edge clicks through a queue (Cloudflare Queues), written against a small
//! trait so it runs and is tested natively.
//!
//! The request that serves a redirect sends its click to the queue as one
//! message (JSON text of a [`WireClick`]) and keeps the isolate alive until
//! the queue has it, so a click survives the isolate being evicted a
//! moment later. The queue's consumer, this same Worker, receives the
//! messages in groups and posts each group to the origin's
//! `POST /v1/edge/clicks` as one batch, whose id is
//! [`relink_core::wire::batch_id`] of the group's message ids.
//!
//! The queue delivers at least once: a group whose delivery fails, or whose
//! answer is lost after the origin counted it, comes back. The origin
//! counts each batch id once, so a group sent again is answered 202 with
//! `duplicate` and is not counted twice. [`deliver`] decides, per message,
//! whether to acknowledge it or have the queue deliver it again.

use std::collections::HashSet;
use std::future::Future;

use relink_core::wire::{ClickBatch, MAX_BATCH, WireClick, batch_id};

use crate::logic::EdgeError;

/// One queue message as received: the queue's id for it and its body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Queued {
    pub id: String,
    pub body: Option<String>,
}

/// The body of a click's queue message.
pub fn encode(click: &WireClick) -> String {
    serde_json::to_string(click).expect("a click always serialises")
}

/// What the queue should do with a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Delivered, already delivered, or never deliverable: done with it.
    Ack,
    /// Deliver it again later.
    Retry,
}

/// What happened to one delivery, for the Worker's log.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Clicks the origin queued for counting.
    pub accepted: usize,
    /// Messages in batches the origin had already counted.
    pub duplicates: usize,
    /// Messages dropped because they can never be delivered: a body that is
    /// not a click, or a click the origin refuses on its own.
    pub dropped: usize,
    /// Messages left for the queue to deliver again.
    pub retried: usize,
}

/// The origin's click endpoint.
pub trait ClickSink {
    /// Posts `batch` to `POST /v1/edge/clicks`, returning the status and
    /// the response body (empty if it could not be read).
    fn post(&self, batch: &ClickBatch) -> impl Future<Output = Result<(u16, String), EdgeError>>;
    /// Waits before attempt `attempt` (1 or more) of a batch that failed.
    fn pause(&self, attempt: usize) -> impl Future<Output = ()>;
}

/// Attempts at one batch within a delivery before its messages are handed
/// back to the queue. A batch whose answer was lost after the origin
/// counted it is recognised by its id on the next attempt; handed back,
/// its messages could come back grouped with others, under another id.
pub const ATTEMPTS: usize = 3;

/// How the origin answered one batch.
enum Answer {
    /// Counted now (the clicks it queued) or before.
    Done { accepted: usize, duplicate: bool },
    /// 400: one of its clicks, at least, is refused.
    Refused,
    /// Anything else: unreachable, not configured (401, 404), overloaded
    /// or failing (5xx). Worth trying again later.
    Failed,
}

/// Whether a failed post might succeed if made again at once: the origin
/// could not be reached or answer (the batch may have been counted), or
/// failed on its side. 401, 404 and 413 will not change in a moment.
fn transient(r: &Result<(u16, String), EdgeError>) -> bool {
    match r {
        Err(_) => true,
        Ok((status, _)) => *status >= 500,
    }
}

async fn send<S: ClickSink>(sink: &S, ids: &[&str], clicks: Vec<WireClick>) -> Answer {
    let batch = ClickBatch {
        id: Some(batch_id(ids)),
        clicks,
    };
    let mut sent = sink.post(&batch).await;
    for attempt in 1..ATTEMPTS {
        if !transient(&sent) {
            break;
        }
        sink.pause(attempt).await;
        sent = sink.post(&batch).await;
    }
    match sent {
        Ok((202, body)) => {
            let v: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
            Answer::Done {
                accepted: v["accepted"]
                    .as_u64()
                    .map_or(batch.clicks.len(), |n| n as usize),
                duplicate: v["duplicate"] == true,
            }
        }
        Ok((400, _)) => Answer::Refused,
        Ok(_) | Err(_) => Answer::Failed,
    }
}

/// Delivers one group of queue messages to the origin and returns a verdict
/// for each, in order, with a summary.
///
/// The messages whose bodies are clicks go in one batch (more than
/// [`MAX_BATCH`] in several, which a queue configured as in
/// `wrangler.toml` never delivers). A message whose body is not a click
/// can never be delivered and is acknowledged. If the origin refuses a
/// batch (400, which counts nothing), each of its clicks is sent alone, so
/// one click it will never take (say, one held in the queue for days, past
/// the origin's window) cannot hold back the others: those it refuses
/// alone are acknowledged too. A batch that fails for a reason that may
/// pass is attempted up to [`ATTEMPTS`] times under the same id; whatever
/// still failed is retried by the queue. A message id that appears twice
/// in one group is delivered once.
pub async fn deliver<S: ClickSink>(sink: &S, messages: &[Queued]) -> (Vec<Verdict>, Report) {
    let mut verdicts = vec![Verdict::Ack; messages.len()];
    let mut report = Report::default();
    let mut seen = HashSet::new();
    // (index into messages, click), first occurrence of each id only.
    let mut clicks = Vec::with_capacity(messages.len());
    let mut repeats = Vec::new();
    for (i, m) in messages.iter().enumerate() {
        if !seen.insert(m.id.as_str()) {
            repeats.push(i);
            continue;
        }
        match m.body.as_deref().map(serde_json::from_str::<WireClick>) {
            Some(Ok(click)) => clicks.push((i, click)),
            _ => report.dropped += 1,
        }
    }
    for chunk in clicks.chunks(MAX_BATCH) {
        let ids: Vec<&str> = chunk
            .iter()
            .map(|(i, _)| messages[*i].id.as_str())
            .collect();
        let batch = chunk.iter().map(|(_, c)| c.clone()).collect();
        match send(sink, &ids, batch).await {
            Answer::Done {
                accepted,
                duplicate,
            } => {
                report.accepted += accepted;
                if duplicate {
                    report.duplicates += chunk.len();
                }
            }
            Answer::Failed => {
                for (i, _) in chunk {
                    verdicts[*i] = Verdict::Retry;
                }
                report.retried += chunk.len();
            }
            Answer::Refused if chunk.len() == 1 => report.dropped += 1,
            Answer::Refused => {
                for (i, click) in chunk {
                    match send(sink, &[messages[*i].id.as_str()], vec![click.clone()]).await {
                        Answer::Done {
                            accepted,
                            duplicate,
                        } => {
                            report.accepted += accepted;
                            report.duplicates += usize::from(duplicate);
                        }
                        Answer::Refused => report.dropped += 1,
                        Answer::Failed => {
                            verdicts[*i] = Verdict::Retry;
                            report.retried += 1;
                        }
                    }
                }
            }
        }
    }
    // A repeated id shares the verdict of its first occurrence.
    for i in repeats {
        let first = messages
            .iter()
            .position(|m| m.id == messages[i].id)
            .expect("seen before");
        verdicts[i] = verdicts[first];
    }
    (verdicts, report)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::{HashMap, VecDeque};

    use super::*;

    fn click(link_id: i64) -> WireClick {
        WireClick {
            link_id,
            day: 20_000,
            country: "DE".into(),
            device: "mobile".into(),
            referrer: None,
            fingerprint: "ab".repeat(16),
            arm: None,
        }
    }

    fn msg(id: &str, link_id: i64) -> Queued {
        Queued {
            id: id.into(),
            body: Some(encode(&click(link_id))),
        }
    }

    fn block_on<F: Future>(f: F) -> F::Output {
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        let mut f = std::pin::pin!(f);
        loop {
            if let std::task::Poll::Ready(v) = f.as_mut().poll(&mut cx) {
                return v;
            }
        }
    }

    /// An origin that counts each batch id once, refuses links below 0
    /// (as the real one refuses a link id of 0), and fails the calls it is
    /// told to.
    #[derive(Default)]
    struct FakeOrigin {
        counted: RefCell<HashMap<String, usize>>,
        clicks: RefCell<Vec<i64>>,
        posts: RefCell<Vec<ClickBatch>>,
        /// Answers to give before behaving normally: `Some(status)` or
        /// `None` for an unreachable origin.
        script: RefCell<VecDeque<Option<u16>>>,
        /// Count the batch, then lose the answer.
        lose_answers: RefCell<usize>,
        pauses: RefCell<Vec<usize>>,
    }

    impl ClickSink for FakeOrigin {
        async fn post(&self, batch: &ClickBatch) -> Result<(u16, String), EdgeError> {
            self.posts.borrow_mut().push(batch.clone());
            if let Some(next) = self.script.borrow_mut().pop_front() {
                return next
                    .map(|s| (s, String::new()))
                    .ok_or(EdgeError("unreachable".into()));
            }
            if batch.clicks.iter().any(|c| c.link_id <= 0) {
                return Ok((400, r#"{"error":{"code":"invalid_argument"}}"#.into()));
            }
            let id = batch.id.clone().unwrap();
            let fresh = !self.counted.borrow().contains_key(&id);
            let answer = if fresh {
                self.counted.borrow_mut().insert(id, batch.clicks.len());
                self.clicks
                    .borrow_mut()
                    .extend(batch.clicks.iter().map(|c| c.link_id));
                format!(r#"{{"accepted":{}}}"#, batch.clicks.len())
            } else {
                r#"{"accepted":0,"duplicate":true}"#.into()
            };
            let mut lose = self.lose_answers.borrow_mut();
            if *lose > 0 {
                *lose -= 1;
                return Err(EdgeError("connection reset".into()));
            }
            Ok((202, answer))
        }

        async fn pause(&self, attempt: usize) {
            self.pauses.borrow_mut().push(attempt);
        }
    }

    #[test]
    fn a_group_is_one_batch_named_by_its_messages() {
        let origin = FakeOrigin::default();
        let group = [msg("m2", 1), msg("m1", 2), msg("m3", 3)];
        let (verdicts, report) = block_on(deliver(&origin, &group));
        assert_eq!(verdicts, [Verdict::Ack; 3]);
        assert_eq!(
            report,
            Report {
                accepted: 3,
                ..Report::default()
            }
        );
        let posts = origin.posts.borrow();
        assert_eq!(posts.len(), 1);
        assert_eq!(
            posts[0].id.as_deref(),
            Some(&*batch_id(&["m1", "m2", "m3"]))
        );
        assert_eq!(*origin.clicks.borrow(), [1, 2, 3]);
    }

    #[test]
    fn a_lost_answer_is_recognised_on_the_next_attempt() {
        let origin = FakeOrigin::default();
        *origin.lose_answers.borrow_mut() = 1;
        let group = [msg("a", 1), msg("b", 2)];
        let (verdicts, report) = block_on(deliver(&origin, &group));
        assert_eq!(verdicts, [Verdict::Ack; 2]);
        assert_eq!((report.accepted, report.duplicates), (0, 2));
        assert_eq!(*origin.clicks.borrow(), [1, 2], "counted once");
        assert_eq!(*origin.pauses.borrow(), [1]);
        let posts = origin.posts.borrow();
        assert_eq!(posts.len(), 2);
        assert_eq!(posts[0], posts[1], "the same batch, under the same id");
    }

    #[test]
    fn answers_lost_every_time_are_retried_and_counted_once() {
        let origin = FakeOrigin::default();
        *origin.lose_answers.borrow_mut() = ATTEMPTS;
        let group = [msg("a", 1), msg("b", 2)];
        let (verdicts, report) = block_on(deliver(&origin, &group));
        assert_eq!(verdicts, [Verdict::Retry; 2]);
        assert_eq!(report.retried, 2);
        assert_eq!(origin.posts.borrow().len(), ATTEMPTS);
        assert_eq!(*origin.pauses.borrow(), [1, 2]);
        // The queue delivers the same messages again, in another order.
        let again = [msg("b", 2), msg("a", 1)];
        let (verdicts, report) = block_on(deliver(&origin, &again));
        assert_eq!(verdicts, [Verdict::Ack; 2]);
        assert_eq!((report.accepted, report.duplicates), (0, 2));
        assert_eq!(*origin.clicks.borrow(), [1, 2], "counted once");
    }

    #[test]
    fn passing_failures_are_attempted_again_at_once() {
        for answer in [None, Some(500), Some(503)] {
            let origin = FakeOrigin::default();
            origin.script.borrow_mut().extend([answer; ATTEMPTS - 1]);
            let (verdicts, report) = block_on(deliver(&origin, &[msg("a", 1), msg("b", 2)]));
            assert_eq!(verdicts, [Verdict::Ack; 2], "{answer:?}");
            assert_eq!(report.accepted, 2);
            assert_eq!(origin.posts.borrow().len(), ATTEMPTS);
            assert_eq!(*origin.clicks.borrow(), [1, 2]);
        }
    }

    #[test]
    fn failures_are_retried_by_the_queue() {
        for (answer, posts) in [
            (None, ATTEMPTS),
            (Some(500), ATTEMPTS),
            (Some(503), ATTEMPTS),
            (Some(401), 1),
            (Some(404), 1),
            (Some(413), 1),
        ] {
            let origin = FakeOrigin::default();
            origin.script.borrow_mut().extend([answer; ATTEMPTS]);
            let (verdicts, report) = block_on(deliver(&origin, &[msg("a", 1), msg("b", 2)]));
            assert_eq!(verdicts, [Verdict::Retry; 2], "{answer:?}");
            assert_eq!(report.retried, 2);
            assert_eq!(origin.posts.borrow().len(), posts, "{answer:?}");
            assert!(origin.clicks.borrow().is_empty());
            origin.script.borrow_mut().clear();
            // Next time it goes through.
            let (verdicts, _) = block_on(deliver(&origin, &[msg("a", 1), msg("b", 2)]));
            assert_eq!(verdicts, [Verdict::Ack; 2]);
            assert_eq!(*origin.clicks.borrow(), [1, 2]);
        }
    }

    #[test]
    fn a_refused_click_does_not_hold_back_the_others() {
        let origin = FakeOrigin::default();
        let group = [msg("a", 1), msg("bad", 0), msg("c", 3)];
        let (verdicts, report) = block_on(deliver(&origin, &group));
        assert_eq!(verdicts, [Verdict::Ack; 3]);
        assert_eq!(
            report,
            Report {
                accepted: 2,
                dropped: 1,
                ..Report::default()
            }
        );
        assert_eq!(*origin.clicks.borrow(), [1, 3]);
        // The group, then each click alone, named by its own message.
        let posts = origin.posts.borrow();
        assert_eq!(posts.len(), 4);
        assert_eq!(posts[1].id.as_deref(), Some(&*batch_id(&["a"])));
        assert_eq!(posts[1].clicks, [click(1)]);

        // A click that fails alone, rather than being refused, is retried
        // without the ones that went through.
        let origin = FakeOrigin::default();
        origin
            .script
            .borrow_mut()
            .extend([Some(400), Some(202), Some(404)]);
        let (verdicts, report) = block_on(deliver(&origin, &[msg("a", 1), msg("b", 2)]));
        assert_eq!(verdicts, [Verdict::Ack, Verdict::Retry]);
        assert_eq!((report.accepted, report.retried), (1, 1));

        // A single refused click is dropped after one post.
        let origin = FakeOrigin::default();
        let (verdicts, report) = block_on(deliver(&origin, &[msg("bad", -1)]));
        assert_eq!((verdicts, report.dropped), (vec![Verdict::Ack], 1));
        assert_eq!(origin.posts.borrow().len(), 1);
    }

    #[test]
    fn bodies_that_are_not_clicks_are_dropped() {
        let origin = FakeOrigin::default();
        let group = [
            Queued {
                id: "x".into(),
                body: Some("not json".into()),
            },
            Queued {
                id: "y".into(),
                body: None,
            },
            msg("z", 5),
        ];
        let (verdicts, report) = block_on(deliver(&origin, &group));
        assert_eq!(verdicts, [Verdict::Ack; 3]);
        assert_eq!((report.accepted, report.dropped), (1, 2));
        assert_eq!(
            origin.posts.borrow()[0].id.as_deref(),
            Some(&*batch_id(&["z"]))
        );

        // Nothing to send: no post at all.
        let origin = FakeOrigin::default();
        let (verdicts, _) = block_on(deliver(&origin, &group[..2]));
        assert_eq!(verdicts, [Verdict::Ack; 2]);
        assert!(origin.posts.borrow().is_empty());
    }

    #[test]
    fn a_repeated_message_is_sent_once_and_shares_its_verdict() {
        let origin = FakeOrigin::default();
        origin.script.borrow_mut().push_back(Some(401));
        let group = [msg("a", 1), msg("b", 2), msg("a", 1)];
        let (verdicts, _) = block_on(deliver(&origin, &group));
        assert_eq!(verdicts, [Verdict::Retry; 3]);
        assert_eq!(origin.posts.borrow()[0].clicks.len(), 2);
        let (verdicts, report) = block_on(deliver(&origin, &group));
        assert_eq!(verdicts, [Verdict::Ack; 3]);
        assert_eq!(report.accepted, 2);
        assert_eq!(*origin.clicks.borrow(), [1, 2]);
    }

    #[test]
    fn more_than_a_batch_goes_in_several() {
        let origin = FakeOrigin::default();
        let group: Vec<Queued> = (0..MAX_BATCH + 5)
            .map(|i| msg(&format!("m{i}"), i as i64 + 1))
            .collect();
        let (verdicts, report) = block_on(deliver(&origin, &group));
        assert!(verdicts.iter().all(|v| *v == Verdict::Ack));
        assert_eq!(report.accepted, MAX_BATCH + 5);
        let sizes: Vec<usize> = origin
            .posts
            .borrow()
            .iter()
            .map(|b| b.clicks.len())
            .collect();
        assert_eq!(sizes, [MAX_BATCH, 5]);
    }

    #[test]
    fn an_answer_without_a_count_counts_the_batch() {
        let origin = FakeOrigin::default();
        origin.script.borrow_mut().push_back(Some(202));
        let (_, report) = block_on(deliver(&origin, &[msg("a", 1), msg("b", 2)]));
        assert_eq!(report.accepted, 2);
    }
}
