//! A hand-driven end of a `sync` exchange (`sync.md#an-exchange`), for
//! tests that stand in for a peer: it lists, asks nothing to be pushed, and
//! pushes nothing.

use std::time::Duration;

use cardinal_encoding::Value;
use cardinal_link::Stream;
use cardinal_sync::exchange::{Opener, Responder, Step, Tuning};
use cardinal_sync::{MemSet, Message};

async fn send(st: &mut Stream, ms: &[Message]) -> bool {
    for m in ms {
        if st
            .send_message(&Value::Record(m.to_record()))
            .await
            .is_err()
        {
            return false;
        }
    }
    true
}

async fn recv(st: &mut Stream, wait: Duration) -> Option<Message> {
    let Ok(Ok(Some(v))) = tokio::time::timeout(wait, st.recv_message_max(1 << 24)).await else {
        return None;
    };
    Message::from_record(v.as_record()?).ok()
}

/// Opens an exchange of `label` on `st` holding `have`, and returns what the
/// other end lists that `have` lacks; empty where it does not answer within
/// `wait` of each message.
pub async fn open(st: &mut Stream, label: [u8; 32], have: MemSet, wait: Duration) -> Vec<[u8; 32]> {
    let (mut o, first) = Opener::new(label, have, None, 256, None);
    let mut lacks = Vec::new();
    if !send(st, &first).await {
        return lacks;
    }
    while let Some(m) = recv(st, wait).await {
        match o.on_message(&m) {
            Ok(Step::Send(ms)) => {
                if !send(st, &ms).await {
                    break;
                }
            }
            Ok(Step::Difference { lack, .. }) => {
                lacks = lack;
                let ms = o.found(Vec::new());
                send(st, &ms).await;
                break;
            }
            Ok(Step::Lacks(ids)) => {
                lacks = ids;
                break;
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    use tokio::io::AsyncWriteExt;
    let _ = st.shutdown().await;
    lacks
}

/// Answers an exchange whose first message is `first`, holding `have`.
pub async fn answer(st: &mut Stream, first: Message, have: MemSet) {
    let label = *first.label();
    let mut r = Responder::new(label, have, Tuning::default());
    let mut m = Some(first);
    while let Some(next) = match m.take() {
        Some(x) => Some(x),
        None => recv(st, Duration::from_secs(20)).await,
    } {
        match r.on_message(&next) {
            Ok(Step::Send(ms)) => {
                send(st, &ms).await;
            }
            Ok(Step::Difference { .. }) => {
                let ms = r.answer(Vec::new(), Vec::new());
                send(st, &ms).await;
                break;
            }
            Ok(Step::Lacks(_)) => break,
            Ok(_) => {}
            Err(_) => break,
        }
    }
    use tokio::io::AsyncWriteExt;
    let _ = st.shutdown().await;
}
