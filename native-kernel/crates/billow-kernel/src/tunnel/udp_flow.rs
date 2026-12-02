//! The index owns a device flow until expiry, reset, remapping or controller close.
//! Its serial distinguishes late replies when an app reuses the same UDP tuple.

use super::{Inner, UdpCommand, UdpFlowKey};
use crate::engine::SessionContext;
use crate::engine::{ConnectionGuard, OpenConnection};
use crate::rules::{RuleMatch, Target};
use crate::smart_udp::UdpFlow;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

pub(super) struct DeviceFlow {
    pub id: u64,
    pub deadline: tokio::time::Instant,
    pub original_host: String,
    pub original_ip: Option<IpAddr>,
    pub smart: Option<SmartBinding>,
}

impl DeviceFlow {
    pub fn end(&self) {
        if let Some(binding) = &self.smart {
            binding.feedback.flow.end();
        }
    }
}

pub(super) struct SmartBinding {
    pub feedback: Feedback,
    _registration: ConnectionGuard,
    close_task: tokio::task::JoinHandle<()>,
}

impl Drop for SmartBinding {
    fn drop(&mut self) {
        self.feedback.flow.cancel();
        self.close_task.abort();
    }
}

#[derive(Clone)]
pub(super) struct Feedback {
    pub flow: UdpFlow,
    upload: Arc<AtomicU64>,
    download: Arc<AtomicU64>,
}

impl Feedback {
    pub fn sent(&self, payload: &[u8]) {
        self.upload
            .fetch_add(payload.len() as u64, Ordering::Relaxed);
        self.flow.sent(payload);
    }

    pub fn received(&self, payload: &[u8], verified: bool) {
        self.download
            .fetch_add(payload.len() as u64, Ordering::Relaxed);
        if verified {
            self.flow.received(payload);
        } else {
            self.flow.received_correlated(payload);
        }
    }
}

impl SmartBinding {
    pub fn register(
        inner: &Inner,
        session: &SessionContext,
        key: UdpFlowKey,
        id: u64,
        target: &Target,
        rule: RuleMatch,
        flow: UdpFlow,
    ) -> Self {
        let upload = Arc::new(AtomicU64::new(0));
        let download = Arc::new(AtomicU64::new(0));
        let close = Arc::new(tokio::sync::Notify::new());
        let candidate = flow.candidate();
        let mut chains = vec![candidate.leaf.clone()];
        chains.extend(candidate.path.iter().rev().cloned());
        let registration = session.connections.register(OpenConnection {
            id: uuid::Uuid::new_v4().to_string(),
            host: target.host.clone(),
            destination_ip: target.ip,
            destination_port: key.1.port(),
            source_ip: key.0.ip(),
            source_port: key.0.port(),
            kind: "Tun",
            network: "udp",
            process_name: target.process_name.clone(),
            process_path: target.process_path.clone(),
            uid: target.uid,
            dscp: target.dscp,
            inbound_name: target.inbound_name().to_owned(),
            inbound_user: None,
            inbound_port: session.listen_port(),
            chains,
            smart_decision: Some(flow.decision()),
            rule: crate::engine::rule_type_name(&rule.rule.matcher),
            rule_payload: crate::engine::rule_payload_text(&rule.rule.matcher),
            start: std::time::SystemTime::now(),
            upload: upload.clone(),
            download: download.clone(),
            close: close.clone(),
        });
        let sender = inner.udp.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let close_task = tokio::spawn(async move {
            close.notified().await;
            if let Some(sender) = sender {
                let _ = sender.send(UdpCommand::Close(key, id)).await;
            }
        });
        Self {
            feedback: Feedback {
                flow,
                upload,
                download,
            },
            _registration: registration,
            close_task,
        }
    }
}
