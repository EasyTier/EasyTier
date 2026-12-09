use crate::utils::TransientDigest;

include!(concat!(env!("OUT_DIR"), "/dns.rs"));
include!(concat!(env!("OUT_DIR"), "/dns.serde.rs"));

impl HeartbeatRequest {
    pub fn update(&mut self, snapshot: DnsSnapshot) {
        self.digest = snapshot.digest().into();
        self.snapshot = Some(snapshot);
    }
}
