//! What a node tells the registry, every few minutes: that it exists, where,
//! what it can do and how full it is. The registry (part of VHub) keeps
//! the nodes of the volunteers for the clients' lists.
//!
//! ```text
//! POST {registry}/v1/calls/register    Registration → Registered
//! ```
//!
//! The form is not spelled here: it is `registry_proto::call` (Veydan
//! Common), the one copy the registry and the client read too. The report
//! is signed by the node's key, the Ed25519 key whose hash is the node's
//! id, with the time it was made, under a context of its own
//! (`vcall-register/1`, `/2`): a signature for a bridge is never one for a
//! node, nor the other way round. A node of today sends form 2; a registry
//! that knows only form 1 refuses it, and the node's log says so.

pub use registry_proto::call::{
    Load, Malformed, Registered, Registration, State, Unsigned, MAX_CAPS, MAX_CAP_LEN, MAX_REGION_LEN, MAX_VERSION_LEN,
    REGISTRATION_VERSION,
};
pub use veydan_node::list::{hex, unhex};

/// The id of the node whose key this is, as hex: SHA-256 of the key's
/// SubjectPublicKeyInfo, as the certificate carrying the key has it.
pub fn id_of_key(public: &[u8; 32]) -> String {
    veydan_node::NodeId::of_ed25519(public).to_string()
}
