//! The list of call nodes the registry gives out, and its check.
//!
//! ```text
//! GET {registry}/v1/calls        → SignedList    a few nodes for a client, the least loaded first
//! GET {registry}/v1/calls/all    → SignedList    every node, for a node: who is in the registry
//! ```
//!
//! The form is `registry_proto::call` (Veydan Common), the one copy the
//! registry and the client read too. The envelope and the delegation are
//! the bridges': the root key delegates a list key to the registry, the
//! list key signs the list under `vcall-list/1`, so that a list of bridges
//! is never taken for one of nodes. Versions 1 and 2 are read.
//!
//! A node takes the complete list for the cascade: another node on it
//! holds seats here without the quota (`VCALL_CASCADE=on`), or at all
//! (`VCALL_CASCADE=registry`). The registry's word is believed as far as
//! the root's delegation reaches, as a client believes it for bridges.

pub use registry_proto::call::{
    list_message, sign_list, verify_list, CallList, CallNode, SignedCalls, State, CLASS_VOLUNTEER, KIND, LIST_CONTEXT,
    LIST_VERSION, LIST_VERSION_MIN,
};
pub use veydan_node::list::{Delegation, Error, SignedList};
