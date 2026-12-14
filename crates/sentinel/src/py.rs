/// Version of the Sentinel control plane, taken from the workspace metadata.
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
