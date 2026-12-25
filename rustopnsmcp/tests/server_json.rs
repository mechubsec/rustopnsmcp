//! `server.json` is what the MCP Registry publishes. The registry refuses an
//! image whose ownership label differs from the manifest's name, and only after
//! the image is already released, so keep the three files in step here.

use serde_json::Value;

const MANIFEST: &str = include_str!("../../server.json");
const DOCKERFILE: &str = include_str!("../../Dockerfile");

#[test]
fn manifest_matches_the_crate_version_and_the_image_label() {
    let manifest: Value = serde_json::from_str(MANIFEST).expect("server.json is JSON");
    let version = env!("CARGO_PKG_VERSION");
    let name = manifest["name"].as_str().expect("name");

    assert_eq!(manifest["version"], version);
    assert_eq!(
        manifest["packages"][0]["identifier"],
        format!("ghcr.io/mechubsec/rustopnsmcp:{version}")
    );
    let label = format!("LABEL io.modelcontextprotocol.server.name=\"{name}\"\n");
    assert!(DOCKERFILE.contains(&label), "Dockerfile lacks {label}");
    let description = manifest["description"].as_str().expect("description");
    assert!(
        (1..=100).contains(&description.chars().count()),
        "the registry limits the description to 100 characters"
    );
}
