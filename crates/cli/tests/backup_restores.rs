//! A data directory unpacked from `wirken backup` verifies its sessions
//! and takes up where the copy was made, without the private key files
//! the archive leaves out.
#![cfg(not(windows))]

mod common;

use std::path::Path;

use common::{ScriptedModel, wirken};

fn run(data: &Path, args: &[&str]) -> String {
    let out = wirken(data)
        .args(args)
        .env("WIRKEN_VAULT_PASSPHRASE", "test")
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{args:?}: {text}");
    text
}

fn ask(data: &Path, answer: &str) {
    let model = ScriptedModel::start(vec![
        serde_json::json!({"role": "assistant", "content": answer}),
    ]);
    std::fs::write(
        data.join("provider.json"),
        serde_json::json!({
            "provider": "ollama", "model": "scripted", "base_url": model.base_url,
        })
        .to_string(),
    )
    .unwrap();
    assert!(run(data, &["ask", "-m", "hi"]).contains(answer));
}

#[test]
fn a_restored_copy_verifies_and_goes_on() {
    let tmp = tempfile::tempdir().unwrap();
    let (data, restored) = (tmp.path().join("data"), tmp.path().join("restored"));
    std::fs::create_dir_all(&data).unwrap();
    ask(&data, "before the copy");
    let secrets: Vec<String> = ["audit/audit-signing.key", "agents/default/identity.key"]
        .iter()
        .filter_map(|key| std::fs::read_to_string(data.join(key)).ok())
        .collect();
    assert!(!secrets.is_empty());

    let file = tmp.path().join("copy.zip");
    let said = run(&data, &["backup", file.to_str().unwrap()]);
    assert!(said.contains("The device key is not in it."), "{said}");
    assert!(said.contains("audit/audit-signing.key"), "{said}");

    let mut zip = zip::ZipArchive::new(std::fs::File::open(&file).unwrap()).unwrap();
    for name in zip.file_names() {
        let name = name.unwrap();
        assert!(!name.starts_with("keychain/"), "{name}");
        assert!(!name.ends_with(".key"), "{name}");
    }
    zip.extract(&restored).unwrap();

    // Rows from before the copy, then rows signed by the new key after
    // them, on one chain.
    let verified = |rows: &str| {
        let text = run(&restored, &["sessions", "verify", "default"]);
        assert!(text.contains(rows), "{text}");
        assert!(text.contains("chain:               OK"), "{text}");
        assert!(text.contains("events_divergent:    0"), "{text}");
    };
    verified("events_total:        8");
    ask(&restored, "after the copy");
    verified("events_total:        13");
}
