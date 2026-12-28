use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn tempdir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "freeharbour-test-{tag}-{}-{nanos}-{n}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_freeharbour"))
        .args(args)
        .env("FREEHARBOUR_HOME", home)
        .env("HOME", home)
        .output()
        .unwrap()
}
fn ok(home: &Path, args: &[&str]) -> String {
    let out = run(home, args);
    assert!(
        out.status.success(),
        "freeharbour {args:?} failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}
fn field<'a>(text: &'a str, key: &str) -> &'a str {
    text.lines()
        .find_map(|l| l.strip_prefix(key).map(|v| v.trim()))
        .unwrap_or_else(|| panic!("no {key} in:\n{text}"))
}

#[test]
fn init_push_search_pull_verify_and_tamper() {
    let root = tempdir("flow");
    let home = root.join("home");
    let model = root.join("tiny-model");
    fs::create_dir_all(model.join("sub")).unwrap();
    fs::write(
        model.join("README.md"),
        "---\nlicense: mit\npipeline_tag: text-generation\ntags:\n  - tiny\n  - test\nlanguage: [en]\n---\n# Tiny\n",
    )
    .unwrap();
    fs::write(model.join("weights.bin"), b"fake-weights-0123456789").unwrap();
    fs::write(model.join("sub/config.json"), br#"{"hidden":4}"#).unwrap();

    // whoami before init fails helpfully
    let out = run(&home, &["whoami"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("freeharbour init"));

    let init = ok(&home, &["init", "--name", "Tester"]);
    let owner = field(&init, "owner_id:").to_string();
    assert_eq!(owner.len(), 16);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(home.join("identity.json")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "identity keyring must be 0600");
    }
    // init again does not rotate the key
    let again = ok(&home, &["init"]);
    assert_eq!(field(&again, "owner_id:"), owner);
    let who = ok(&home, &["whoami"]);
    assert!(who.contains(&owner) && who.contains("Tester"));

    let push = ok(
        &home,
        &["push", model.to_str().unwrap(), "--slug", "tiny-model", "--tag", "demo", "-m", "v1"],
    );
    let repo_id = field(&push, "repo_id:").to_string();
    assert_eq!(repo_id, format!("{owner}/tiny-model"));
    assert_eq!(field(&push, "rev_id:").len(), 64);
    assert!(home.join("registry.json").is_file());
    assert!(fs::read_dir(home.join("blobs")).unwrap().count() >= 3);

    // search: by slug, tag, licence, and a miss
    assert!(ok(&home, &["search", "tiny"]).contains(&repo_id));
    assert!(ok(&home, &["search", "demo"]).contains("tiny-model"));
    assert!(ok(&home, &["search", "mit"]).contains("text-generation"));
    assert!(ok(&home, &["search", "nonexistent-xyz"]).contains("no listings"));
    assert!(ok(&home, &["search"]).contains(&repo_id));

    // pull by slug, byte-identical, then verify
    let pulled = root.join("pulled");
    let pull = ok(&home, &["pull", "tiny-model", "--out", pulled.to_str().unwrap()]);
    assert!(pull.contains("verified"), "{pull}");
    assert_eq!(fs::read(pulled.join("weights.bin")).unwrap(), b"fake-weights-0123456789");
    assert_eq!(fs::read(pulled.join("sub/config.json")).unwrap(), br#"{"hidden":4}"#);
    let verify = ok(&home, &["verify", pulled.to_str().unwrap(), "--repo", &repo_id]);
    assert!(verify.contains("verify OK"), "{verify}");

    // tamper a pulled file -> verify fails loudly
    fs::write(pulled.join("weights.bin"), b"evil-weights-0123456789").unwrap();
    let out = run(&home, &["verify", pulled.to_str().unwrap(), "--repo", &repo_id]);
    assert!(!out.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(combined.contains("FAIL") && combined.contains("MISMATCH"), "{combined}");

    // tamper the stored blob -> pull refuses the corrupt bytes
    let registry: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(home.join("registry.json")).unwrap()).unwrap();
    let sha = registry["listings"][&repo_id]["manifest"]["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"] == "weights.bin")
        .unwrap()["sha256"]
        .as_str()
        .unwrap()
        .to_string();
    fs::write(home.join("blobs").join(&sha), b"corrupted-blob-contents!").unwrap();
    let out2 = root.join("pulled2");
    let out = run(&home, &["pull", &repo_id, "--out", out2.to_str().unwrap()]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("SHA256 MISMATCH"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn import_licence_gate_is_pure_and_refuses_non_permissive() {
    let id = freeharbour_common::Identity::generate();
    let mk = |licence: &str| {
        serde_json::json!({
            "pipeline_tag": "text-generation",
            "cardData": {"license": licence},
            "tags": ["text-generation", format!("license:{licence}")],
            "siblings": [
                {"rfilename": "README.md", "size": 10},
                {"rfilename": "model.safetensors", "size": 123,
                 "lfs": {"oid": "a".repeat(64), "size": 123}}
            ]
        })
    };
    for bad in ["llama3.1", "cc-by-nc-4.0", "openrail", "gated", "unknown", ""] {
        let err = freeharbour_cli::build_import_manifest(&id, "someone/model", &mk(bad), 1)
            .unwrap_err();
        assert!(err.contains("refusing to import"), "{bad}: {err}");
    }
    // missing licence entirely also refuses
    let mut no_lic = mk("mit");
    no_lic.as_object_mut().unwrap().remove("cardData");
    no_lic["tags"] = serde_json::json!([]);
    assert!(freeharbour_cli::build_import_manifest(&id, "someone/model", &no_lic, 1).is_err());

    for good in ["apache-2.0", "mit", "bsd-3-clause", "cc0-1.0"] {
        let m = freeharbour_cli::build_import_manifest(&id, "someone/Tiny-Model", &mk(good), 1)
            .unwrap_or_else(|e| panic!("{good}: {e}"));
        assert_eq!(m.slug, "tiny-model");
        assert_eq!(m.card.licence, good);
        assert_eq!(m.files.len(), 2);
        let weights = m.files.iter().find(|f| f.path == "model.safetensors").unwrap();
        assert_eq!(weights.sha256, "a".repeat(64));
        assert_eq!(
            weights.locators[0].ref_,
            "https://huggingface.co/someone/Tiny-Model/resolve/main/model.safetensors"
        );
        assert_eq!(weights.locators[0].kind, "https");
    }
    assert!(freeharbour_cli::permissive_licence("Apache-2.0"));
    assert!(!freeharbour_cli::permissive_licence("cc-by-4.0"));
}

#[test]
fn frontmatter_parsing() {
    let fm = freeharbour_cli::parse_frontmatter(
        "---\nlicence: apache-2.0\npipeline_tag: image-classification\ntags: [vision, small]\nbase_model: org/base\nlanguage:\n  - en\n  - fr\n---\nbody\n",
    );
    assert_eq!(fm.licence.as_deref(), Some("apache-2.0"));
    assert_eq!(fm.pipeline_tag.as_deref(), Some("image-classification"));
    assert_eq!(fm.tags, vec!["vision", "small"]);
    assert_eq!(fm.base_model.as_deref(), Some("org/base"));
    assert_eq!(fm.language, vec!["en", "fr"]);
    assert_eq!(freeharbour_cli::parse_frontmatter("# no frontmatter\n").licence, None);
}

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn serve_registry_serves_registry_blobs_and_landing() {
    let root = tempdir("serve");
    let home = root.join("home");
    let model = root.join("m");
    fs::create_dir_all(&model).unwrap();
    fs::write(model.join("README.md"), "# M\n").unwrap();
    fs::write(model.join("w.bin"), b"served-bytes").unwrap();
    ok(&home, &["init"]);
    let push = ok(&home, &["push", model.to_str().unwrap(), "--slug", "served"]);
    let repo_id = field(&push, "repo_id:").to_string();

    // grab a free port, then hand it to the server
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let child = Command::new(env!("CARGO_BIN_EXE_freeharbour"))
        .args(["serve-registry", "--port", &port.to_string()])
        .env("FREEHARBOUR_HOME", &home)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let _server = Server(child);

    let get = |path: &str| -> String {
        for _ in 0..50 {
            if let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) {
                write!(s, "GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
                let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let mut body = String::new();
                let _ = s.read_to_string(&mut body);
                // Retry on empty/truncated reads (server may still be starting).
                if body.contains("HTTP/1.1") {
                    if let Some((head, payload)) = body.split_once("\r\n\r\n") {
                        let want: usize = head.lines()
                            .find_map(|l| l.to_lowercase().strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse().ok()))
                            .unwrap_or(0);
                        if payload.len() >= want {
                            return body;
                        }
                    }
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        panic!("server did not answer GET {path}");
    };

    let landing = get("/");
    assert!(landing.contains("200 OK") && landing.contains(&repo_id), "{landing}");
    let registry = get("/registry.json");
    assert!(registry.contains("200 OK") && registry.contains(&repo_id), "{registry}");

    let parsed: serde_json::Value =
        serde_json::from_str(registry.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    let sha = parsed["listings"][&repo_id]["manifest"]["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"] == "w.bin")
        .unwrap()["sha256"]
        .as_str()
        .unwrap()
        .to_string();
    let blob = get(&format!("/blobs/{sha}"));
    assert!(blob.contains("200 OK") && blob.ends_with("served-bytes"), "{blob}");
    assert!(get("/blobs/not-a-sha").contains("400"));
    assert!(get("/nope").contains("404"));

    let _ = fs::remove_dir_all(&root);
}
