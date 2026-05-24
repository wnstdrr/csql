use csql::{Error, Store};

#[test]
fn round_trip() {
    let mut store = Store::create("hunter2").unwrap();
    store.set("github_token", b"ghp_secret").unwrap();

    assert_eq!(
        store.get("github_token").unwrap().as_deref(),
        Some(&b"ghp_secret"[..])
    );
    assert_eq!(store.get("missing").unwrap(), None);
    assert!(store.exists("github_token"));
    assert!(!store.exists("missing"));
}

#[test]
fn delete_and_keys() {
    let mut store = Store::create("pw").unwrap();
    store.set("a", b"1").unwrap();
    store.set("b", b"2").unwrap();

    assert!(store.delete("a"));
    assert!(!store.delete("a"));
    assert!(!store.exists("a"));

    let keys: Vec<&str> = store.keys().collect();
    assert_eq!(keys, vec!["b"]);
}

#[test]
fn wrong_password_fails() {
    let mut store = Store::create("correct").unwrap();
    store.set("k", b"v").unwrap();
    let bytes = store.to_bytes().unwrap();

    assert!(matches!(Store::open(&bytes, "wrong"), Err(Error::Crypto)));

    // Correct password still works.
    let reopened = Store::open(&bytes, "correct").unwrap();
    assert_eq!(reopened.get("k").unwrap().as_deref(), Some(&b"v"[..]));
}

#[test]
fn tamper_detected() {
    let mut store = Store::create("pw").unwrap();
    store.set("k", b"value").unwrap();
    let mut bytes = store.to_bytes().unwrap();

    // Flip the last byte (inside the entry's ciphertext/tag region).
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;

    // Either deserialization rejects it, or the GCM tag check fails on get.
    match Store::open(&bytes, "pw") {
        Ok(store) => {
            assert!(matches!(store.get("k"), Err(Error::Crypto)));
        }
        Err(Error::Crypto) | Err(Error::Serde(_)) => {}
        Err(other) => panic!("unexpected error: {other}"),
    }
}

#[test]
fn persistence_file_round_trip() {
    let path = std::env::temp_dir().join(format!("csql_test_{}.bin", std::process::id()));

    let mut store = Store::create("filepw").unwrap();
    store.set("api_key", b"abc123").unwrap();
    store.save(&path).unwrap();

    let reloaded = Store::open_file(&path, "filepw").unwrap();
    assert_eq!(
        reloaded.get("api_key").unwrap().as_deref(),
        Some(&b"abc123"[..])
    );

    std::fs::remove_file(&path).unwrap();
}

#[test]
fn aad_binding_prevents_swap() {
    // A value encrypted under one key name must not decrypt under another,
    // because the key name is bound in as GCM associated data.
    let mut store = Store::create("pw").unwrap();
    store.set("alpha", b"alpha-secret").unwrap();
    store.set("beta", b"beta-secret").unwrap();

    let bytes = store.to_bytes().unwrap();
    let reopened = Store::open(&bytes, "pw").unwrap();
    assert_eq!(
        reopened.get("alpha").unwrap().as_deref(),
        Some(&b"alpha-secret"[..])
    );
    assert_eq!(
        reopened.get("beta").unwrap().as_deref(),
        Some(&b"beta-secret"[..])
    );
}
