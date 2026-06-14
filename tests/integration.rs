use csql::{Error, Store};

#[test]
fn round_trip() {
    let mut store = Store::create("hunter2").unwrap();
    store.set("github_token", b"ghp_secret");

    assert_eq!(store.get("github_token"), Some(&b"ghp_secret"[..]));
    assert_eq!(store.get("missing"), None);
    assert!(store.exists("github_token"));
    assert!(!store.exists("missing"));
}

#[test]
fn delete_and_keys() {
    let mut store = Store::create("pw").unwrap();
    store.set("a", b"1");
    store.set("b", b"2");

    assert!(store.delete("a"));
    assert!(!store.delete("a"));
    assert!(!store.exists("a"));

    let keys: Vec<&str> = store.keys().collect();
    assert_eq!(keys, vec!["b"]);
}

#[test]
fn wrong_password_fails() {
    let mut store = Store::create("correct").unwrap();
    store.set("k", b"v");
    let bytes = store.to_bytes().unwrap();

    assert!(matches!(Store::open(&bytes, "wrong"), Err(Error::Crypto)));

    let reopened = Store::open(&bytes, "correct").unwrap();
    assert_eq!(reopened.get("k"), Some(&b"v"[..]));
}

#[test]
fn wrong_password_fails_on_empty_store() {
    // No verifier token needed: decrypting the (empty) blob still authenticates.
    let store = Store::create("correct").unwrap();
    let bytes = store.to_bytes().unwrap();
    assert!(matches!(Store::open(&bytes, "wrong"), Err(Error::Crypto)));
}

#[test]
fn tamper_detected() {
    let mut store = Store::create("pw").unwrap();
    store.set("k", b"value");
    let mut bytes = store.to_bytes().unwrap();

    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;

    match Store::open(&bytes, "pw") {
        Ok(_) => panic!("tampered blob should not open"),
        Err(Error::Crypto) | Err(Error::Serde(_)) => {}
        Err(other) => panic!("unexpected error: {other}"),
    }
}

#[test]
fn key_names_not_in_plaintext() {
    let mut store = Store::create("pw").unwrap();
    store.set("github_token", b"ghp_secret");
    let bytes = store.to_bytes().unwrap();

    // Neither key names nor values appear in the serialized blob.
    assert!(!contains(&bytes, b"github_token"));
    assert!(!contains(&bytes, b"ghp_secret"));
}

#[test]
fn persistence_file_round_trip() {
    let path = std::env::temp_dir().join(format!("csql_test_{}.bin", std::process::id()));

    let mut store = Store::create("filepw").unwrap();
    store.set("api_key", b"abc123");
    store.save(&path).unwrap();

    let reloaded = Store::open_file(&path, "filepw").unwrap();
    assert_eq!(reloaded.get("api_key"), Some(&b"abc123"[..]));

    std::fs::remove_file(&path).unwrap();
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}
