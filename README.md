# CSql (Credential Store Query Language)

An encrypted key value store. Values are encrypted at rest with AES-256-GCM;
the master key is derived from a password via `Argon2id`. Open it, put secrets in,
read them back. The bytes on disk stay encrypted.

> No query language yet as this is the storage core.

# Dependencies

* [aes-gcm](https://crates.io/crates/aes-gcm/0.10.3) value encryption
* [argon2](https://crates.io/crates/argon2/0.5.3) master password encryption
* [rand](https://crates.io/crates/rand/0.10.1) OS random generated nonce values
* [serde](https://crates.io/crates/serde/1.0.228) data serializing and deserializing
* [postcard](https://crates.io/crates/postcard/1.1.3) serializer and deserializer for serde

## Example Usage

```rust
use csql::Store;

fn main() -> csql::Result<()> {
    // Open or create a password-protected store.
    let mut store = Store::create("correct horse battery staple")?;

    // Put a secret in, read it back.
    store.set("github_token", b"ghp_secret")?;
    let token = store.get("github_token")?;
    println!("{:?}", token);

    // Persist it; reload later with the same password.
    store.save("store.csql".as_ref())?;
    let store = Store::open_file("store.csql".as_ref(), "correct horse battery staple")?;
    assert_eq!(store.get("github_token")?.as_deref(), Some(&b"ghp_secret"[..]));

    Ok(())
}
```

### Check if a key exists

```rust
if store.exists("github_token") {
    println!("token is set");
}
```

### List all keys

```rust
for key in store.keys() {
    println!("{key}");
}
```

### Delete a key

```rust
// returns true if the key was present
let removed = store.delete("github_token");
```
