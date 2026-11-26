//! Offline Registry/1 wire protocol framing, hashing, and strict JSON codec tests.
use membus_agent_registry::{frame, json::parse, sha256_hex};

#[test]
fn frame_shape() {
    assert_eq!(
        frame(2, 7, b"{}"),
        [15, 0, 0, 0, 1, 0, 0, 0, 2, 7, 0, 0, 0, 0, 0, 0, 0, 123, 125]
    );
}

#[test]
fn sha256_hex_known_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn strict_json_codec_rejects_malformed_and_duplicate_keys() {
    for s in [
        "01",
        "[1,]",
        "{\"a\":1,\"a\":2}",
        "\"\\ud800\"",
        "1e",
        "true false",
    ] {
        assert!(parse(s).is_err(), "{s}");
    }
    let a = parse("{\"x\":\"\\ud83d\\ude00\",\"y\":[null,true,1.25]}").unwrap();
    assert_eq!(parse(&a.encode()).unwrap(), a);
}

#[test]
fn tags_preserve_number_spelling() {
    let j = parse("{\"x\":1.00e2,\"nested\":[true,null,\"λ\"]}").unwrap();
    assert!(j.encode().contains("1.00e2"));
}
