use abc_ecdsa_p384_sha384::{verify, verify_der};

fn hex(input: &str) -> Vec<u8> {
    input
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn verifies_the_same_p384_signature_in_raw_and_der_encodings() {
    // The empty-message case in the signature provider corpus with PyCA DER encoding.
    let public_key = hex(concat!(
        "042d4f1dad5a267821cdbb7bd68bd6faefe8089695c75927db68d24541d96226da3840cb4c3c4375a392abf22a594f1eed163",
        "2d2670a4e6754a5dfe88453d03aa75c8cbb4595768e21e41bb64a708e2918dd35e97946d8bc7c5f670b4dac56c8f3",
    ));
    let r = "343113192fe9aa97ad17824993d73d4ff36587aa13bd474c84f3b1d23d9590a2ed62c56c02a98e204bfcf0b0d0d83b31";
    let s = "0aef6f224103671c68a4390470c6616105ba86b67fed142e037745e11cc179b34d462f5fe2b763a15c7e81f21162110b";
    let raw = hex(&format!("{r}{s}"));
    let mut der = hex(&format!("30640230{r}0230{s}"));

    assert!(verify(&public_key, b"", &raw));
    assert!(verify_der(&public_key, b"", &der));
    assert!(!verify_der(&public_key, b"different message", &der));
    assert!(!verify_der(&public_key, b"", &raw));
    assert!(!verify(&public_key, b"", &der));
    der.push(0);
    assert!(!verify_der(&public_key, b"", &der));
}
