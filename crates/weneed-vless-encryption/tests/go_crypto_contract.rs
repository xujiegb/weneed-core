// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt::Write as _;

use aws_lc_rs::digest::{SHA256, SHA512, digest};
use weneed_vless_encryption::{
    CryptoRandom, HeaderMasker, MLKEM768_CIPHERTEXT_LEN, RecordCipher, derive_key,
    derive_key_bytes, mask_headers, mlkem768_decapsulate, mlkem768_encapsulate,
    mlkem768_public_key_from_seed, seal_record, x25519_public_key, x25519_shared_key,
};

const MLKEM_PUBLIC_SHA256: &str =
    "20e4492b2ebbea2a4ff0778154e90149a99947dfa75fad14450ea573aee5cf9f";
const MLKEM_CIPHERTEXT_SHA256: &str =
    "da983f19589314022b76265e481137801b27af0662f596e4052d685e8848187e";
const MLKEM_SHARED_SHA256: &str =
    "576778c7e37d8834c8b9330078c458479b8f08d9df1074336ff5bc79e60697d1";
const X25519_PUBLIC_SHA256: &str =
    "43245507d14712c032b5bac48cc4d918ad48e914f23e480bc6300b973395ba93";
const X25519_SHARED_SHA256: &str =
    "ed5aa2a23520e67e6ac5ab9a70a42a994e8f787b7d88cc5fe2aef6dac056e2ec";
const BLAKE3_DERIVED_SHA256: &str =
    "e2acd22ae9a9140b339b6043e8067bea63168c6f35dbd74ccce1c4f6d3d936a0";
const BLAKE3_BINARY_CONTEXT_SHA256: &str =
    "5f81a5d4ad8cd33fa89081defd2d7a27ac386d4091c110286c333c336224b52a";
const AES_GCM_CIPHER_SHA256: &str =
    "8852d5d9345b0f3c1822bb250c2bcccc1daf8ad5e5ef1852716737b0304ca5fb";
const CHACHA_CIPHER_SHA256: &str =
    "a6bc1f30f62a9ef32b6ad9bbf8d12693ffa455ba3e7735c1a8213ebcdb59e40a";
const CTR_HEADERS_SHA256: &str = "1b35d345c635548506972712b3fc49be00c25e729b36d89b0bc0d37f5fa15aff";

struct ExactRandom {
    bytes: [u8; 32],
    used: bool,
}

impl ExactRandom {
    fn new(label: &[u8]) -> Self {
        Self {
            bytes: sha256_array(label),
            used: false,
        }
    }
}

impl CryptoRandom for ExactRandom {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), weneed_vless_encryption::RandomError> {
        assert!(
            !self.used,
            "deterministic source was consumed more than once"
        );
        assert_eq!(output.len(), self.bytes.len());
        output.copy_from_slice(&self.bytes);
        self.used = true;
        Ok(())
    }
}

#[test]
fn go_mlkem768_seed_encapsulation_and_decapsulation_contract() {
    let seed = sha512_array(b"xray-rust-final-v27-phase3-mlkem-seed-v1");
    let public_key = mlkem768_public_key_from_seed(&seed).expect("ML-KEM seed must expand");
    assert_eq!(fingerprint(public_key.as_slice()), MLKEM_PUBLIC_SHA256);

    let mut random = ExactRandom::new(b"xray-rust-final-v27-phase3-mlkem-encapsulation-v1");
    let exchange = mlkem768_encapsulate(&public_key, &mut random)
        .expect("ML-KEM encapsulation must accept the Go key");
    assert!(random.used);
    assert_eq!(exchange.ciphertext.len(), MLKEM768_CIPHERTEXT_LEN);
    assert_eq!(
        fingerprint(exchange.ciphertext.as_slice()),
        MLKEM_CIPHERTEXT_SHA256
    );
    assert_eq!(
        fingerprint(exchange.shared_key.as_slice()),
        MLKEM_SHARED_SHA256
    );

    let decapsulated = mlkem768_decapsulate(&seed, &exchange.ciphertext)
        .expect("ML-KEM ciphertext must decapsulate");
    assert_eq!(fingerprint(decapsulated.as_slice()), MLKEM_SHARED_SHA256);
}

#[test]
fn go_x25519_key_and_agreement_contract() {
    let private_a = sha256_array(b"xray-rust-final-v27-phase3-x25519-a-v1");
    let private_b = sha256_array(b"xray-rust-final-v27-phase3-x25519-b-v1");
    let public_a = x25519_public_key(&private_a).expect("X25519 key A must parse");
    let public_b = x25519_public_key(&private_b).expect("X25519 key B must parse");
    assert_eq!(fingerprint(&public_a), X25519_PUBLIC_SHA256);
    let shared_a = x25519_shared_key(&private_a, &public_b).expect("agreement A must succeed");
    let shared_b = x25519_shared_key(&private_b, &public_a).expect("agreement B must succeed");
    assert_eq!(fingerprint(shared_a.as_slice()), X25519_SHARED_SHA256);
    assert_eq!(fingerprint(shared_b.as_slice()), X25519_SHARED_SHA256);
}

#[test]
fn go_blake3_and_record_aead_contract() {
    let key_material = sha512_array(b"xray-rust-final-v27-phase3-united-key-v1");
    let derived = derive_key("phase3-aead-context-v1", &key_material);
    assert_eq!(fingerprint(derived.as_slice()), BLAKE3_DERIVED_SHA256);
    let binary_derived = derive_key_bytes(&[0, 255, 128, 1, 23, 3, 3, 0, 32], &key_material);
    assert_eq!(
        fingerprint(binary_derived.as_slice()),
        BLAKE3_BINARY_CONTEXT_SHA256
    );

    let mut nonce = [0_u8; 12];
    nonce[11] = 1;
    let aad = [23, 3, 3, 0, 32];
    let plaintext = b"phase3-record-vector";
    let aes = seal_record(RecordCipher::Aes256Gcm, &derived, &nonce, plaintext, &aad)
        .expect("AES-GCM sealing must succeed");
    let chacha = seal_record(
        RecordCipher::ChaCha20Poly1305,
        &derived,
        &nonce,
        plaintext,
        &aad,
    )
    .expect("ChaCha20-Poly1305 sealing must succeed");
    assert_eq!(fingerprint(&aes), AES_GCM_CIPHER_SHA256);
    assert_eq!(fingerprint(&chacha), CHACHA_CIPHER_SHA256);
}

#[test]
fn go_aes_ctr_header_mask_contract() {
    let key_material = sha512_array(b"xray-rust-final-v27-phase3-ctr-key-v1");
    let iv_full = sha256_array(b"xray-rust-final-v27-phase3-ctr-iv-v1");
    let iv: [u8; 16] = iv_full[..16].try_into().expect("fixed IV length");
    let headers = [23, 3, 3, 0, 37, 23, 3, 3, 1, 19];
    let masked_headers = mask_headers(&key_material, &iv, &headers).expect("CTR mask must succeed");
    assert_eq!(fingerprint(&masked_headers), CTR_HEADERS_SHA256);

    let mut first: [u8; 5] = headers[..5].try_into().unwrap();
    let mut second: [u8; 5] = headers[5..].try_into().unwrap();
    let mut header_masker = HeaderMasker::new(&key_material, &iv);
    header_masker.apply(&mut first).unwrap();
    header_masker.apply(&mut second).unwrap();
    assert_eq!(
        [first.as_slice(), second.as_slice()].concat(),
        masked_headers
    );

    let mut unmasker = HeaderMasker::new(&key_material, &iv);
    unmasker.apply(&mut first).unwrap();
    unmasker.apply(&mut second).unwrap();
    assert_eq!([first.as_slice(), second.as_slice()].concat(), headers);
}

fn sha256_array(input: &[u8]) -> [u8; 32] {
    digest(&SHA256, input)
        .as_ref()
        .try_into()
        .expect("SHA-256 has a fixed length")
}

fn sha512_array(input: &[u8]) -> [u8; 64] {
    digest(&SHA512, input)
        .as_ref()
        .try_into()
        .expect("SHA-512 has a fixed length")
}

fn fingerprint(input: &[u8]) -> String {
    let digest = digest(&SHA256, input);
    let mut output = String::with_capacity(64);
    for byte in digest.as_ref() {
        write!(&mut output, "{byte:02x}").expect("writing to String cannot fail");
    }
    output
}
