// Regenerates `vti-3508-replies.json`. Not built by this repo: copy into a
// scratch crate depending on `vta-signing` from VTI at the commit named in the
// JSON's `generator` (with `serde_json` and `base64`), then
// `cargo run > vti-3508-replies.json`.
//! Proof-set fixtures for the browser wallet, made by `vta-signing` from VTI
//! PR #3508 (2d44f49f5): the same `prepare_proof_set_for(.., "authentication", ..)`
//! / `finish_proof_set` the VTA's `sign_as_authentication_with` signs replies with.
use base64::Engine;
use serde_json::{Value, json};
use vta_signing::di::{self, Cryptosuite, ProofSetMember};
use vta_signing::{Algorithm, Signer, SigningSecret};

const VTA: &str = "did:webvh:QmVtaScidForProofSetFixtures:vta.example.com";
const OTHER: &str = "did:webvh:QmOtherScidForProofSetFixtures:other.example.com";
const CREATED: &str = "2026-12-25T00:00:00Z";

fn multikey(id: &str, controller: &str, key: &vta_signing::PublicKey) -> Value {
    json!({ "id": id, "type": "Multikey", "controller": controller, "publicKeyMultibase": key.to_multibase() })
}

fn akp(id: &str, controller: &str, key: &vta_signing::PublicKey) -> Value {
    json!({ "id": id, "type": "JsonWebKey", "controller": controller, "publicKeyJwk": {
        "kty": "AKP", "alg": key.algorithm().jose_name(),
        "pub": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key.as_bytes()) } })
}

fn reply(n: u32) -> Value {
    json!({
        "id": format!("urn:uuid:00000000-0000-4000-8000-00000000000{n}"),
        "type": "https://trusttasks.org/spec/vta/contexts/secrets/release/2.0#response",
        "threadId": "urn:uuid:11111111-1111-4111-8111-111111111111",
        "issuer": VTA,
        "recipient": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        "issuedAt": "2026-12-25T00:00:00Z",
        "payload": { "released": true, "note": "proof-set fixture" }
    })
}

fn set(doc: &Value, keys: &[(&SigningSecret, String)]) -> Value {
    let members: Vec<_> = keys
        .iter()
        .map(|(k, vm)| ProofSetMember::new(Cryptosuite::for_algorithm(k.algorithm()).unwrap(), vm.clone()))
        .collect();
    let input = di::prepare_proof_set_for(doc, &members, "authentication", CREATED).unwrap();
    let sigs: Vec<Vec<u8>> = input
        .members()
        .iter()
        .zip(keys)
        .map(|(m, (k, _))| k.sign(m.bytes()).unwrap())
        .collect();
    di::finish_proof_set(input, &sigs).unwrap().document
}

fn single(doc: &Value, key: &SigningSecret, vm: &str) -> Value {
    let suite = Cryptosuite::for_algorithm(key.algorithm()).unwrap();
    let input = di::prepare_document(suite, doc, vm, "authentication", CREATED, None, None).unwrap();
    let sig = key.sign(input.bytes()).unwrap();
    let secured = di::finish_document(input, &sig);
    // Every secured document verifies under the Rust verifier too.
    di::verify_document(&secured.document, &key.public_key()).unwrap();
    secured.document
}

fn main() {
    let ed = SigningSecret::ed25519([1; 32]);
    let d44 = SigningSecret::ml_dsa_from_seed(Algorithm::MlDsa44, &[2; 32]).unwrap();
    let d65 = SigningSecret::ml_dsa_from_seed(Algorithm::MlDsa65, &[3; 32]).unwrap();
    let d87 = SigningSecret::ml_dsa_from_seed(Algorithm::MlDsa87, &[4; 32]).unwrap();
    let other_ed = SigningSecret::ed25519([5; 32]);
    let other_65 = SigningSecret::ml_dsa_from_seed(Algorithm::MlDsa65, &[6; 32]).unwrap();
    let vm = |f: &str| format!("{VTA}#{f}");
    let ovm = |f: &str| format!("{OTHER}#{f}");

    // A hybrid VTA: Ed25519 operational key and one ML-DSA key of each set
    // under `authentication`; the ML-DSA-65 key also as an RFC 9964 AKP JWK.
    let hybrid_doc = json!({
        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
        "id": VTA,
        "verificationMethod": [
            multikey(&vm("key-0"), VTA, &ed.public_key()),
            multikey(&vm("key-44"), VTA, &d44.public_key()),
            multikey(&vm("key-65"), VTA, &d65.public_key()),
            multikey(&vm("key-87"), VTA, &d87.public_key()),
            akp(&vm("key-65-jwk"), VTA, &d65.public_key()),
        ],
        "authentication": [vm("key-0"), vm("key-44"), vm("key-65"), vm("key-87"), vm("key-65-jwk")],
        "assertionMethod": [vm("key-0")],
    });
    let classical_doc = json!({
        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
        "id": VTA,
        "verificationMethod": [multikey(&vm("key-0"), VTA, &ed.public_key())],
        "authentication": [vm("key-0")],
        "assertionMethod": [vm("key-0")],
    });
    let other_doc = json!({
        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
        "id": OTHER,
        "verificationMethod": [
            multikey(&ovm("key-0"), OTHER, &other_ed.public_key()),
            multikey(&ovm("key-65"), OTHER, &other_65.public_key()),
        ],
        "authentication": [ovm("key-0"), ovm("key-65")],
    });

    let out = json!({
        "generator": "vta-signing 0.4.0 at VTI 2d44f49f536b060cf9cdc3a56e3fe7767de25906 (PR #3508)",
        "vtaDid": VTA,
        "otherDid": OTHER,
        "didDocuments": { "hybrid": hybrid_doc, "classical": classical_doc, "other": other_doc },
        "replies": {
            "single": single(&reply(1), &ed, &vm("key-0")),
            "ed25519MlDsa65": set(&reply(2), &[(&ed, vm("key-0")), (&d65, vm("key-65"))]),
            "ed25519MlDsa44": set(&reply(3), &[(&ed, vm("key-0")), (&d44, vm("key-44"))]),
            "ed25519MlDsa87": set(&reply(4), &[(&ed, vm("key-0")), (&d87, vm("key-87"))]),
            "ed25519MlDsa65Jwk": set(&reply(5), &[(&ed, vm("key-0")), (&d65, vm("key-65-jwk"))]),
            // The ML-DSA-65 proof another DID makes over reply 2, for a mixed-signer set.
            "otherMlDsa65OverReply2": single(&reply(2), &other_65, &ovm("key-65")),
        },
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
