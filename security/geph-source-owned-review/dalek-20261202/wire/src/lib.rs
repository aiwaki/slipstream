#[cfg(test)]
mod compat {
    mod old {
        use ed2 as ed25519_dalek;
        include!("old/signed.rs");
    }
    mod new {
        use ed3 as ed25519_dalek;
        include!("new/signed.rs");
    }

    mod rpc_old {
        use super::{Deserialize, Serialize};
        use bytes::Bytes;
        use ed2 as ed25519_dalek;
        use x2 as x25519_dalek;
        include!("old/rpc.rs");
    }
    mod rpc_new {
        use super::new as geph5_broker_protocol;
        use super::{Deserialize, Serialize};
        use bytes::Bytes;
        use ed3 as ed25519_dalek;
        use x3 as x25519_dalek;
        include!("new/rpc.rs");
    }
    use serde::{Deserialize, Serialize};
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct Payload {
        serial: u64,
        label: String,
    }

    fn keys() -> (ed2::SigningKey, ed3::SigningKey) {
        // A fixed, test-only seed makes exact wire comparison deterministic.
        let seed = [0x36; 32];
        (
            ed2::SigningKey::from_bytes(&seed),
            ed3::SigningKey::from_bytes(&seed),
        )
    }

    const DOMAIN: &str = "wire-compat/test";
    fn payload() -> Payload {
        Payload {
            serial: 65537,
            label: "клиент".into(),
        }
    }

    #[test]
    fn broker_stdcode_signed_bytes_and_bidirectional_verification() {
        let (v2, v3) = keys();
        let old_signed = old::StdcodeSigned::new(payload(), DOMAIN, &v2);
        let new_signed = new::StdcodeSigned::new(payload(), DOMAIN, &v3);
        let forward = stdcode::serialize(&old_signed).unwrap();
        let backward = stdcode::serialize(&new_signed).unwrap();
        assert_eq!(
            forward, backward,
            "stdcode signature or public key wire change"
        );
        let decoded_new: new::StdcodeSigned<Payload> = stdcode::deserialize(&forward).unwrap();
        let decoded_old: old::StdcodeSigned<Payload> = stdcode::deserialize(&backward).unwrap();
        assert_eq!(
            decoded_new
                .verify(DOMAIN, |pk| pk == &v3.verifying_key())
                .unwrap(),
            payload()
        );
        assert_eq!(
            decoded_old
                .verify(DOMAIN, |pk| pk == &v2.verifying_key())
                .unwrap(),
            payload()
        );
    }

    #[test]
    fn broker_json_signed_bytes_and_bidirectional_verification() {
        let (v2, v3) = keys();
        let old_signed = old::JsonSigned::new(payload(), DOMAIN, &v2);
        let new_signed = new::JsonSigned::new(payload(), DOMAIN, &v3);
        let forward = serde_json::to_vec(&old_signed).unwrap();
        let backward = serde_json::to_vec(&new_signed).unwrap();
        assert_eq!(
            forward, backward,
            "JSON signature or public key wire change"
        );
        let decoded_new: new::JsonSigned<Payload> = serde_json::from_slice(&forward).unwrap();
        let decoded_old: old::JsonSigned<Payload> = serde_json::from_slice(&backward).unwrap();
        assert_eq!(decoded_new.pubkey(), v3.verifying_key());
        assert_eq!(decoded_old.pubkey(), v2.verifying_key());
        assert_eq!(
            decoded_new
                .verify(DOMAIN, |pk| pk == &v3.verifying_key())
                .unwrap(),
            payload()
        );
        assert_eq!(
            decoded_old
                .verify(DOMAIN, |pk| pk == &v2.verifying_key())
                .unwrap(),
            payload()
        );
    }

    #[test]
    fn wrong_domain_and_untrusted_signer_are_rejected_on_both_versions() {
        let (v2, v3) = keys();
        let old_bytes =
            stdcode::serialize(&old::StdcodeSigned::new(payload(), DOMAIN, &v2)).unwrap();
        let new_bytes =
            stdcode::serialize(&new::StdcodeSigned::new(payload(), DOMAIN, &v3)).unwrap();
        let decoded_old: old::StdcodeSigned<Payload> = stdcode::deserialize(&new_bytes).unwrap();
        let decoded_new: new::StdcodeSigned<Payload> = stdcode::deserialize(&old_bytes).unwrap();
        assert!(matches!(
            decoded_old.clone().verify("different", |_| true),
            Err(old::VerifyError::InvalidSignature)
        ));
        assert!(matches!(
            decoded_new.clone().verify("different", |_| true),
            Err(new::VerifyError::InvalidSignature)
        ));
        assert!(matches!(
            decoded_old.verify(DOMAIN, |_| false),
            Err(old::VerifyError::InvalidPublicKey)
        ));
        assert!(matches!(
            decoded_new.verify(DOMAIN, |_| false),
            Err(new::VerifyError::InvalidPublicKey)
        ));
    }

    macro_rules! exit_exchange {
        ($client:ident, $exit:ident, $client_dh:ident, $exit_dh:ident, $signer:expr, $trusted:expr) => {{
            let client = $client::ClientHello {
                credentials: bytes::Bytes::from_static(b"test fixture"),
                crypt_hello: $client::ClientCryptHello::X25519((&$client_dh).into()),
            };
            let hello_wire = stdcode::serialize(&client).unwrap();
            let received_client: $exit::ClientHello = stdcode::deserialize(&hello_wire).unwrap();
            assert_eq!(stdcode::serialize(&received_client).unwrap(), hello_wire);
            let response = $exit::ExitHelloInner::X25519((&$exit_dh).into());
            let transcript = stdcode::serialize(&(&received_client, &response)).unwrap();
            let hello = $exit::ExitHello {
                inner: response,
                signature: $signer.sign(&transcript),
            };
            let response_wire = stdcode::serialize(&hello).unwrap();
            let received_exit: $client::ExitHello = stdcode::deserialize(&response_wire).unwrap();
            assert_eq!(stdcode::serialize(&received_exit).unwrap(), response_wire);
            let expected = stdcode::serialize(&(&client, &received_exit.inner)).unwrap();
            assert_eq!(expected, transcript);
            $trusted
                .verify_strict(&expected, &received_exit.signature)
                .unwrap();
            assert!($trusted
                .verify_strict(b"different hello", &received_exit.signature)
                .is_err());
            let $client::ExitHelloInner::X25519(exit_public) = received_exit.inner else {
                panic!("peer key missing")
            };
            let $exit::ClientCryptHello::X25519(client_public) = received_client.crypt_hello else {
                panic!("peer key missing")
            };
            assert_eq!(
                $client_dh.diffie_hellman(&exit_public).as_bytes(),
                $exit_dh.diffie_hellman(&client_public).as_bytes()
            );
        }};
    }

    #[test]
    fn upgraded_client_accepts_old_exit_hello_with_strict_verification() {
        use ed2::Signer;
        let (old, new) = keys();
        let client = x3::EphemeralSecret::random();
        let exit = x2::EphemeralSecret::random_from_rng(rand_core06::OsRng);
        exit_exchange!(rpc_new, rpc_old, client, exit, old, new.verifying_key());
    }

    #[test]
    fn old_client_accepts_upgraded_exit_hello_with_strict_verification() {
        use ed3::Signer;
        let (old, new) = keys();
        let client = x2::EphemeralSecret::random_from_rng(rand_core06::OsRng);
        let exit = x3::EphemeralSecret::random();
        exit_exchange!(rpc_old, rpc_new, client, exit, new, old.verifying_key());
    }

    #[test]
    fn ed25519_signing_and_verifying_keys_keep_their_saved_encoding() {
        let (old, new) = keys();
        let old_private_wire = serde_json::to_vec(&old).unwrap();
        let new_private_wire = serde_json::to_vec(&new).unwrap();
        assert_eq!(old_private_wire, new_private_wire);
        let old_in_new: ed3::SigningKey = serde_json::from_slice(&old_private_wire).unwrap();
        let new_in_old: ed2::SigningKey = serde_json::from_slice(&new_private_wire).unwrap();
        assert_eq!(old_in_new.to_bytes(), new_in_old.to_bytes());
        assert_eq!(
            stdcode::serialize(&old).unwrap(),
            stdcode::serialize(&new).unwrap()
        );
        assert_eq!(
            serde_json::to_vec(&old.verifying_key()).unwrap(),
            serde_json::to_vec(&new.verifying_key()).unwrap()
        );
        assert_eq!(
            stdcode::serialize(&old.verifying_key()).unwrap(),
            stdcode::serialize(&new.verifying_key()).unwrap()
        );
    }

    #[test]
    fn x25519_ephemeral_handshake_with_json_public_keys() {
        let old_key = x2::EphemeralSecret::random_from_rng(rand_core06::OsRng);
        let new_key = x3::EphemeralSecret::random();
        let old_public = x2::PublicKey::from(&old_key);
        let new_public = x3::PublicKey::from(&new_key);
        let client_wire = serde_json::to_vec(&old_public).unwrap();
        let server_wire = serde_json::to_vec(&new_public).unwrap();
        let old_at_new: x3::PublicKey = serde_json::from_slice(&client_wire).unwrap();
        let new_at_old: x2::PublicKey = serde_json::from_slice(&server_wire).unwrap();
        assert_eq!(serde_json::to_vec(&old_at_new).unwrap(), client_wire);
        assert_eq!(serde_json::to_vec(&new_at_old).unwrap(), server_wire);
        assert_eq!(
            stdcode::serialize(&old_public).unwrap(),
            stdcode::serialize(&old_at_new).unwrap()
        );
        assert_eq!(
            stdcode::serialize(&new_public).unwrap(),
            stdcode::serialize(&new_at_old).unwrap()
        );
        assert_eq!(
            old_key.diffie_hellman(&new_at_old).as_bytes(),
            new_key.diffie_hellman(&old_at_new).as_bytes()
        );
    }
}
