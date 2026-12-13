use crate::{
    HpkeError,
    aead::{Aead, AeadCtxR, AeadCtxS},
    kdf::{DigestArray, Kdf as KdfTrait},
    kem::Kem as KemTrait,
    op_mode::{OpModeR, OpModeS},
};

#[cfg(feature = "getrandom")]
use getrandom::SysRng;
use rand_core::CryptoRng;
#[cfg(feature = "getrandom")]
use rand_core::UnwrapErr;
use zeroize::Zeroize;

/// Secret generated in `derive_enc_ctx` and stored in `AeadCtx`.
/// Implements `Default` and `Zeroize`, and zeroizes on drop.
// Needs to be public because it's re-exported in the danger module
#[doc(hidden)]
pub struct ExporterSecret<K: KdfTrait>(pub DigestArray<K>);

// The exporter secret is the output of a LabeledExpand. Its size is Nh.
pub(crate) type ExporterSecretSize<K> = <K as KdfTrait>::Nh;

// We use this to get an empty buffer we can read secret bytes into
impl<K: KdfTrait> Default for ExporterSecret<K> {
    fn default() -> ExporterSecret<K> {
        ExporterSecret(DigestArray::<K>::default())
    }
}

#[cfg(test)]
impl<K: KdfTrait> Clone for ExporterSecret<K> {
    fn clone(&self) -> ExporterSecret<K> {
        ExporterSecret(self.0.clone())
    }
}

impl<K: KdfTrait> Zeroize for ExporterSecret<K> {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

// Zero exporter secrets on drop
impl<K: KdfTrait> Drop for ExporterSecret<K> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

// RFC 9180 §5.1
// def KeySchedule<ROLE>(mode, shared_secret, info, psk, psk_id):
//   VerifyPSKInputs(mode, psk, psk_id)
//
//   psk_id_hash = LabeledExtract("", "psk_id_hash", psk_id)
//   info_hash = LabeledExtract("", "info_hash", info)
//   key_schedule_context = concat(mode, psk_id_hash, info_hash)
//
//   secret = LabeledExtract(shared_secret, "secret", psk)
//
//   key = LabeledExpand(secret, "key", key_schedule_context, Nk)
//   base_nonce = LabeledExpand(secret, "base_nonce",
//                              key_schedule_context, Nn)
//   exporter_secret = LabeledExpand(secret, "exp",
//                                   key_schedule_context, Nh)
//
//   return Context<ROLE>(key, base_nonce, 0, exporter_secret)

// RFC 9180 §5.1.4:
// def SetupAuthPSKS(pkR, info, psk, psk_id, skS):
//   shared_secret, enc = AuthEncap(pkR, skS)
//   return enc, KeyScheduleS(mode_auth_psk, shared_secret, info,
//                            psk, psk_id)

/// Initiates an encryption context to the given recipient public key. `info` is a domain separator.
///
/// NOTE: The post-quantum KEMs (`XWing`, `MlKem768P256`, `MlKem1024P384`, `MlKem768`, and
/// `MlKem1024`) do not support authenticated encapsulation, so `mode` MUST be
/// [`Base`](crate::OpModeS::Base) or [`Psk`](crate::OpModeS::Psk).
///
/// Return Value
/// ============
/// On success, returns an encapsulated public key (intended to be sent to the recipient), and an
/// encryption context. If an error happened during key encapsulation, returns
/// `Err(HpkeError::EncapError)`. This is the only possible error.
///
/// Panics
/// ======
/// Panics if `mode` is not [`Base`](crate::OpModeS::Base) or [`Psk`](crate::OpModeS::Psk), or if
/// `info.len() + mode.get_psk_id().len() + 5` ≥ 2¹⁶, or if `getrandom::SysRng` fails to generate
/// random bytes.
#[cfg(feature = "getrandom")]
pub fn setup_sender<A, Kdf, Kem>(
    mode: &OpModeS<Kem>,
    pk_recip: &Kem::PublicKey,
    info: &[u8],
) -> Result<(Kem::EncappedKey, AeadCtxS<A, Kdf, Kem>), HpkeError>
where
    A: Aead,
    Kdf: KdfTrait,
    Kem: KemTrait,
{
    setup_sender_with_rng::<A, Kdf, Kem>(mode, pk_recip, info, &mut UnwrapErr(SysRng))
}

/// Initiates an encryption context to the given recipient public key. `info` is a domain separator.
///
/// NOTE: The post-quantum KEMs (`XWing`, `MlKem768P256`, `MlKem1024P384`, `MlKem768`, and
/// `MlKem1024`) do not support authenticated encapsulation, so `mode` MUST be
/// [`Base`](crate::OpModeS::Base) or [`Psk`](crate::OpModeS::Psk).
///
/// Return Value
/// ============
/// On success, returns an encapsulated public key (intended to be sent to the recipient), and an
/// encryption context. If an error happened during key encapsulation, returns
/// `Err(HpkeError::EncapError)`.
///
/// Panics
/// ======
/// Panics if `mode` is not [`Base`](crate::OpModeS::Base) or [`Psk`](crate::OpModeS::Psk), or if
/// `info.len() + mode.get_psk_id().len() + 5` ≥ 2¹⁶.
pub fn setup_sender_with_rng<A, Kdf, Kem>(
    mode: &OpModeS<Kem>,
    pk_recip: &Kem::PublicKey,
    info: &[u8],
    csprng: &mut impl CryptoRng,
) -> Result<(Kem::EncappedKey, AeadCtxS<A, Kdf, Kem>), HpkeError>
where
    A: Aead,
    Kdf: KdfTrait,
    Kem: KemTrait,
{
    // If the identity key is set, use it
    let sender_id_keypair = mode.get_sender_id_keypair();
    // Do the encapsulation
    let (shared_secret, encapped_key) = Kem::encap_with_rng(pk_recip, sender_id_keypair, csprng)?;
    // Use everything to derive an encryption context
    let enc_ctx = Kdf::combine_secrets(mode, shared_secret, info);

    Ok((encapped_key, enc_ctx.into()))
}

// RFC 9180 §5.1.4
// def SetupAuthPSKR(enc, skR, info, psk, psk_id, pkS):
//   shared_secret = AuthDecap(enc, skR, pkS)
//   return KeyScheduleR(mode_auth_psk, shared_secret, info,
//                       psk, psk_id)

/// Initiates a decryption context given a private key `sk_recip` and an encapsulated key which was
/// encapsulated to `sk_recip`'s corresponding public key.   `info` is a domain separator.
///
/// NOTE: The post-quantum KEMs (`XWing`, `MlKem768P256`, `MlKem1024P384`, `MlKem768`, and
/// `MlKem1024`) do not support authenticated encapsulation, so `mode` MUST be
/// [`Base`](crate::OpModeR::Base) or [`Psk`](crate::OpModeR::Psk).
///
/// Return Value
/// ============
/// On success, returns a decryption context. If an error happened during key decapsulation,
/// returns `Err(HpkeError::DecapError)`. This is the only possible error.
///
/// Panics
/// ======
/// Panics if `mode` is not [`Base`](crate::OpModeR::Base) or [`Psk`](crate::OpModeR::Psk), or if
/// `info.len() + mode.get_psk_id().len() + 5` ≥ 2¹⁶.
pub fn setup_receiver<A, Kdf, Kem>(
    mode: &OpModeR<Kem>,
    sk_recip: &Kem::PrivateKey,
    encapped_key: &Kem::EncappedKey,
    info: &[u8],
) -> Result<AeadCtxR<A, Kdf, Kem>, HpkeError>
where
    A: Aead,
    Kdf: KdfTrait,
    Kem: KemTrait,
{
    // If the identity key is set, use it
    let pk_sender_id: Option<&Kem::PublicKey> = mode.get_pk_sender_id();
    // Do the decapsulation
    let shared_secret = Kem::decap(sk_recip, pk_sender_id, encapped_key)?;

    // Use everything to derive an encryption context
    let enc_ctx = Kdf::combine_secrets(mode, shared_secret, info);
    Ok(enc_ctx.into())
}

#[cfg(test)]
mod test {
    use super::{setup_receiver, setup_sender_with_rng};
    #[cfg(feature = "hkdfsha2")]
    use crate::kdf::HkdfSha256;
    use crate::kem::Kem as KemTrait;
    use crate::test_util::{OpModeKind, aead_ctx_eq, gen_rand_buf, new_op_mode_pair};

    #[cfg(feature = "chacha")]
    use crate::aead::ChaCha20Poly1305;

    /// This tests that `setup_sender` and `setup_receiver` derive the same context. We do this by
    /// testing that `gen_ctx_kem_pair` returns identical encryption contexts
    #[cfg(feature = "chacha")]
    macro_rules! test_setup_correctness {
        ($test_name:ident, $aead_ty:ty, $kdf_ty:ty, $kem_ty:ty, $use_auth:expr) => {
            #[test]
            fn $test_name() {
                type A = $aead_ty;
                type Kdf = $kdf_ty;
                type Kem = $kem_ty;

                let mut csprng = rand::rng();

                let info = b"why would you think in a million years that that would actually work";

                // Generate the receiver's long-term keypair
                let (sk_recip, pk_recip) = Kem::gen_keypair_with_rng(&mut csprng);

                // Build the list of modes to test. PQ KEMs don't support Auth/AuthPsk.
                let op_mode_kinds: &[OpModeKind] = if $use_auth {
                    &[
                        OpModeKind::Base,
                        OpModeKind::Psk,
                        OpModeKind::Auth,
                        OpModeKind::AuthPsk,
                    ]
                } else {
                    &[OpModeKind::Base, OpModeKind::Psk]
                };

                // Try a full setup for the chosen op modes
                for op_mode_kind in op_mode_kinds {
                    // Generate a mutually agreeing op mode pair
                    let (psk, psk_id) = (gen_rand_buf(), gen_rand_buf());
                    let (sender_mode, receiver_mode) =
                        new_op_mode_pair::<Kem>(*op_mode_kind, &psk, &psk_id);

                    // Construct the sender's encryption context, and get an encapped key
                    let (encapped_key, mut aead_ctx1) = setup_sender_with_rng::<A, Kdf, Kem>(
                        &sender_mode,
                        &pk_recip,
                        &info[..],
                        &mut csprng,
                    )
                    .unwrap();

                    // Use the encapped key to derive the receiver's encryption context
                    let mut aead_ctx2 = setup_receiver::<A, Kdf, Kem>(
                        &receiver_mode,
                        &sk_recip,
                        &encapped_key,
                        &info[..],
                    )
                    .unwrap();

                    // Ensure that the two derived contexts are equivalent
                    assert!(aead_ctx_eq(&mut aead_ctx1, &mut aead_ctx2));
                }
            }
        };
    }

    /// Tests that using different input data gives you different encryption contexts
    #[cfg(feature = "chacha")]
    macro_rules! test_setup_soundness {
        ($test_name:ident, $aead:ty, $kdf:ty, $kem:ty, $use_auth:expr) => {
            #[test]
            fn $test_name() {
                type A = $aead;
                type Kdf = $kdf;
                type Kem = $kem;

                let mut csprng = rand::rng();

                let info = b"why would you think in a million years that that would actually work";

                // Generate the receiver's long-term keypair
                let (sk_recip, pk_recip) = Kem::gen_keypair_with_rng(&mut csprng);

                // Generate a mutually agreeing op mode pair
                let (psk, psk_id) = (gen_rand_buf(), gen_rand_buf());
                let (sender_mode, receiver_mode) =
                    new_op_mode_pair::<Kem>(OpModeKind::Base, &psk, &psk_id);

                // Construct the sender's encryption context normally
                let (encapped_key, sender_ctx) = setup_sender_with_rng::<A, Kdf, Kem>(
                    &sender_mode,
                    &pk_recip,
                    &info[..],
                    &mut csprng,
                )
                .unwrap();

                // Now make a receiver with the wrong info string and ensure it doesn't match the
                // sender
                let bad_info = b"something else";
                let mut receiver_ctx = setup_receiver::<_, _, Kem>(
                    &receiver_mode,
                    &sk_recip,
                    &encapped_key,
                    &bad_info[..],
                )
                .unwrap();
                assert!(!aead_ctx_eq(&mut sender_ctx.clone(), &mut receiver_ctx));

                // Now make a receiver with the wrong secret key and ensure it doesn't match the
                // sender
                let (bad_sk, _) = Kem::gen_keypair_with_rng(&mut csprng);
                let mut aead_ctx2 =
                    setup_receiver::<_, _, Kem>(&receiver_mode, &bad_sk, &encapped_key, &info[..])
                        .unwrap();
                assert!(!aead_ctx_eq(&mut sender_ctx.clone(), &mut aead_ctx2));

                // Now make a receiver with the wrong encapped key and ensure it doesn't match the
                // sender. The reason `bad_encapped_key` is bad is because its underlying key is
                // uniformly random, and therefore different from the key that the sender sent.
                let (bad_encapped_key, _) = setup_sender_with_rng::<A, Kdf, Kem>(
                    &sender_mode,
                    &pk_recip,
                    &info[..],
                    &mut csprng,
                )
                .unwrap();
                let mut aead_ctx2 = setup_receiver::<_, _, Kem>(
                    &receiver_mode,
                    &sk_recip,
                    &bad_encapped_key,
                    &info[..],
                )
                .unwrap();
                assert!(!aead_ctx_eq(&mut sender_ctx.clone(), &mut aead_ctx2));

                // Now make sure that this test was a valid test by ensuring that doing everything
                // the right way makes it pass
                let mut aead_ctx2 = setup_receiver::<_, _, Kem>(
                    &receiver_mode,
                    &sk_recip,
                    &encapped_key,
                    &info[..],
                )
                .unwrap();
                assert!(aead_ctx_eq(&mut sender_ctx.clone(), &mut aead_ctx2));
            }
        };
    }

    #[cfg(all(feature = "x25519", feature = "chacha"))]
    mod x25519_tests {
        use super::*;
        use crate::kem::*;

        test_setup_correctness!(
            test_setup_correctness_x25519,
            ChaCha20Poly1305,
            HkdfSha256,
            X25519HkdfSha256,
            true
        );
        test_setup_soundness!(
            test_setup_soundness_x25519,
            ChaCha20Poly1305,
            HkdfSha256,
            X25519HkdfSha256,
            true
        );
    }

    #[cfg(all(feature = "nistp", feature = "chacha"))]
    mod nistp_tests {
        use super::*;
        use crate::{
            kdf::{HkdfSha384, HkdfSha512},
            kem::*,
        };

        test_setup_correctness!(
            test_setup_correctness_p256,
            ChaCha20Poly1305,
            HkdfSha256,
            DhP256HkdfSha256,
            true
        );
        test_setup_soundness!(
            test_setup_soundness_p256,
            ChaCha20Poly1305,
            HkdfSha256,
            DhP256HkdfSha256,
            true
        );

        test_setup_correctness!(
            test_setup_correctness_p384,
            ChaCha20Poly1305,
            HkdfSha384,
            DhP384HkdfSha384,
            true
        );
        test_setup_soundness!(
            test_setup_soundness_p384,
            ChaCha20Poly1305,
            HkdfSha384,
            DhP384HkdfSha384,
            true
        );

        test_setup_correctness!(
            test_setup_correctness_p521,
            ChaCha20Poly1305,
            HkdfSha512,
            DhP521HkdfSha512,
            true
        );
        test_setup_soundness!(
            test_setup_soundness_p521,
            ChaCha20Poly1305,
            HkdfSha512,
            DhP521HkdfSha512,
            true
        );
    }

    #[cfg(all(feature = "mlkem", feature = "chacha"))]
    mod mlkem_tests {
        use super::*;
        use crate::{
            kdf::{KdfShake128, KdfShake256},
            kem::*,
        };

        test_setup_correctness!(
            test_setup_correctness_mlkem768,
            ChaCha20Poly1305,
            KdfShake128,
            MlKem768,
            false
        );
        test_setup_soundness!(
            test_setup_soundness_mlkem768,
            ChaCha20Poly1305,
            KdfShake128,
            MlKem768,
            false
        );

        test_setup_correctness!(
            test_setup_correctness_mlkem1024,
            ChaCha20Poly1305,
            KdfShake256,
            MlKem1024,
            false
        );
        test_setup_soundness!(
            test_setup_soundness_mlkem1024,
            ChaCha20Poly1305,
            KdfShake256,
            MlKem1024,
            false
        );
    }

    #[cfg(all(feature = "mlkem", feature = "nistp", feature = "chacha"))]
    mod mlkem_nistp_tests {
        use super::*;
        use crate::{
            kdf::{KdfShake128, KdfShake256},
            kem::*,
        };

        test_setup_correctness!(
            test_setup_correctness_mlkem768p256,
            ChaCha20Poly1305,
            KdfShake128,
            MlKem768P256,
            false
        );
        test_setup_soundness!(
            test_setup_soundness_mlkem768p256,
            ChaCha20Poly1305,
            KdfShake128,
            MlKem768P256,
            false
        );

        test_setup_correctness!(
            test_setup_correctness_mlkem1024p384,
            ChaCha20Poly1305,
            KdfShake256,
            MlKem1024P384,
            false
        );
        test_setup_soundness!(
            test_setup_soundness_mlkem1024p384,
            ChaCha20Poly1305,
            KdfShake256,
            MlKem1024P384,
            false
        );
    }

    /// RFC 9180 §7.3: the export-only AEAD has `Nk = Nn = 0`. Setup must work with every KDF, and
    /// the sender and receiver must derive the same exporter secret.
    #[cfg(all(feature = "x25519", feature = "shake"))]
    mod export_only_tests {
        use super::*;
        use crate::{
            Deserializable,
            aead::ExportOnlyAead,
            kdf::{Kdf as KdfTrait, KdfShake128, KdfShake256, KdfTurboShake128, KdfTurboShake256},
            kem::X25519HkdfSha256,
            op_mode::{OpModeR, OpModeS},
        };
        use hex_literal::hex;

        type Kem = X25519HkdfSha256;

        macro_rules! test_export_only_setup {
            ($test_name:ident, $kdf_ty:ty) => {
                #[test]
                fn $test_name() {
                    type Kdf = $kdf_ty;

                    let mut csprng = rand::rng();
                    let info = b"export-only setup";
                    let (sk_recip, pk_recip) = Kem::gen_keypair_with_rng(&mut csprng);

                    let (encapped_key, sender_ctx) =
                        setup_sender_with_rng::<ExportOnlyAead, Kdf, Kem>(
                            &OpModeS::Base,
                            &pk_recip,
                            &info[..],
                            &mut csprng,
                        )
                        .unwrap();
                    let receiver_ctx = setup_receiver::<ExportOnlyAead, Kdf, Kem>(
                        &OpModeR::Base,
                        &sk_recip,
                        &encapped_key,
                        &info[..],
                    )
                    .unwrap();

                    // Both sides export the same secret, and it depends on the exporter context
                    let mut sender_secret = [0u8; 64];
                    let mut receiver_secret = [0u8; 64];
                    sender_ctx.export(b"ctx", &mut sender_secret).unwrap();
                    receiver_ctx.export(b"ctx", &mut receiver_secret).unwrap();
                    assert_eq!(sender_secret, receiver_secret);

                    let mut other_secret = [0u8; 64];
                    receiver_ctx
                        .export(b"other ctx", &mut other_secret)
                        .unwrap();
                    assert_ne!(receiver_secret, other_secret);
                }
            };
        }

        test_export_only_setup!(test_export_only_setup_hkdf_sha256, HkdfSha256);
        test_export_only_setup!(test_export_only_setup_shake128, KdfShake128);
        test_export_only_setup!(test_export_only_setup_shake256, KdfShake256);
        test_export_only_setup!(test_export_only_setup_turboshake128, KdfTurboShake128);
        test_export_only_setup!(test_export_only_setup_turboshake256, KdfTurboShake256);

        /// Receives a context that was made by Go 1.27's `crypto/hpke` (base mode, empty info) and
        /// checks the exported secrets against what Go exported
        fn check_go_export<Kdf: KdfTrait>(
            sk_recip: &[u8],
            encapped_key: &[u8],
            export_empty: &[u8],
            export_ctx: &[u8],
        ) {
            let sk_recip = <Kem as KemTrait>::PrivateKey::from_bytes(sk_recip).unwrap();
            let encapped_key = <Kem as KemTrait>::EncappedKey::from_bytes(encapped_key).unwrap();
            let ctx = setup_receiver::<ExportOnlyAead, Kdf, Kem>(
                &OpModeR::Base,
                &sk_recip,
                &encapped_key,
                b"",
            )
            .unwrap();

            let mut secret = [0u8; 32];
            ctx.export(b"", &mut secret).unwrap();
            assert_eq!(secret, export_empty);
            ctx.export(b"ctx", &mut secret).unwrap();
            assert_eq!(secret, export_ctx);
        }

        /// Known-answer test: X25519, SHAKE128, export-only. Values from Go 1.27 `crypto/hpke`
        /// (KEM 0x0020, KDF 0x0010, AEAD 0xFFFF).
        #[test]
        fn test_export_only_kat_shake128() {
            check_go_export::<KdfShake128>(
                &hex!("c8cb58308f35dc131ed4c34f4d8c6431f54b4ad0514f6c9ef5ac26e7b65e866b"),
                &hex!("b7ef75756dbd0698edffb5c68f403719d74704504baa0c09672c3ab34fbd6d43"),
                &hex!("520684edab255e4e5db0754968529f0143e4687b331f2c7c5f227a717d9028c5"),
                &hex!("da14c0b3f665efb078e71544f94784c2b3bf1d319752a82b66c3f84cbec06efc"),
            );
        }

        /// Known-answer test: X25519, SHAKE256, export-only. Values from Go 1.27 `crypto/hpke`
        /// (KEM 0x0020, KDF 0x0011, AEAD 0xFFFF).
        #[test]
        fn test_export_only_kat_shake256() {
            check_go_export::<KdfShake256>(
                &hex!("a0e632d9a49ff38a9e33de3aad7a7adfd8d7a6bfbd2a5722f7943eab4f408960"),
                &hex!("a8c71ecb3ffa47a2dd759b50074da80dd325e64853591693359364c34b028768"),
                &hex!("b368dfa3ee8e8d2e21d11263bcac6e5e4c9fd26731ef96e065457de121acab9d"),
                &hex!("80cb0e582049b862d8fb6ca16a7979e9f50881cd49bb7238cb3b13fad4d6a99e"),
            );
        }
    }

    #[cfg(all(feature = "mlkem", feature = "x25519", feature = "chacha"))]
    mod xwing_tests {
        use super::*;
        use crate::{kdf::KdfTurboShake128, kem::*};

        test_setup_correctness!(
            test_setup_correctness_xwing,
            ChaCha20Poly1305,
            KdfTurboShake128,
            XWing,
            false
        );
        test_setup_soundness!(
            test_setup_soundness_xwing,
            ChaCha20Poly1305,
            KdfTurboShake128,
            XWing,
            false
        );

        test_setup_correctness!(
            test_setup_correctness_xwing_reject_non_contrib,
            ChaCha20Poly1305,
            KdfTurboShake128,
            XWingRejectNonContrib,
            false
        );
        test_setup_soundness!(
            test_setup_soundness_xwing_reject_non_contrib,
            ChaCha20Poly1305,
            KdfTurboShake128,
            XWingRejectNonContrib,
            false
        );
    }
}
