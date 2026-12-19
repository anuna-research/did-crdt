//! ML-DSA-87 over the protocol's original bytes with empty context.
pub use provider::*;

#[cfg(target_arch = "wasm32")]
mod provider {
    /// Seed-backed ML-DSA-87 signing key.
    #[derive(Clone)]
    pub struct SigningKey(zeroize::Zeroizing<[u8; 32]>);

    impl SigningKey {
        /// Export the original signing seed.
        pub fn as_seed(&self) -> [u8; 32] {
            *self.0
        }
    }

    /// Raw verification key.
    pub type PublicKey = [u8; 2592];
    /// Detached signature.
    pub type Signature = [u8; 4627];
    /// Import a 32-byte signing seed.
    pub fn from_seed(seed: &[u8; 32]) -> SigningKey {
        SigningKey(zeroize::Zeroizing::new(*seed))
    }
    /// Encode the public key.
    pub fn public(key: &SigningKey) -> PublicKey {
        aws_lc_browser::public87(&key.0).expect("ML-DSA-87 public key")
    }
    /// Sign the original message.
    pub fn sign(key: &SigningKey, message: &[u8]) -> Signature {
        aws_lc_browser::sign87(&key.0, message).expect("ML-DSA-87 signing failed")
    }
    /// Reject invalid signatures.
    pub fn verify(public: &PublicKey, message: &[u8], signature: &[u8]) -> bool {
        aws_lc_browser::verify87(public, message, signature)
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod provider {
    use aws_lc_rs::signature::{
        KeyPair, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_87, ML_DSA_87_SIGNING,
    };

    /// ML-DSA-87 private key.
    pub struct SigningKey(PqdsaKeyPair);
    impl Clone for SigningKey {
        fn clone(&self) -> Self {
            let seed = self.0.seed().expect("seed-backed signing key");
            from_seed(seed.as_ref().try_into().expect("ML-DSA seed length"))
        }
    }
    impl SigningKey {
        /// Export the original signing seed.
        pub fn as_seed(&self) -> [u8; 32] {
            self.0
                .seed()
                .expect("seed-backed signing key")
                .as_ref()
                .try_into()
                .expect("ML-DSA seed length")
        }
    }
    /// Raw verification key.
    pub type PublicKey = [u8; 2592];
    /// Detached ML-DSA-87 signature.
    pub type Signature = [u8; 4627];

    /// Expand a 32-byte private seed.
    pub fn from_seed(seed: &[u8; 32]) -> SigningKey {
        SigningKey(
            PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, seed)
                .expect("ML-DSA-87 seed expansion failed"),
        )
    }
    /// Encode a verification key.
    pub fn public(key: &SigningKey) -> PublicKey {
        key.0
            .public_key()
            .as_ref()
            .try_into()
            .expect("ML-DSA-87 public key length")
    }
    /// Sign the original bytes with an empty context.
    pub fn sign(key: &SigningKey, message: &[u8]) -> Signature {
        let mut out = [0; 4627];
        let len = key
            .0
            .sign(message, &mut out)
            .expect("ML-DSA-87 signing failed");
        assert_eq!(len, out.len());
        out
    }
    /// Verify a detached ML-DSA-87 signature.
    pub fn verify(public: &PublicKey, message: &[u8], signature: &[u8]) -> bool {
        signature.len() == 4627
            && UnparsedPublicKey::new(&ML_DSA_87, public)
                .verify(message, signature)
                .is_ok()
    }
}

impl SigningKey {
    /// Expand a 32-byte ML-DSA-87 seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        from_seed(seed)
    }
    /// Encode the public key for the DID document.
    pub fn public_key(&self) -> PublicKey {
        public(self)
    }
}

impl core::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SigningKey([redacted])")
    }
}
