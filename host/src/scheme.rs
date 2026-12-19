//! The schemes the app can hold a key of, and what the host does for them:
//! the salt search and the verification. Both are the C core of this
//! repository (`../core`), the code the device runs.

use std::fmt;

extern "C" {
    fn xsh_sizes(id: u8, out: *mut u32) -> i32;
    fn xsh_search(
        id: u8,
        param: *const u8,
        leaf: u32,
        msg: *const u8,
        r0: *const u8,
        c: *mut u32,
    ) -> i32;
    fn xsh_verify(
        id: u8,
        pk: *const u8,
        msg: *const u8,
        sig: *const u8,
        sig_len: usize,
        leaf: *mut u32,
    ) -> i32;
    fn xsh_vector_signed(digest: *const u8, message: *mut u8);
    fn xsh_base58(input: *const u8, out: *mut u8) -> usize;
}

/// An instantiation of target-sum XMSS, as the app numbers them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    /// `solana-xmss` 0.1.0 over `solana-winternitz` 0.3.0: what the
    /// `vector-xmss` verifier checks. 41-byte key, 1,037-byte signature.
    Blueshift03,
    /// `solana-xmss` 0.2.0 over `solana-winternitz` 0.4.0 (an open pull
    /// request). 50-byte key, 1,437-byte signature.
    Blueshift04,
    /// The draft of `anza-xyz/cryptography` pull request 239.
    AnzaDraft,
}

struct Sizes {
    n: usize,
    param: usize,
    salt: usize,
    signature: usize,
    public_key: usize,
    leaves: u32,
    trials: u32,
}

impl Scheme {
    /// Every scheme the app has.
    pub const ALL: [Scheme; 3] = [Scheme::Blueshift03, Scheme::Blueshift04, Scheme::AnzaDraft];

    /// Its number on the device.
    pub fn id(self) -> u8 {
        match self {
            Scheme::Blueshift03 => 0,
            Scheme::Blueshift04 => 1,
            Scheme::AnzaDraft => 2,
        }
    }

    /// The scheme the device numbers `id`.
    pub fn from_id(id: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|scheme| scheme.id() == id)
    }

    /// Its name on the device's screen.
    pub fn name(self) -> &'static str {
        match self {
            Scheme::Blueshift03 => "Blueshift 0.3",
            Scheme::Blueshift04 => "Blueshift 0.4",
            Scheme::AnzaDraft => "Anza draft",
        }
    }

    fn sizes(self) -> Sizes {
        let mut out = [0u32; 7];
        // SAFETY: `out` holds the seven numbers the call writes.
        let known = unsafe { xsh_sizes(self.id(), out.as_mut_ptr()) };
        assert!(known == 1, "the core does not have {}", self.name());
        Sizes {
            n: out[0] as usize,
            param: out[1] as usize,
            salt: out[2] as usize,
            signature: out[3] as usize,
            public_key: out[4] as usize,
            leaves: out[5],
            trials: out[6],
        }
    }

    /// Length of a tree node: the root is the first that many bytes of a
    /// public key.
    pub fn node_len(self) -> usize {
        self.sizes().n
    }

    /// Length of the public parameter P, the rest of a public key.
    pub fn parameter_len(self) -> usize {
        self.sizes().param
    }

    /// Length of a salt, and of the salt base the device gives.
    pub fn salt_len(self) -> usize {
        self.sizes().salt
    }

    /// Length of a signature: leaf, salt, elements, path.
    pub fn signature_len(self) -> usize {
        self.sizes().signature
    }

    /// Length of a public key: the root, then P.
    pub fn public_key_len(self) -> usize {
        self.sizes().public_key
    }

    /// Leaves of a key: the signatures it can ever make.
    pub fn leaves(self) -> u32 {
        self.sizes().leaves
    }

    /// The bound K of the salt search: the device refuses a counter that is
    /// not below it.
    pub fn search_bound(self) -> u32 {
        self.sizes().trials
    }

    /// The first counter `c` below the bound for which `salt_base + c` is a
    /// salt the scheme accepts for `message` at `leaf`, under the key
    /// `public_key`. `None` if there is none, or if a length is not the
    /// scheme's. No secret is involved.
    pub fn search(
        self,
        public_key: &[u8],
        leaf: u32,
        message: &[u8; 32],
        salt_base: &[u8],
    ) -> Option<u32> {
        let sizes = self.sizes();
        if public_key.len() != sizes.public_key || salt_base.len() != sizes.salt {
            return None;
        }
        let mut c = 0u32;
        // SAFETY: P is `param` bytes after the root, the message 32 bytes,
        // and the salt base `salt` bytes: the lengths the core reads.
        let found = unsafe {
            xsh_search(
                self.id(),
                public_key[sizes.n..].as_ptr(),
                leaf,
                message.as_ptr(),
                salt_base.as_ptr(),
                &mut c,
            )
        };
        (found == 1).then_some(c)
    }

    /// The leaf `signature` is at, if it is a signature of `message` under
    /// `public_key`. Stateless: which leaves are still accepted is for the
    /// caller, or the chain, to say.
    pub fn verify(self, public_key: &[u8], message: &[u8; 32], signature: &[u8]) -> Option<u32> {
        if public_key.len() != self.sizes().public_key {
            return None;
        }
        let mut leaf = 0u32;
        // SAFETY: the key has the scheme's length, and the core checks the
        // signature's length before it reads it.
        let valid = unsafe {
            xsh_verify(
                self.id(),
                public_key.as_ptr(),
                message.as_ptr(),
                signature.as_ptr(),
                signature.len(),
                &mut leaf,
            )
        };
        (valid == 1).then_some(leaf)
    }
}

impl fmt::Display for Scheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// What an XMSS key signs for a Vector digest: SHA-256("vector:" || digest).
pub fn vector_signed(digest: &[u8; 32]) -> [u8; 32] {
    let mut message = [0u8; 32];
    // SAFETY: both are 32 bytes.
    unsafe { xsh_vector_signed(digest.as_ptr(), message.as_mut_ptr()) };
    message
}

/// An address as Solana writes one, and as the device shows it.
pub fn base58(address: &[u8; 32]) -> String {
    let mut out = [0u8; 45];
    // SAFETY: the core writes at most 44 characters and the end.
    let len = unsafe { xsh_base58(address.as_ptr(), out.as_mut_ptr()) };
    String::from_utf8_lossy(&out[..len]).into_owned()
}
