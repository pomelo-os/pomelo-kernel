//! A small TPM 2.0 client.
//!
//! Only what Pomelo needs: start-up, random numbers, PCR read/extend, NV
//! counters (rollback protection) and sealing a small secret to PCR values
//! (so a volume key is released only when the machine boots the expected
//! software).  Commands are built and parsed here; moving the bytes to the
//! TPM is the job of a [`Transport`] (the kernel's TIS driver, or a socket to
//! the `swtpm` emulator in tests).  Authorization uses password sessions
//! (empty passwords) and unbound policy sessions; nothing here is encrypted
//! in transit, so it protects against an offline attacker, not against one
//! who can probe the TPM bus.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::vec::Vec;
use pomelofs::crypto::sha256;

pub mod wire;
use wire::{R, W};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The transport failed.
    Transport,
    /// The TPM answered with this response code.
    Tpm(u32),
    /// The answer was malformed.
    Protocol,
    /// Not enough room / bad argument.
    Invalid,
}

pub type Result<T> = core::result::Result<T, Error>;

pub trait Transport {
    /// Send one command, return the complete response.
    fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>>;
}

// Command codes.
const CC_STARTUP: u32 = 0x144;
const CC_NV_DEFINE_SPACE: u32 = 0x12a;
const CC_CREATE_PRIMARY: u32 = 0x131;
const CC_NV_INCREMENT: u32 = 0x134;
const CC_NV_READ: u32 = 0x14e;
const CC_CREATE: u32 = 0x153;
const CC_LOAD: u32 = 0x157;
const CC_UNSEAL: u32 = 0x15e;
const CC_FLUSH_CONTEXT: u32 = 0x165;
const CC_NV_READ_PUBLIC: u32 = 0x169;
const CC_START_AUTH_SESSION: u32 = 0x176;
const CC_GET_RANDOM: u32 = 0x17b;
const CC_PCR_READ: u32 = 0x17e;
const CC_POLICY_PCR: u32 = 0x17f;
const CC_PCR_EXTEND: u32 = 0x182;
const CC_NV_UNDEFINE_SPACE: u32 = 0x122;

const ST_NO_SESSIONS: u16 = 0x8001;
const ST_SESSIONS: u16 = 0x8002;
const RH_OWNER: u32 = 0x4000_0001;
const RH_NULL: u32 = 0x4000_0007;
const RS_PW: u32 = 0x4000_0009;
const ALG_SHA256: u16 = 0x000b;
const ALG_NULL: u16 = 0x0010;

pub const RC_INITIALIZE: u32 = 0x100;
pub const RC_NV_UNINITIALIZED: u32 = 0x14a;
pub const RC_YIELDED: u32 = 0x908;
pub const RC_NV_RATE: u32 = 0x920;
pub const RC_RETRY: u32 = 0x922;
pub const RC_POLICY_FAIL: u32 = 0x99d; // TPM_RC_POLICY_FAIL (format 1, parameter/session 1 variant)

/// Which PCRs (of the SHA-256 bank) a sealed secret depends on: bit i = PCR i (0..24).
pub type PcrMask = u32;

pub struct Tpm<T: Transport> {
    pub t: T,
}

fn pcr_selection(w: &mut W, mask: PcrMask) {
    w.u32(1);
    w.u16(ALG_SHA256);
    w.u8(3);
    w.bytes(&[mask as u8, (mask >> 8) as u8, (mask >> 16) as u8]);
}

fn pw_auth(w: &mut W) {
    // authorizationSize, then one password session with an empty password.
    w.u32(9);
    w.u32(RS_PW);
    w.u16(0);
    w.u8(1);
    w.u16(0);
}

/// The policy digest of "these PCRs hold these values" (what `PolicyPCR` computes inside the TPM).
pub fn policy_pcr_digest(mask: PcrMask, values: &[[u8; 32]]) -> [u8; 32] {
    let mut sel = W::new();
    pcr_selection(&mut sel, mask);
    let mut all = Vec::new();
    for v in values {
        all.extend_from_slice(v);
    }
    let mut h = sha256::Sha256::new();
    h.update(&[0u8; 32]);
    h.update(&CC_POLICY_PCR.to_be_bytes());
    h.update(&sel.0);
    h.update(&sha256::hash(&all));
    h.finish()
}

impl<T: Transport> Tpm<T> {
    pub fn new(t: T) -> Tpm<T> {
        Tpm { t }
    }

    fn command(&mut self, tag: u16, cc: u32, handles: &[u32], auth: bool, params: &[u8]) -> Result<Vec<u8>> {
        let mut body = W::new();
        for h in handles {
            body.u32(*h);
        }
        if auth {
            pw_auth(&mut body);
        }
        body.bytes(params);
        let mut cmd = W::new();
        cmd.u16(tag);
        cmd.u32(10 + body.0.len() as u32);
        cmd.u32(cc);
        cmd.bytes(&body.0);
        self.transact(&cmd.0).map(|resp| resp[10..].to_vec())
    }

    /// Send a complete command; the TPM may ask for a retry (`TPM_RC_RETRY`,
    /// `TPM_RC_NV_RATE`, `TPM_RC_YIELDED`) while it is busy with NV storage.
    fn transact(&mut self, cmd: &[u8]) -> Result<Vec<u8>> {
        for attempt in 0..50 {
            let resp = self.t.transmit(cmd)?;
            let mut r = R::new(&resp);
            let (_tag, size, rc) = (r.u16()?, r.u32()?, r.u32()?);
            if size as usize != resp.len() {
                return Err(Error::Protocol);
            }
            if matches!(rc, RC_RETRY | RC_NV_RATE | RC_YIELDED) && attempt < 49 {
                continue;
            }
            if rc != 0 {
                return Err(Error::Tpm(rc));
            }
            return Ok(resp);
        }
        Err(Error::Transport)
    }

    /// `TPM2_Startup(CLEAR)`; an already started TPM is fine.
    pub fn startup(&mut self) -> Result<()> {
        let mut p = W::new();
        p.u16(0);
        match self.command(ST_NO_SESSIONS, CC_STARTUP, &[], false, &p.0) {
            Ok(_) | Err(Error::Tpm(RC_INITIALIZE)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub fn random(&mut self, out: &mut [u8]) -> Result<()> {
        let mut filled = 0;
        while filled < out.len() {
            let mut p = W::new();
            p.u16((out.len() - filled).min(32) as u16);
            let body = self.command(ST_NO_SESSIONS, CC_GET_RANDOM, &[], false, &p.0)?;
            let mut r = R::new(&body);
            let got = r.tpm2b()?;
            if got.is_empty() {
                return Err(Error::Protocol);
            }
            let n = got.len().min(out.len() - filled);
            out[filled..filled + n].copy_from_slice(&got[..n]);
            filled += n;
        }
        Ok(())
    }

    /// Current values of the selected SHA-256 PCRs, in ascending PCR order.
    pub fn pcr_read(&mut self, mask: PcrMask) -> Result<Vec<[u8; 32]>> {
        let mut want: Vec<u32> = (0..24).filter(|i| mask >> i & 1 != 0).collect();
        let mut out = Vec::new();
        // The TPM may return fewer values than asked in one reply.
        let mut remaining = mask;
        while remaining != 0 {
            let mut p = W::new();
            pcr_selection(&mut p, remaining);
            let body = self.command(ST_NO_SESSIONS, CC_PCR_READ, &[], false, &p.0)?;
            let mut r = R::new(&body);
            let _counter = r.u32()?;
            let count = r.u32()?;
            let mut returned = 0u32;
            for _ in 0..count {
                let _alg = r.u16()?;
                let n = r.u8()? as usize;
                let sel = r.take(n)?;
                for (i, b) in sel.iter().enumerate() {
                    returned |= (*b as u32) << (8 * i);
                }
            }
            let digests = r.u32()?;
            for _ in 0..digests {
                let d = r.tpm2b()?;
                out.push(d.try_into().map_err(|_| Error::Protocol)?);
            }
            if returned & remaining == 0 {
                return Err(Error::Protocol);
            }
            remaining &= !returned;
        }
        want.sort();
        if out.len() != want.len() {
            return Err(Error::Protocol);
        }
        Ok(out)
    }

    pub fn pcr_extend(&mut self, pcr: u32, data: &[u8]) -> Result<()> {
        let mut p = W::new();
        p.u32(1);
        p.u16(ALG_SHA256);
        p.bytes(&sha256::hash(data));
        self.command(ST_SESSIONS, CC_PCR_EXTEND, &[pcr], true, &p.0).map(|_| ())
    }

    // --- NV counters ---------------------------------------------------------

    fn nv_defined(&mut self, index: u32) -> Result<bool> {
        match self.command(ST_NO_SESSIONS, CC_NV_READ_PUBLIC, &[index], false, &[]) {
            Ok(_) => Ok(true),
            Err(Error::Tpm(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Create the counter if it does not exist (owner authorization, empty password).
    pub fn nv_counter_ensure(&mut self, index: u32) -> Result<()> {
        if self.nv_defined(index)? {
            return Ok(());
        }
        const NV_AUTHWRITE: u32 = 1 << 2;
        const NV_COUNTER: u32 = 1 << 4;
        const NV_AUTHREAD: u32 = 1 << 18;
        // Never count this index's authorizations towards the dictionary-attack lockout:
        // an interrupted boot must not be able to lock the whole TPM.
        const NV_NO_DA: u32 = 1 << 25;
        let mut public = W::new();
        public.u32(index);
        public.u16(ALG_SHA256);
        public.u32(NV_AUTHWRITE | NV_COUNTER | NV_AUTHREAD | NV_NO_DA);
        public.u16(0); // no policy
        public.u16(8); // counters are 8 bytes
        let mut p = W::new();
        p.u16(0); // auth value (empty)
        p.u16(public.0.len() as u16);
        p.bytes(&public.0);
        self.command(ST_SESSIONS, CC_NV_DEFINE_SPACE, &[RH_OWNER], true, &p.0)?;
        Ok(())
    }

    pub fn nv_counter_increment(&mut self, index: u32) -> Result<()> {
        self.command(ST_SESSIONS, CC_NV_INCREMENT, &[index, index], true, &[]).map(|_| ())
    }

    /// The counter's value; a counter never incremented since its creation is incremented once first.
    pub fn nv_counter_read(&mut self, index: u32) -> Result<u64> {
        let mut p = W::new();
        p.u16(8);
        p.u16(0);
        let body = match self.command(ST_SESSIONS, CC_NV_READ, &[index, index], true, &p.0) {
            Ok(b) => b,
            Err(Error::Tpm(RC_NV_UNINITIALIZED)) => {
                self.nv_counter_increment(index)?;
                return self.nv_counter_read(index);
            }
            Err(e) => return Err(e),
        };
        let mut r = R::new(&body);
        let _param_size = r.u32()?;
        let v = r.tpm2b()?;
        Ok(u64::from_be_bytes(v.try_into().map_err(|_| Error::Protocol)?))
    }

    pub fn nv_undefine(&mut self, index: u32) -> Result<()> {
        self.command(ST_SESSIONS, CC_NV_UNDEFINE_SPACE, &[RH_OWNER, index], true, &[]).map(|_| ())
    }

    // --- sealing -------------------------------------------------------------

    fn flush(&mut self, handle: u32) -> Result<()> {
        let mut p = W::new();
        p.u32(handle);
        self.command(ST_NO_SESSIONS, CC_FLUSH_CONTEXT, &[], false, &p.0).map(|_| ())
    }

    /// An ECC P-256 storage key under the owner hierarchy (recreated identically
    /// from the TPM's seed every time).  Returns its handle.
    fn create_srk(&mut self) -> Result<u32> {
        let mut public = W::new();
        public.u16(0x0023); // ECC
        public.u16(ALG_SHA256);
        // fixedTPM | fixedParent | sensitiveDataOrigin | userWithAuth | noDA | restricted | decrypt
        public.u32((1 << 1) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 10) | (1 << 16) | (1 << 17));
        public.u16(0); // authPolicy
        public.u16(0x0006); // AES
        public.u16(128);
        public.u16(0x0043); // CFB
        public.u16(ALG_NULL); // no signing/ECDH scheme
        public.u16(0x0003); // NIST P-256
        public.u16(ALG_NULL); // no KDF
        public.u16(0); // unique.x
        public.u16(0); // unique.y
        let mut p = W::new();
        p.u16(4); // inSensitive: size, userAuth (empty), data (empty)
        p.u16(0);
        p.u16(0);
        p.u16(public.0.len() as u16);
        p.bytes(&public.0);
        p.u16(0); // outsideInfo
        p.u32(0); // creationPCR
        let body = self.command(ST_SESSIONS, CC_CREATE_PRIMARY, &[RH_OWNER], true, &p.0)?;
        R::new(&body).u32()
    }

    /// Seal `secret` (at most 128 bytes) so that it can only be unsealed while the PCRs in
    /// `mask` hold their *current* values.  Returns a blob for [`unseal`](Self::unseal).
    pub fn seal(&mut self, secret: &[u8], mask: PcrMask) -> Result<Vec<u8>> {
        if secret.is_empty() || secret.len() > 128 {
            return Err(Error::Invalid);
        }
        let values = self.pcr_read(mask)?;
        let policy = policy_pcr_digest(mask, &values);
        let srk = self.create_srk()?;
        let r = (|| {
            let mut public = W::new();
            public.u16(0x0008); // keyedhash: a sealed data object
            public.u16(ALG_SHA256);
            public.u32((1 << 1) | (1 << 4) | (1 << 10)); // fixedTPM | fixedParent | noDA; authorized by policy only
            public.u16(32);
            public.bytes(&policy);
            public.u16(ALG_NULL);
            public.u16(0); // unique
            let mut sens = W::new();
            sens.u16(0); // userAuth
            sens.u16(secret.len() as u16);
            sens.bytes(secret);
            let mut p = W::new();
            p.u16(sens.0.len() as u16);
            p.bytes(&sens.0);
            p.u16(public.0.len() as u16);
            p.bytes(&public.0);
            p.u16(0);
            p.u32(0);
            let body = self.command(ST_SESSIONS, CC_CREATE, &[srk], true, &p.0)?;
            let mut r = R::new(&body);
            let _param_size = r.u32()?;
            let private = r.tpm2b()?.to_vec();
            let public = r.tpm2b()?.to_vec();
            let mut blob = W::new();
            blob.u16(mask as u16);
            blob.u8((mask >> 16) as u8);
            blob.u16(private.len() as u16);
            blob.bytes(&private);
            blob.u16(public.len() as u16);
            blob.bytes(&public);
            Ok(blob.0)
        })();
        let _ = self.flush(srk);
        r
    }

    /// Release a secret sealed by [`seal`](Self::seal); fails with a TPM policy error if the PCRs changed.
    pub fn unseal(&mut self, blob: &[u8]) -> Result<Vec<u8>> {
        let mut r = R::new(blob);
        let mask = r.u16()? as u32 | (r.u8()? as u32) << 16;
        let private = r.tpm2b()?.to_vec();
        let public = r.tpm2b()?.to_vec();
        let srk = self.create_srk()?;
        let result = (|| {
            let mut p = W::new();
            p.u16(private.len() as u16);
            p.bytes(&private);
            p.u16(public.len() as u16);
            p.bytes(&public);
            let body = self.command(ST_SESSIONS, CC_LOAD, &[srk], true, &p.0)?;
            let object = R::new(&body).u32()?;
            let r = self.unseal_loaded(object, mask);
            let _ = self.flush(object);
            r
        })();
        let _ = self.flush(srk);
        result
    }

    fn unseal_loaded(&mut self, object: u32, mask: PcrMask) -> Result<Vec<u8>> {
        // A policy session that proves the PCR values.
        let mut p = W::new();
        p.u16(16);
        p.bytes(&[0x5a; 16]); // nonceCaller
        p.u16(0); // encryptedSalt
        p.u8(1); // policy session
        p.u16(ALG_NULL); // no parameter encryption
        p.u16(ALG_SHA256);
        let body = self.command(ST_NO_SESSIONS, CC_START_AUTH_SESSION, &[RH_NULL, RH_NULL], false, &p.0)?;
        let session = R::new(&body).u32()?;
        let r = (|| {
            let mut p = W::new();
            p.u16(0); // pcrDigest: use the current values
            pcr_selection(&mut p, mask);
            self.command(ST_NO_SESSIONS, CC_POLICY_PCR, &[session], false, &p.0)?;
            // Unseal, authorized by the policy session.
            let mut cmd = W::new();
            cmd.u16(ST_SESSIONS);
            let mut auth = W::new();
            auth.u32(session);
            auth.u16(0);
            auth.u8(0); // the session ends with the command
            auth.u16(0);
            cmd.u32(10 + 4 + 4 + auth.0.len() as u32);
            cmd.u32(CC_UNSEAL);
            cmd.u32(object);
            cmd.u32(auth.0.len() as u32);
            cmd.bytes(&auth.0);
            let resp = self.transact(&cmd.0)?;
            let mut rd = R::new(&resp[10..]);
            let _param_size = rd.u32()?;
            Ok(rd.tpm2b()?.to_vec())
        })();
        let _ = self.flush(session);
        r
    }
}

/// Defined index of the rollback counter Pomelo uses.
pub const NV_INDEX_ROLLBACK: u32 = 0x0150_0001;
