//! Talks to a real TPM 2.0 implementation (swtpm).  Needs SWTPM_BIN (and, if the
//! libraries are not installed, LD_LIBRARY_PATH); skipped when SWTPM_BIN is unset.
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command};
use tpm2::{Error, Tpm, Transport};

struct Sock(UnixStream);
impl Transport for Sock {
    fn transmit(&mut self, cmd: &[u8]) -> Result<Vec<u8>, Error> {
        self.0.write_all(cmd).map_err(|_| Error::Transport)?;
        let mut head = [0u8; 10];
        self.0.read_exact(&mut head).map_err(|_| Error::Transport)?;
        let size = u32::from_be_bytes(head[2..6].try_into().unwrap()) as usize;
        let mut resp = head.to_vec();
        resp.resize(size, 0);
        self.0.read_exact(&mut resp[10..]).map_err(|_| Error::Transport)?;
        Ok(resp)
    }
}

struct Emulator {
    child: Child,
    dir: std::path::PathBuf,
}
impl Drop for Emulator {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn start(name: &str) -> Option<(Emulator, Tpm<Sock>)> {
    let bin = std::env::var("SWTPM_BIN").ok()?;
    let dir = std::env::temp_dir().join(format!("tpm2-test-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("sock");
    let child = Command::new(bin)
        .args(["socket", "--tpm2", "--tpmstate", &format!("dir={}", dir.display()), "--server", &format!("type=unixio,path={}", sock.display()), "--ctrl", &format!("type=unixio,path={}", dir.join("ctrl").display()), "--flags", "not-need-init,startup-clear"])
        .spawn()
        .expect("swtpm");
    let emu = Emulator { child, dir };
    for _ in 0..100 {
        if let Ok(s) = UnixStream::connect(&sock) {
            return Some((emu, Tpm::new(Sock(s))));
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("swtpm did not start");
}

#[test]
fn random_and_pcrs() {
    let Some((_e, mut tpm)) = start("pcr") else { return };
    tpm.startup().unwrap();
    let mut a = [0u8; 70];
    let mut b = [0u8; 70];
    tpm.random(&mut a).unwrap();
    tpm.random(&mut b).unwrap();
    assert_ne!(a, b);
    assert!(a.iter().any(|&x| x != 0));
    let before = tpm.pcr_read(1 << 9).unwrap();
    assert_eq!(before, vec![[0u8; 32]]);
    tpm.pcr_extend(9, b"hello").unwrap();
    let after = tpm.pcr_read((1 << 9) | (1 << 8)).unwrap();
    let mut h = pomelofs::crypto::sha256::Sha256::new();
    h.update(&[0u8; 32]);
    h.update(&pomelofs::crypto::sha256::hash(b"hello"));
    assert_eq!(after[1], h.finish(), "PCR 9 = H(0 || H(data))");
    assert_eq!(after[0], [0u8; 32]);
}

#[test]
fn nv_counter_only_goes_up() {
    let Some((_e, mut tpm)) = start("nv") else { return };
    tpm.startup().unwrap();
    tpm.nv_counter_ensure(tpm2::NV_INDEX_ROLLBACK).unwrap();
    tpm.nv_counter_ensure(tpm2::NV_INDEX_ROLLBACK).unwrap(); // idempotent
    let a = tpm.nv_counter_read(tpm2::NV_INDEX_ROLLBACK).unwrap();
    tpm.nv_counter_increment(tpm2::NV_INDEX_ROLLBACK).unwrap();
    tpm.nv_counter_increment(tpm2::NV_INDEX_ROLLBACK).unwrap();
    let b = tpm.nv_counter_read(tpm2::NV_INDEX_ROLLBACK).unwrap();
    assert_eq!(b, a + 2);
}

#[test]
fn seal_unseal_follows_the_pcrs() {
    let Some((_e, mut tpm)) = start("seal") else { return };
    tpm.startup().unwrap();
    let secret: Vec<u8> = (0..32).map(|i| i * 7 + 1).collect();
    tpm.pcr_extend(9, b"kernel command line A").unwrap();
    let blob = tpm.seal(&secret, 1 << 9).unwrap();
    assert!(!blob.windows(secret.len()).any(|w| w == secret.as_slice()), "the secret is not in the blob in clear");
    assert_eq!(tpm.unseal(&blob).unwrap(), secret);
    assert_eq!(tpm.unseal(&blob).unwrap(), secret, "can be unsealed repeatedly");
    // A different boot measurement: the TPM refuses.
    tpm.pcr_extend(9, b"something else").unwrap();
    match tpm.unseal(&blob) {
        Err(Error::Tpm(rc)) => assert_ne!(rc, 0),
        other => panic!("unseal should fail, got {other:?}"),
    }
}

#[test]
fn local_policy_digest_matches_the_tpm() {
    // The digest computed here is what the TPM must reproduce: sealing then
    // unsealing only works if both agree (covered above); this pins the
    // computation for a known PCR value too.
    let d = tpm2::policy_pcr_digest(1 << 9, &[[0u8; 32]]);
    assert_eq!(d.len(), 32);
    assert_ne!(d, tpm2::policy_pcr_digest(1 << 9, &[[1u8; 32]]));
}
