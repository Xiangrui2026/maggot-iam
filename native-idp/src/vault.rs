use super::*;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};

pub struct Vault(LessSafeKey);
impl Vault {
    pub fn new(bytes: &[u8]) -> Result<Self> {
        Ok(Self(LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, bytes).map_err(|_| Error("server_error"))?,
        )))
    }
    pub fn seal(&self, context: &str, bytes: &[u8]) -> Result<Vec<u8>> {
        let mut iv = [0; 12];
        OsRng.fill_bytes(&mut iv);
        let mut data = bytes.to_vec();
        self.0
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(iv),
                Aad::from(context.as_bytes()),
                &mut data,
            )
            .map_err(|_| Error("server_error"))?;
        let mut out = iv.to_vec();
        out.extend(data);
        Ok(out)
    }
    pub fn open(&self, context: &str, bytes: &[u8]) -> Result<Vec<u8>> {
        let (iv, data) = bytes.split_at_checked(12).ok_or(Error("server_error"))?;
        self.0
            .open_in_place(
                Nonce::try_assume_unique_for_key(iv).map_err(|_| Error("server_error"))?,
                Aad::from(context.as_bytes()),
                &mut data.to_vec(),
            )
            .map(|v| v.to_vec())
            .map_err(|_| Error("server_error"))
    }
}
#[test]
fn binds_subject_and_ciphertext() {
    let v = Vault::new(&[7; 32]).unwrap();
    let mut c = v.seal("user1", b"otp").unwrap();
    assert_eq!(v.open("user1", &c).unwrap(), b"otp");
    assert!(v.open("user2", &c).is_err());
    c[12] ^= 1;
    assert!(v.open("user1", &c).is_err());
}
