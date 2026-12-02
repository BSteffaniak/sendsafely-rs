//! Keycode checksum.

use sendsafely_models::PackageCode;
use sha2::Sha256;

use crate::Keycode;

/// PBKDF2 iteration count used by every SendSafely client.
const ITERATIONS: u32 = 1024;

/// Compute the keycode checksum for a package.
///
/// `hex(PBKDF2-HMAC-SHA256(password = keycode, salt = packageCode,
/// iterations = 1024, length = 32))`, lowercase. Sent with finalize,
/// download, and message requests to prove knowledge of the keycode.
#[must_use]
pub fn checksum(keycode: &Keycode, package_code: &PackageCode) -> String {
    let mut out = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(
        keycode.expose().as_bytes(),
        package_code.as_str().as_bytes(),
        ITERATIONS,
        &mut out,
    );
    hex::encode(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vectors() {
        // Cross-checked with Python's hashlib.pbkdf2_hmac('sha256', keycode, packageCode, 1024, 32).
        let c = checksum(
            &Keycode::parse("keycode").unwrap(),
            &PackageCode::new("packagecode"),
        );
        assert_eq!(
            c,
            "c782596f1e179f0ce0096e6a182f2908bbc11ec7d37200e3b167dbbbb7ed62c3"
        );
        let c = checksum(
            &Keycode::parse("Mtj1r_U6JsLsvbhi6xpd6GJCEIjCSdjOfQvlbYTZX5k").unwrap(),
            &PackageCode::new("cB3qQxjzvi7gRr8fWwyJmzVu2kDHBbANAXMZFu3Y"),
        );
        assert_eq!(
            c,
            "d59d1051e741f2d7f14c336a4a1e62817899df77aadb3dd9eafcc4cbdc39929c"
        );
    }
}
