use bdk_p521::{Error, PUBLIC_KEY_SIZE, PublicKey, SIGNATURE_SIZE, SecretKey};

// Big-endian encoding of a small number as a 66-byte x coordinate.
fn small_x(n: u16) -> [u8; PUBLIC_KEY_SIZE] {
    let mut x = [0u8; PUBLIC_KEY_SIZE];
    x[PUBLIC_KEY_SIZE - 2..].copy_from_slice(&n.to_be_bytes());
    x
}

#[test]
fn accepts_the_key_of_a_secret_key() {
    let key = SecretKey::from_seed(b"public key validation").public_key();
    assert_eq!(PublicKey::from_slice(&key.to_bytes()), Ok(key));
}

#[test]
fn rejects_wrong_lengths() {
    let key = SecretKey::from_seed(b"public key validation").public_key();
    let bytes = key.to_bytes();
    assert_eq!(
        PublicKey::from_slice(&bytes[1..]),
        Err(Error::InvalidPublicKey)
    );
    let mut long = bytes.to_vec();
    long.push(0);
    assert_eq!(PublicKey::from_slice(&long), Err(Error::InvalidPublicKey));
    assert_eq!(PublicKey::from_slice(&[]), Err(Error::InvalidPublicKey));
}

#[test]
fn rejects_coordinates_not_below_the_field_size() {
    // p = 2^521 - 1: a 0x01 byte followed by 65 0xff bytes.
    let mut p = [0xffu8; PUBLIC_KEY_SIZE];
    p[0] = 0x01;
    assert_eq!(PublicKey::from_slice(&p), Err(Error::InvalidPublicKey));

    // 2^521, and the largest 66-byte value.
    let mut above = [0u8; PUBLIC_KEY_SIZE];
    above[0] = 0x02;
    assert_eq!(PublicKey::from_slice(&above), Err(Error::InvalidPublicKey));
    assert_eq!(
        PublicKey::from_slice(&[0xffu8; PUBLIC_KEY_SIZE]),
        Err(Error::InvalidPublicKey)
    );
}

#[test]
fn rejects_x_coordinates_without_a_curve_point_and_never_verifies_them() {
    // About half of all x coordinates have no point on the curve, so one is found quickly.
    let off_curve = (1u16..=64)
        .map(small_x)
        .find(|x| PublicKey::from_slice(x).is_err())
        .expect("some small x coordinate is not on the curve");
    assert_eq!(
        PublicKey::from_slice(&off_curve),
        Err(Error::InvalidPublicKey)
    );
    assert!(!bdk_p521::verify(
        &off_curve,
        &[0u8; SIGNATURE_SIZE],
        b"message"
    ));
}
