use super::*;

#[test]
fn roundtrip() {
    // Generate a "recipient" keypair
    let priv_bytes: [u8; 32] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
        0x1f, 0x20,
    ];
    let sk = SecretKey::from_slice(&priv_bytes).unwrap();
    let scalar: Scalar = *sk.to_nonzero_scalar();
    let pub_point = (ProjectivePoint::GENERATOR * scalar).to_affine();
    let pub_encoded = pub_point.to_sec1_point(false);
    let mut xonly = [0u8; 32];
    xonly.copy_from_slice(&pub_encoded.as_bytes()[1..33]);

    // 44 bytes of "random" data for ephemeral key + nonce
    let mut rng = [0u8; 44];
    rng[0] = 0xAA;
    rng[1] = 0xBB;
    rng[2] = 0xCC;
    for (i, byte) in rng.iter_mut().enumerate().skip(3) {
        *byte = u8::try_from(i).unwrap().wrapping_mul(7);
    }

    let plaintext = b"KaspaPortal ECIES test message";
    let ct = encrypt(&xonly, plaintext, &rng).unwrap();

    // Verify wire format size
    assert_eq!(ct.len(), 33 + 12 + plaintext.len() + 16);

    // Decrypt
    let pt = decrypt(&priv_bytes, &ct).unwrap();
    assert_eq!(&pt, plaintext);
}

#[test]
fn wrong_key_fails() {
    let priv_bytes: [u8; 32] = [0x42; 32];
    let sk = SecretKey::from_slice(&priv_bytes).unwrap();
    let scalar: Scalar = *sk.to_nonzero_scalar();
    let pub_point = (ProjectivePoint::GENERATOR * scalar).to_affine();
    let pub_encoded = pub_point.to_sec1_point(false);
    let mut xonly = [0u8; 32];
    xonly.copy_from_slice(&pub_encoded.as_bytes()[1..33]);

    let mut rng = [0u8; 44];
    for (i, byte) in rng.iter_mut().enumerate() {
        *byte = u8::try_from(i).unwrap().wrapping_add(0x55);
    }

    let ct = encrypt(&xonly, b"secret", &rng).unwrap();

    // Try decrypting with a different key
    let wrong_key: [u8; 32] = [0x99; 32];
    crate::test_support::assert_err_text(&decrypt(&wrong_key, &ct), "decryption failed");
}

#[test]
fn malformed_key_and_ciphertext_boundaries_fail_closed() {
    assert_eq!(decrypt(&[1u8; 32], &[]), Err("ciphertext too short"));

    let mut invalid_ephemeral = [0u8; 61];
    invalid_ephemeral[0] = 0x02;
    invalid_ephemeral[1..33].fill(0xff);
    assert!(matches!(
        decrypt(&[1u8; 32], &invalid_ephemeral),
        Err("invalid ephemeral point") | Err("bad ephemeral pubkey")
    ));

    let rng = [0x5au8; 44];
    assert_eq!(
        encrypt(&[0xff; 32], b"message", &rng),
        Err("invalid recipient pubkey")
    );
}

#[test]
fn the_key_is_bound_to_the_ephemeral_and_recipient_public_keys() {
    let priv_bytes = [0x42u8; 32];
    let sk = SecretKey::from_slice(&priv_bytes).unwrap();
    let recipient = (ProjectivePoint::GENERATOR * *sk.to_nonzero_scalar()).to_affine();
    let xonly_key = xonly(&recipient);
    let ct = encrypt(&xonly_key, b"bound", &[0x17; 44]).unwrap();

    // Negating the ephemeral key leaves the ECDH x-coordinate unchanged, so
    // only the key's commitment to the sent ephemeral encoding refuses it.
    let mut flipped = ct.clone();
    flipped[0] ^= 0x01;
    assert_eq!(decrypt(&priv_bytes, &flipped), Err("decryption failed"));

    // A v1-style key over the shared x alone no longer opens the ciphertext.
    let eph = Sec1Point::from_bytes(&ct[..33]).unwrap();
    let eph_point: AffinePoint = Option::from(AffinePoint::from_sec1_point(&eph)).unwrap();
    let shared = shared_x(eph_point, &sk.to_nonzero_scalar());
    let mut hasher = Blake2b256::new();
    hasher.update(b"KaspaPortal-ECIES-v1");
    hasher.update(&*shared);
    let unbound: [u8; 32] = hasher.finalize();
    assert_eq!(
        open(&unbound, &ct[33..45], &ct[45..]),
        Err("decryption failed")
    );
    assert_eq!(decrypt(&priv_bytes, &ct).unwrap(), b"bound");
}

#[test]
fn a_valid_header_without_a_full_tag_is_too_short() {
    let priv_bytes = [0x42u8; 32];
    let sk = SecretKey::from_slice(&priv_bytes).unwrap();
    let xonly = xonly(&(ProjectivePoint::GENERATOR * *sk.to_nonzero_scalar()).to_affine());
    let ct = encrypt(&xonly, b"", &[0x5a; 44]).unwrap();
    assert_eq!(ct.len(), HEADER_LEN + TAG_LEN);
    assert_eq!(decrypt(&priv_bytes, &ct), Ok(Vec::new()));
    assert_eq!(
        decrypt(&priv_bytes, &ct[..ct.len() - 1]),
        Err("ciphertext too short")
    );
}

#[test]
fn the_shared_x_is_the_ecdh_x_coordinate() {
    let sk = SecretKey::from_slice(&[0x42u8; 32]).unwrap();
    let scalar: Scalar = *sk.to_nonzero_scalar();
    let expected = xonly(&(ProjectivePoint::GENERATOR * scalar).to_affine());
    assert_eq!(*shared_x(AffinePoint::GENERATOR, &scalar), expected);
}
