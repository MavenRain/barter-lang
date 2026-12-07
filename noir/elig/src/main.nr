mod kat;

use barter::{DEPTH, hash2, r_elig};

fn main(
    d: pub Field,
    root: Field,
    hu: Field,
    sm: Field,
    rho: Field,
    key_id: Field,
    path: [Field; DEPTH],
    bits: [Field; DEPTH],
) {
    r_elig(d, root, hu, sm, rho, key_id, path, bits);
}

#[test]
fn honest() {
    main(
        kat::EL_D,
        kat::EL_ROOT,
        kat::EL_HU,
        kat::EL_SM,
        kat::EL_RHO,
        kat::EL_KEY_ID,
        kat::EL_PATH,
        kat::EL_BITS,
    );
}

#[test]
fn honest2() {
    main(
        kat::EL_D2,
        kat::EL_ROOT2,
        kat::EL_HU,
        kat::EL_SM,
        kat::EL_RHO,
        kat::EL_KEY_ID,
        kat::EL_PATH,
        kat::EL_BITS2,
    );
}

#[test]
fn poseidon_kat() {
    assert(hash2(1, 2) == kat::EL_HS_KAT);
}

#[test(should_fail)]
fn root_bad() {
    main(
        kat::EL_D_ROOTBAD,
        kat::EL_ROOT + 1,
        kat::EL_HU,
        kat::EL_SM,
        kat::EL_RHO,
        kat::EL_KEY_ID,
        kat::EL_PATH,
        kat::EL_BITS,
    );
}

#[test(should_fail)]
fn hu_bad() {
    main(
        kat::EL_D_HUBAD,
        kat::EL_ROOT,
        kat::EL_HU + 1,
        kat::EL_SM,
        kat::EL_RHO,
        kat::EL_KEY_ID,
        kat::EL_PATH,
        kat::EL_BITS,
    );
}

#[test(should_fail)]
fn d_bad() {
    main(
        kat::EL_D + 1,
        kat::EL_ROOT,
        kat::EL_HU,
        kat::EL_SM,
        kat::EL_RHO,
        kat::EL_KEY_ID,
        kat::EL_PATH,
        kat::EL_BITS,
    );
}

#[test(should_fail)]
fn bit_2() {
    main(
        kat::EL_D_B2,
        kat::EL_ROOT_B2,
        kat::EL_HU,
        kat::EL_SM,
        kat::EL_RHO,
        kat::EL_KEY_ID,
        kat::EL_PATH,
        kat::EL_BITS_B2,
    );
}
