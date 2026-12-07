mod kat;

use barter::{LWE_B, LWE_N, LWE_Q, r_share};

fn main(
    d: pub Field,
    it: Field,
    idx: Field,
    a: [u64; LWE_N],
    b: u64,
    s: [u64; LWE_N],
    e: Field,
    k: Field,
    dsh: u64,
) {
    r_share(LWE_Q, LWE_B, it, idx, d, a, b, s, e, k, dsh);
}

#[test]
fn share_pos() {
    main(
        kat::SH_D_POS,
        kat::SH_IT,
        kat::SH_IDX,
        kat::SH_A_POS,
        kat::SH_B_POS,
        kat::SH_S_POS,
        kat::SH_E_POS,
        kat::SH_K_POS,
        kat::SH_DSH_POS,
    );
}

#[test]
fn share_neg() {
    main(
        kat::SH_D_NEG,
        kat::SH_IT,
        kat::SH_IDX,
        kat::SH_A_NEG,
        kat::SH_B_NEG,
        kat::SH_S_NEG,
        kat::SH_E_NEG,
        kat::SH_K_NEG,
        kat::SH_DSH_NEG,
    );
}

#[test]
fn share_edge() {
    main(
        kat::SH_D_EM,
        kat::SH_IT,
        kat::SH_IDX,
        kat::SH_A_POS,
        kat::SH_B_POS,
        kat::SH_S_POS,
        kat::SH_E_EM,
        kat::SH_K_EM,
        kat::SH_DSH_EM,
    );
    main(
        kat::SH_D_EP,
        kat::SH_IT,
        kat::SH_IDX,
        kat::SH_A_POS,
        kat::SH_B_POS,
        kat::SH_S_POS,
        kat::SH_E_EP,
        kat::SH_K_EP,
        kat::SH_DSH_EP,
    );
}

#[test(should_fail)]
fn q_1() {
    r_share(
        1,
        0,
        kat::SH_IT,
        kat::SH_IDX,
        kat::SH_D_ZERO,
        [0; LWE_N],
        0,
        [0; LWE_N],
        0,
        1,
        0,
    );
}

#[test(should_fail)]
fn q_big() {
    r_share(
        18446744073709551617,
        LWE_B,
        kat::SH_IT,
        kat::SH_IDX,
        kat::SH_D_ZERO,
        [0; LWE_N],
        0,
        [0; LWE_N],
        0,
        1,
        0,
    );
}

#[test(should_fail)]
fn bnd_q() {
    r_share(
        LWE_Q,
        4294967296,
        kat::SH_IT,
        kat::SH_IDX,
        kat::SH_D_ZERO,
        [0; LWE_N],
        0,
        [0; LWE_N],
        0,
        1,
        0,
    );
}

#[test(should_fail)]
fn a_range() {
    main(
        kat::SH_D_AR,
        kat::SH_IT,
        kat::SH_IDX,
        kat::SH_A_BAD,
        kat::SH_B_POS,
        kat::SH_S_POS,
        kat::SH_E_POS,
        kat::SH_K_AR,
        kat::SH_DSH_POS,
    );
}

#[test(should_fail)]
fn s_range() {
    main(
        kat::SH_D_SR,
        kat::SH_IT,
        kat::SH_IDX,
        kat::SH_A_POS,
        kat::SH_B_POS,
        kat::SH_S_BAD,
        kat::SH_E_POS,
        kat::SH_K_SR,
        kat::SH_DSH_POS,
    );
}

#[test(should_fail)]
fn b_range() {
    main(
        kat::SH_D_BR,
        kat::SH_IT,
        kat::SH_IDX,
        kat::SH_A_POS,
        kat::SH_B_BAD,
        kat::SH_S_POS,
        kat::SH_E_POS,
        kat::SH_K_POS,
        kat::SH_DSH_POS,
    );
}

#[test(should_fail)]
fn d_range() {
    main(
        kat::SH_D_DR,
        kat::SH_IT,
        kat::SH_IDX,
        kat::SH_A_POS,
        kat::SH_B_POS,
        kat::SH_S_POS,
        kat::SH_E_POS,
        kat::SH_K_DR,
        kat::SH_DSH_BAD,
    );
}

#[test(should_fail)]
fn noise_neg() {
    main(
        kat::SH_D_NN,
        kat::SH_IT,
        kat::SH_IDX,
        kat::SH_A_POS,
        kat::SH_B_POS,
        kat::SH_S_POS,
        kat::SH_E_NN,
        kat::SH_K_NN,
        kat::SH_DSH_NN,
    );
}

#[test(should_fail)]
fn noise_hi() {
    main(
        kat::SH_D_NH,
        kat::SH_IT,
        kat::SH_IDX,
        [0; LWE_N],
        0,
        [0; LWE_N],
        kat::SH_E_NH,
        kat::SH_K_NH,
        kat::SH_DSH_NH,
    );
}

#[test(should_fail)]
fn noise_pos() {
    main(
        kat::SH_D_NP,
        kat::SH_IT,
        kat::SH_IDX,
        kat::SH_A_POS,
        kat::SH_B_POS,
        kat::SH_S_POS,
        kat::SH_E_NP,
        kat::SH_K_NP,
        kat::SH_DSH_NP,
    );
}

#[test(should_fail)]
fn k_wrap() {
    main(
        kat::SH_D_DP1,
        kat::SH_IT,
        kat::SH_IDX,
        kat::SH_A_POS,
        kat::SH_B_POS,
        kat::SH_S_POS,
        kat::SH_E_POS,
        kat::SH_K_WRAP,
        kat::SH_DSH_DP1,
    );
}

#[test(should_fail)]
fn eq_bad() {
    main(
        kat::SH_D_DP1,
        kat::SH_IT,
        kat::SH_IDX,
        kat::SH_A_POS,
        kat::SH_B_POS,
        kat::SH_S_POS,
        kat::SH_E_POS,
        kat::SH_K_POS,
        kat::SH_DSH_DP1,
    );
}

#[test(should_fail)]
fn idx_bad() {
    main(
        kat::SH_D_POS,
        kat::SH_IT,
        kat::SH_IDX + 1,
        kat::SH_A_POS,
        kat::SH_B_POS,
        kat::SH_S_POS,
        kat::SH_E_POS,
        kat::SH_K_POS,
        kat::SH_DSH_POS,
    );
}
