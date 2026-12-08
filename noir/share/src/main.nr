mod kat;

use barter::{LWE_B, LWE_N, LWE_Q, r_share};

// Test profile of the kat rows: N = 8, q = 2^32, bnd = 2^10.
global TEST_Q: u128 = 4294967296;
global TEST_B: u64 = 1024;

// The share relation at the fixed OI-14 profile. Public inputs: it, then d.
fn main(
    it: pub Field,
    d: pub Field,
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

// r_share at the test profile, with the argument order of the kat rows.
fn t8(
    d: Field,
    it: Field,
    idx: Field,
    a: [u64; 8],
    b: u64,
    s: [u64; 8],
    e: Field,
    k: Field,
    dsh: u64,
) {
    r_share(TEST_Q, TEST_B, it, idx, d, a, b, s, e, k, dsh);
}

#[test]
fn share_pos() {
    t8(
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
    t8(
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
    t8(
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
    t8(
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
        [0; 8],
        0,
        [0; 8],
        0,
        1,
        0,
    );
}

#[test(should_fail)]
fn q_big() {
    r_share(
        18446744073709551617,
        TEST_B,
        kat::SH_IT,
        kat::SH_IDX,
        kat::SH_D_ZERO,
        [0; 8],
        0,
        [0; 8],
        0,
        1,
        0,
    );
}

#[test(should_fail)]
fn bnd_q() {
    r_share(
        TEST_Q,
        4294967296,
        kat::SH_IT,
        kat::SH_IDX,
        kat::SH_D_ZERO,
        [0; 8],
        0,
        [0; 8],
        0,
        1,
        0,
    );
}

#[test(should_fail)]
fn a_range() {
    t8(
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
    t8(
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
    t8(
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
    t8(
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
    t8(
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
    t8(
        kat::SH_D_NH,
        kat::SH_IT,
        kat::SH_IDX,
        [0; 8],
        0,
        [0; 8],
        kat::SH_E_NH,
        kat::SH_K_NH,
        kat::SH_DSH_NH,
    );
}

#[test(should_fail)]
fn noise_pos() {
    t8(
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
    t8(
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
    t8(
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
    t8(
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

#[test]
fn pack3_order() {
    let want: Field = 1 + 2 * 18446744073709551616 + 3 * 340282366920938463463374607431768211456;
    assert(barter::pack3(1, 2, 3) == want);
}

// N = 8: 2 full groups and a tail of 2 words with a zero pad.
#[test]
fn chain1_tail() {
    let h0 = barter::hash2(13, 8);
    let h1 = barter::hash2(h0, barter::pack3(11, 12, 13));
    let h2 = barter::hash2(h1, barter::pack3(14, 15, 16));
    let h3 = barter::hash2(h2, barter::pack3(17, 18, 0));
    assert(barter::chain1(13, [11, 12, 13, 14, 15, 16, 17, 18]) == h3);
}

// N = 6: 2 full groups and no tail step.
#[test]
fn chain1_full() {
    let h0 = barter::hash2(14, 6);
    let h1 = barter::hash2(h0, barter::pack3(21, 22, 23));
    let h2 = barter::hash2(h1, barter::pack3(24, 25, 26));
    assert(barter::chain1(14, [21, 22, 23, 24, 25, 26]) == h2);
}

// The start value binds the tag and the length.
#[test]
fn chain1_start() {
    assert(barter::chain1(13, [7]) == barter::hash2(barter::hash2(13, 1), 7));
    assert(barter::chain1(13, [7]) != barter::chain1(14, [7]));
    assert(barter::chain1(13, [7]) != barter::chain1(13, [7, 0]));
}
