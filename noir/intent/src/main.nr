mod kat;

use barter::r_intent;

fn main(
    d: pub Field,
    nf: Field,
    tin: Field,
    tout: Field,
    so: u64,
    ws: u32,
    wlp: u32,
    dl: u32,
    a: u64,
    rho_a: Field,
    m: u64,
    rho_m: Field,
) {
    r_intent(d, nf, tin, tout, so, ws, wlp, dl, a, rho_a, m, rho_m);
}

#[test]
fn honest() {
    main(
        kat::IN_D,
        kat::IN_NF,
        kat::IN_TIN,
        kat::IN_TOUT,
        kat::IN_SO,
        kat::IN_WS,
        kat::IN_WLP,
        kat::IN_DL,
        kat::IN_A,
        kat::IN_RHO_A,
        kat::IN_M,
        kat::IN_RHO_M,
    );
}

#[test]
fn honest_m_eq_so() {
    main(
        kat::IN_D_EQ,
        kat::IN_NF,
        kat::IN_TIN,
        kat::IN_TOUT,
        kat::IN_SO,
        kat::IN_WS,
        kat::IN_WLP,
        kat::IN_DL,
        kat::IN_A,
        kat::IN_RHO_A,
        kat::IN_SO,
        kat::IN_RHO_M,
    );
}

#[test(should_fail)]
fn d_bad() {
    main(
        kat::IN_D + 1,
        kat::IN_NF,
        kat::IN_TIN,
        kat::IN_TOUT,
        kat::IN_SO,
        kat::IN_WS,
        kat::IN_WLP,
        kat::IN_DL,
        kat::IN_A,
        kat::IN_RHO_A,
        kat::IN_M,
        kat::IN_RHO_M,
    );
}

#[test(should_fail)]
fn a_zero() {
    main(
        kat::IN_D_A0,
        kat::IN_NF,
        kat::IN_TIN,
        kat::IN_TOUT,
        kat::IN_SO,
        kat::IN_WS,
        kat::IN_WLP,
        kat::IN_DL,
        0,
        kat::IN_RHO_A,
        kat::IN_M,
        kat::IN_RHO_M,
    );
}

#[test(should_fail)]
fn m_above_so() {
    main(
        kat::IN_D_MHI,
        kat::IN_NF,
        kat::IN_TIN,
        kat::IN_TOUT,
        kat::IN_SO,
        kat::IN_WS,
        kat::IN_WLP,
        kat::IN_DL,
        kat::IN_A,
        kat::IN_RHO_A,
        kat::IN_SO + 1,
        kat::IN_RHO_M,
    );
}

#[test(should_fail)]
fn seal_bad() {
    main(
        kat::IN_D,
        kat::IN_NF,
        kat::IN_TIN,
        kat::IN_TOUT,
        kat::IN_SO,
        kat::IN_WS,
        kat::IN_WLP,
        kat::IN_DL,
        kat::IN_A,
        kat::IN_RHO_A + 1,
        kat::IN_M,
        kat::IN_RHO_M,
    );
}
