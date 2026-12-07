mod kat;

use barter::r_cross;

fn main(
    d: pub Field,
    nf: Field,
    tin: Field,
    tout: Field,
    so: u64,
    ws: u32,
    wlp: u32,
    dl: u32,
    cm_a: Field,
    m: u64,
    rho_m: Field,
    o: u64,
    rho_o: Field,
    h: u32,
    bit: Field,
) {
    r_cross(d, nf, tin, tout, so, ws, wlp, dl, cm_a, m, rho_m, o, rho_o, h, bit);
}

#[test]
fn yes_at_start() {
    main(
        kat::CR_START_D,
        kat::CR_NF,
        kat::CR_TIN,
        kat::CR_TOUT,
        kat::CR_SO,
        kat::CR_WS,
        kat::CR_WLP,
        kat::CR_DL,
        kat::CR_CM_A,
        kat::CR_M,
        kat::CR_RHO_M,
        kat::CR_START_O,
        kat::CR_RHO_O,
        kat::CR_START_H,
        kat::CR_START_BIT,
    );
}

#[test]
fn yes_at_end() {
    main(
        kat::CR_END_D,
        kat::CR_NF,
        kat::CR_TIN,
        kat::CR_TOUT,
        kat::CR_SO,
        kat::CR_WS,
        kat::CR_WLP,
        kat::CR_DL,
        kat::CR_CM_A,
        kat::CR_M,
        kat::CR_RHO_M,
        kat::CR_END_O,
        kat::CR_RHO_O,
        kat::CR_END_H,
        kat::CR_END_BIT,
    );
}

#[test]
fn yes_tie() {
    main(
        kat::CR_TIE_D,
        kat::CR_NF,
        kat::CR_TIN,
        kat::CR_TOUT,
        kat::CR_SO,
        kat::CR_WS,
        kat::CR_WLP,
        kat::CR_DL,
        kat::CR_CM_A,
        kat::CR_M,
        kat::CR_RHO_M,
        kat::CR_TIE_O,
        kat::CR_RHO_O,
        kat::CR_TIE_H,
        kat::CR_TIE_BIT,
    );
}

#[test]
fn no_below_floor() {
    main(
        kat::CR_NO_D,
        kat::CR_NF,
        kat::CR_TIN,
        kat::CR_TOUT,
        kat::CR_SO,
        kat::CR_WS,
        kat::CR_WLP,
        kat::CR_DL,
        kat::CR_CM_A,
        kat::CR_M,
        kat::CR_RHO_M,
        kat::CR_NO_O,
        kat::CR_RHO_O,
        kat::CR_NO_H,
        kat::CR_NO_BIT,
    );
}

#[test]
fn clamp_before() {
    main(
        kat::CR_BEFORE_D,
        kat::CR_NF,
        kat::CR_TIN,
        kat::CR_TOUT,
        kat::CR_SO,
        kat::CR_WS,
        kat::CR_WLP,
        kat::CR_DL,
        kat::CR_CM_A,
        kat::CR_M,
        kat::CR_RHO_M,
        kat::CR_BEFORE_O,
        kat::CR_RHO_O,
        kat::CR_BEFORE_H,
        kat::CR_BEFORE_BIT,
    );
}

#[test]
fn clamp_after() {
    main(
        kat::CR_AFTER_D,
        kat::CR_NF,
        kat::CR_TIN,
        kat::CR_TOUT,
        kat::CR_SO,
        kat::CR_WS,
        kat::CR_WLP,
        kat::CR_DL,
        kat::CR_CM_A,
        kat::CR_M,
        kat::CR_RHO_M,
        kat::CR_AFTER_O,
        kat::CR_RHO_O,
        kat::CR_AFTER_H,
        kat::CR_AFTER_BIT,
    );
}

#[test(should_fail)]
fn bit_flip() {
    main(
        kat::CR_D_FLIP,
        kat::CR_NF,
        kat::CR_TIN,
        kat::CR_TOUT,
        kat::CR_SO,
        kat::CR_WS,
        kat::CR_WLP,
        kat::CR_DL,
        kat::CR_CM_A,
        kat::CR_M,
        kat::CR_RHO_M,
        kat::CR_TIE_O,
        kat::CR_RHO_O,
        kat::CR_TIE_H,
        0,
    );
}

#[test(should_fail)]
fn bit_2() {
    main(
        kat::CR_D_BIT2,
        kat::CR_NF,
        kat::CR_TIN,
        kat::CR_TOUT,
        kat::CR_SO,
        kat::CR_WS,
        kat::CR_WLP,
        kat::CR_DL,
        kat::CR_CM_A,
        kat::CR_M,
        kat::CR_RHO_M,
        kat::CR_NO_O,
        kat::CR_RHO_O,
        kat::CR_NO_H,
        2,
    );
}

#[test(should_fail)]
fn d_bad() {
    main(
        kat::CR_TIE_D + 1,
        kat::CR_NF,
        kat::CR_TIN,
        kat::CR_TOUT,
        kat::CR_SO,
        kat::CR_WS,
        kat::CR_WLP,
        kat::CR_DL,
        kat::CR_CM_A,
        kat::CR_M,
        kat::CR_RHO_M,
        kat::CR_TIE_O,
        kat::CR_RHO_O,
        kat::CR_TIE_H,
        kat::CR_TIE_BIT,
    );
}

#[test(should_fail)]
fn o_cm_bad() {
    main(
        kat::CR_TIE_D,
        kat::CR_NF,
        kat::CR_TIN,
        kat::CR_TOUT,
        kat::CR_SO,
        kat::CR_WS,
        kat::CR_WLP,
        kat::CR_DL,
        kat::CR_CM_A,
        kat::CR_M,
        kat::CR_RHO_M,
        kat::CR_TIE_O,
        kat::CR_RHO_O + 1,
        kat::CR_TIE_H,
        kat::CR_TIE_BIT,
    );
}
