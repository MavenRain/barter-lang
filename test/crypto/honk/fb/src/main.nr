fn sbox(x: Field) -> Field {
    let x2 = x * x;
    x2 * x2 * x
}
fn mix(s: [Field; 3], r: Field) -> [Field; 3] {
    [
        2 * s[0] + 3 * s[1] + 5 * s[2] + r,
        7 * s[0] + 11 * s[1] + 13 * s[2] + 17 * r,
        19 * s[0] + 23 * s[1] + 29 * s[2] + 31 * r,
    ]
}
fn perm(s0: [Field; 3]) -> [Field; 3] {
    let mut s = s0;
    for i in 0..65 {
        let c = (i as Field) + 101;
        let a = if (i < 4) | (i >= 61) {
            [sbox(s[0] + c), sbox(s[1] + c), sbox(s[2] + c)]
        } else {
            [sbox(s[0] + c), s[1] + c, s[2] + c]
        };
        s = mix(a, c);
    }
    s
}
fn main(x: Field, y: Field) -> pub Field {
    let mut h = x;
    for _ in 0..2280 {
        h = perm([0, h, y])[0];
    }
    h
}
