fn height(n: u32) -> String {
    match n {
        0 => "htZero".into(),
        _ => format!("(htSucc {})", height(n - 1)),
    }
}

fn quote(h: u32, x: u64, y: u64) {
    let (start, end) = (1, 3);
    let (opening, minimum) = (5, 2);
    let h = h.clamp(start, end);
    let threshold = u128::from(end - h) * opening + u128::from(h - start) * minimum;
    let clears = |offer: u64| {
        if u128::from(offer) * u128::from(end - start) >= threshold {
            "inr unit"
        } else {
            "inl unit"
        }
    };
    println!("pair {} (pair ({}) ({}))", height(h), clears(x), clears(y));
}

fn main() {
    quote(0, 4, 5);
    quote(1, 5, 6);
    quote(2, 3, 4);
    quote(3, 2, 1);
    quote(4, 0, 2);
}
