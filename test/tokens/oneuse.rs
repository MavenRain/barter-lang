use std::collections::HashSet;

#[derive(Clone, Copy)]
enum Choice {
    Yes,
    No,
}

fn size(n: usize) -> String {
    match n {
        0 => "sz0".into(),
        _ => format!("(szS {})", size(n - 1)),
    }
}

fn poll(votes: &[(char, Choice)]) {
    let mut used = HashSet::new();
    let (mut yes, mut no) = (0, 0);
    votes.iter().for_each(|&(key, choice)| {
        let decision = if used.insert(key) {
            match choice {
                Choice::Yes => yes += 1,
                Choice::No => no += 1,
            }
            "inl unit"
        } else {
            "inr unit"
        };
        println!("pair ({decision}) (pair {} {})", size(yes), size(no));
    });
}

fn main() {
    use Choice::{No, Yes};
    poll(&[('A', Yes), ('A', No), ('B', Yes), ('B', Yes)]);
    poll(&[('B', No), ('B', No), ('A', Yes)]);
}
