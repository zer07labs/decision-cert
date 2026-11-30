//! Print the crate's tail-monitor verdict (spec v1.6 §1.3) for each line `n errors alpha level` on
//! standard input: `true` (tripped), `false`, or `null` when the input is out of range. Used by
//! `python/tests/test_rust_oracle.py` to check that the Python recipe gives the same verdicts.
//!
//! cargo run --example tail_trips < cases.txt

use std::io::BufRead;

fn main() {
    for line in std::io::stdin().lock().lines() {
        let line = line.expect("stdin");
        let f: Vec<&str> = line.split_whitespace().collect();
        let [n, e, alpha, level] = f[..] else {
            panic!("expected `n errors alpha level`, got {line:?}");
        };
        let got = decision_cert::sequential::tail_trips(
            n.parse().expect("n"),
            e.parse().expect("errors"),
            alpha.parse().expect("alpha"),
            level.parse().expect("level"),
        );
        println!("{}", serde_json::json!(got));
    }
}
