//! Print the crate's crossing verdict (spec v1.6 §1.3) for each line `n errors alpha delta_c` on
//! standard input: `true`, `false`, or `null` when the input is out of range. Used by
//! `python/tests/test_rust_oracle.py` to check that the Python recipe gives the same verdicts.
//!
//! cargo run --example crossed < cases.txt

use std::io::BufRead;

fn main() {
    for line in std::io::stdin().lock().lines() {
        let line = line.expect("stdin");
        let f: Vec<&str> = line.split_whitespace().collect();
        let [n, e, alpha, delta_c] = f[..] else {
            panic!("expected `n errors alpha delta_c`, got {line:?}");
        };
        let got = decision_cert::sequential::crossed(
            n.parse().expect("n"),
            e.parse().expect("errors"),
            alpha.parse().expect("alpha"),
            delta_c.parse().expect("delta_c"),
        );
        println!("{}", serde_json::json!(got));
    }
}
