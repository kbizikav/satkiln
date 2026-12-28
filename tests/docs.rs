//! The files shown in the documentation must do what they say.
use bitcoin::Amount;
use satkiln::{search::never, spec::{run, Spec}};

#[test]
fn documented_files_pass() {
    let docs = [include_str!("../README.md"), include_str!("../docs/format.md")];
    let files = docs.iter().flat_map(|d| d.split("```toml\n").skip(1)).map(|b| b.split("```").next().unwrap());
    let mut tests = 0;
    for text in files.filter(|t| t.contains("[[spend]]")) {
        let spec: Spec = text.parse().unwrap_or_else(|e| panic!("{e}\n{text}"));
        let lock = spec.lock().unwrap();
        for spend in &spec.spend {
            assert_eq!(run(&lock, spend, Amount::from_sat(spec.amount)).unwrap().result(), spend.expect, "{}", spend.name);
            tests += 1;
        }
        for n in &spec.never {
            assert!(never(&spec, &lock, n, 10_000).unwrap().is_safe(&lock), "{}", n.name);
            tests += 1;
        }
    }
    assert_eq!(tests, 5);
}
