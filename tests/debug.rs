use ratatui::{backend::TestBackend, crossterm::event::KeyCode, Terminal};
use satkiln::{debug::{fragments, App}, spec::{run, Spec}};
use bitcoin::Amount;

fn screen(app: &App) -> String {
    let mut terminal = Terminal::new(TestBackend::new(160, 60)).unwrap();
    terminal.draw(|f| app.draw(f)).unwrap();
    terminal.backend().to_string()
}

const EXAMPLES: [&str; 4] = [
    include_str!("../examples/vault.kiln.toml"), include_str!("../examples/multisig.kiln.toml"),
    include_str!("../examples/htlc.kiln.toml"), include_str!("../examples/raw-script.kiln.toml"),
];

/// Every step of every example shows the opcode and the stack that the trace has.
#[test]
fn screen_agrees_with_the_trace() {
    for text in EXAMPLES {
        let spec: Spec = text.parse().unwrap();
        let lock = spec.lock().unwrap();
        for spend in &spec.spend {
            let outcome = run(&lock, spend, Amount::from_sat(spec.amount)).unwrap();
            let mut app = App::new(&spec, &lock, spend, &outcome);
            assert!(screen(&app).contains(&format!(" {0}/{0} ", outcome.verdict.evals.len())));
            assert!(screen(&app).contains(&spend.name) && screen(&app).contains(outcome.result()));
            let eval = outcome.verdict.main_eval().unwrap();
            let ops = satkiln::asm::disassemble(&eval.script, |b| outcome.built.labels.get(b).cloned());
            for (i, step) in eval.steps.iter().enumerate() {
                assert_eq!(app.at, i);
                let shown = screen(&app);
                let line = shown.lines().find(|l| l.contains('▶')).unwrap_or_else(|| panic!("no cursor:\n{shown}"));
                assert!(line.contains(&format!("{:>3}  ", step.pos)) && line.contains(&ops[step.pos][..ops[step.pos].len().min(40)]), "{line}");
                assert_eq!(line.contains("(skipped)"), !step.exec, "{line}");
                for item in &step.stack {
                    assert!(shown.contains(&outcome.label(item)), "{} missing:\n{shown}", outcome.label(item));
                }
                app.key(KeyCode::Down);
            }
            // The end: where it failed, or the final stack.
            app.key(KeyCode::Home);
            app.key(KeyCode::End);
            let shown = screen(&app);
            if eval.error != 0 {
                assert!(shown.contains(&format!("failed with {}", outcome.result())), "{shown}");
                let line = shown.lines().find(|l| l.contains('▶')).unwrap();
                assert!(line.contains(&ops[eval.steps.last().unwrap().pos]), "{line}");
            } else {
                assert!(shown.contains("finished"), "{shown}");
            }
            app.key(KeyCode::Down);
            assert_eq!(app.at, eval.steps.len(), "stops at the end");
            for _ in &outcome.verdict.evals {
                app.key(KeyCode::Tab);
                screen(&app);
            }
            assert!(!app.key(KeyCode::Char('q')));
        }
    }
}

/// Each fragment must cover exactly the opcodes that it compiles to on its own.
#[test]
fn fragments_match_their_opcodes() {
    let bodies = [
        "and_v(v:pk(@a),older(144))", "andor(pk(@a),older(9),pk(@b))", "or_d(pk(@a),and_v(v:pkh(@b),after(500)))",
        "and_v(or_c(pk(@a),v:older(9)),pk(@b))", "or_i(and_v(v:pk(@a),hash160(@h)),and_v(v:pk(@b),older(5)))",
        "and_b(pk(@a),s:pk(@b))", "or_b(pk(@a),a:and_n(pk(@b),older(3)))", "thresh(2,pk(@a),s:pk(@b),sln:older(7))",
        "and_v(v:sha256(@h),pk(@a))", "and_v(v:hash256(@h),and_v(v:ripemd160(@r),pk(@a)))", "and_b(older(3),a:pk(@a))",
        "and_v(vj:and_v(v:pk(@a),1),pk(@b))", "or_d(pk(@a),and_v(v:thresh(1,pk(@b),dv:older(6)),pk(@c)))",
    ];
    let mut checked = 0;
    for body in bodies.iter().flat_map(|b| [format!("wsh({b})"), format!("sh(wsh({b}))"), format!("sh({b})"), format!("tr(@nums,{b})")])
        .chain(["wsh(multi(2,@a,@b,@c))".into(), "tr(@nums,and_v(v:multi_a(2,@a,@b,@c),older(4)))".into()])
    {
        let lock_only = |d: &str| Spec { descriptor: Some(d.into()), ..Default::default() };
        let spec = lock_only(&body);
        // `d:` and similar are only allowed in some contexts.
        let Ok(lock) = spec.lock() else { continue };
        let tap = body.starts_with("tr");
        let script = if tap { lock.leaves[0].script.clone() } else { lock.script.clone() };
        let version = if tap { satkiln::engine::SigVersion::Tapscript } else { satkiln::engine::SigVersion::WitnessV0 };
        let eval = satkiln::engine::Eval { script: script.clone(), version, steps: vec![], final_stack: vec![], error: 0 };
        let found = fragments(&spec, &lock, &eval);
        assert!(!found.is_empty(), "no mapping for {body}");
        let ops = satkiln::asm::disassemble(&script, |_| None);
        for (range, text) in found {
            // Only expressions that are complete on their own can be compiled alone.
            let alone = if tap { format!("tr(@nums,{text})") } else { format!("wsh({text})") };
            let Ok(inner) = lock_only(&alone).lock() else { continue };
            let inner = if tap { inner.leaves[0].script.clone() } else { inner.script.clone() };
            let mut wanted = satkiln::asm::disassemble(&inner, |_| None);
            let got = &ops[range];
            // A `v:` around it turns the last opcode into its VERIFY form.
            if got.last().unwrap().ends_with("VERIFY") && !wanted.last().unwrap().ends_with("VERIFY") {
                *wanted.last_mut().unwrap() += "VERIFY";
            }
            assert_eq!(got, wanted, "{text} in {body}");
            checked += 1;
        }
    }
    assert!(checked > 100, "only {checked} fragments were checked");
}

/// A script from the chain has no descriptor. Its opcodes give the same fragments, with other names.
#[test]
fn fragments_without_a_descriptor() {
    let mut explained = 0;
    for text in EXAMPLES {
        let spec: Spec = text.parse().unwrap();
        let lock = spec.lock().unwrap();
        for spend in &spec.spend {
            let outcome = run(&lock, spend, Amount::from_sat(spec.amount)).unwrap();
            let eval = outcome.verdict.main_eval().unwrap();
            let ranges = |f: Vec<satkiln::debug::Fragment>| f.into_iter().map(|(range, _)| range).collect::<Vec<_>>();
            let (named, read) = (ranges(fragments(&spec, &lock, eval)), ranges(satkiln::debug::decoded(eval)));
            if !named.is_empty() {
                assert_eq!(named, read, "{}", spend.name);
                let shown = screen(&App::of_input("input 0", &outcome));
                assert!(shown.contains(" input 0 ") && shown.contains(outcome.result()), "{shown}");
                explained += 1;
            }
        }
    }
    assert!(explained > 5, "{explained}");
}
