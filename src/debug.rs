//! `satkiln debug`: step through a spend opcode by opcode.

use crate::{
    asm::{disassemble, to_hex},
    engine::{Eval, SigVersion},
    spec::{Lock, Outcome, Spec, Spend},
};
use bitcoin::{script::read_scriptint, PublicKey, XOnlyPublicKey};
use miniscript::{
    descriptor::{ShInner, WshInner},
    Descriptor, Miniscript, MiniscriptKey, ScriptContext, Segwitv0, Tap, Terminal,
};
use ratatui::{
    crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    layout::{Constraint, Layout},
    style::{Color, Modifier, Style, Stylize},
    text::{Line, Span},
    widgets::{Block, List, ListState, Paragraph, Wrap},
    Frame,
};
use std::ops::Range;

/// A Miniscript expression and the opcodes it compiles to.
pub type Fragment = (Range<usize>, String);

/// The fragments of `ms`, outer before inner, starting at opcode `at`. Returns where it ends.
fn walk<Pk: MiniscriptKey, Ctx: ScriptContext>(ms: &Miniscript<Pk, Ctx>, at: usize, out: &mut Vec<Fragment>) -> usize {
    let index = out.len();
    out.push((at..at, ms.to_string()));
    let mut go = |ms: &Miniscript<Pk, Ctx>, at| walk(ms, at, out);
    use Terminal as T;
    // The numbers are the opcodes around the children, see the translation table in BIP379.
    let end = match &ms.node {
        T::True | T::False | T::PkK(_) => at + 1,
        T::PkH(_) | T::RawPkH(_) => at + 4,
        T::After(_) | T::Older(_) => at + 2,
        T::Sha256(_) | T::Hash256(_) | T::Ripemd160(_) | T::Hash160(_) => at + 6,
        T::Alt(x) => go(x, at + 1) + 1,
        T::Swap(x) => go(x, at + 1),
        T::Check(x) | T::ZeroNotEqual(x) => go(x, at) + 1,
        T::DupIf(x) => go(x, at + 2) + 1,
        T::Verify(x) => go(x, at) + usize::from(!x.ext.has_free_verify),
        T::NonZero(x) => go(x, at + 3) + 1,
        T::AndV(x, y) => {
            let mid = go(x, at);
            go(y, mid)
        }
        T::AndB(x, y) | T::OrB(x, y) => {
            let mid = go(x, at);
            go(y, mid) + 1
        }
        // a NOTIF c ELSE b ENDIF
        T::AndOr(a, b, c) => {
            let mid = go(a, at);
            let mid = go(c, mid + 1);
            go(b, mid + 1) + 1
        }
        T::OrD(x, z) => {
            let mid = go(x, at);
            go(z, mid + 2) + 1
        }
        T::OrC(x, z) => {
            let mid = go(x, at);
            go(z, mid + 1) + 1
        }
        T::OrI(x, z) => {
            let mid = go(x, at + 1);
            go(z, mid + 1) + 1
        }
        T::Thresh(t) => {
            let mut end = at;
            for (i, x) in t.iter().enumerate() {
                end = go(x, end) + usize::from(i > 0); // ADD
            }
            end + 2
        }
        T::Multi(t) => at + t.n() + 3,
        T::MultiA(t) => at + 2 * t.n() + 2,
    };
    out[index].0.end = end;
    end
}

/// The fragments behind the script of `eval`, or nothing if it does not come from Miniscript.
pub fn fragments(spec: &Spec, lock: &Lock, eval: &Eval) -> Vec<Fragment> {
    let mut out = vec![];
    let end = if eval.version == SigVersion::Tapscript {
        let leaf = lock.leaves.iter().find(|l| l.script == eval.script);
        leaf.and_then(|l| Miniscript::<String, Tap>::from_str_insane(&l.name).ok()).map(|ms| walk(&ms, 0, &mut out))
    } else if eval.script == lock.script {
        let text: String = spec.descriptor.iter().flat_map(|d| d.split_whitespace()).collect();
        let mut wsh = |inner: &WshInner<String>| match inner {
            WshInner::Ms(ms) => Some(walk(ms, 0, &mut out)),
            WshInner::SortedMulti(_) => None,
        };
        match text.parse::<Descriptor<String>>() {
            Ok(Descriptor::Wsh(w)) => wsh(w.as_inner()),
            Ok(Descriptor::Sh(s)) => match s.as_inner() {
                ShInner::Wsh(w) => wsh(w.as_inner()),
                ShInner::Ms(ms) => Some(walk(ms, 0, &mut out)),
                _ => None,
            },
            Ok(Descriptor::Bare(b)) => Some(walk(b.as_inner(), 0, &mut out)),
            _ => None,
        }
    } else {
        None
    };
    checked(eval, end, out)
}

/// A wrong explanation is worse than none.
fn checked(eval: &Eval, end: Option<usize>, out: Vec<Fragment>) -> Vec<Fragment> {
    if end == Some(eval.script.instructions().count()) { out } else { vec![] }
}

/// The same for a script that nobody described to us, read back from its opcodes.
pub fn decoded(eval: &Eval) -> Vec<Fragment> {
    let (script, mut out) = (&eval.script, vec![]);
    let end = match eval.version {
        SigVersion::Tapscript => Miniscript::<XOnlyPublicKey, Tap>::decode_consensus(script).ok().map(|ms| walk(&ms, 0, &mut out)),
        SigVersion::WitnessV0 => Miniscript::<PublicKey, Segwitv0>::decode_consensus(script).ok().map(|ms| walk(&ms, 0, &mut out)),
        SigVersion::Base => None,
    };
    checked(eval, end, out)
}

struct View {
    eval: Eval,
    title: &'static str,
    /// One line per opcode, indented by branch.
    ops: Vec<String>,
    fragments: Vec<Fragment>,
}

pub struct App<'a> {
    name: &'a str,
    expect: &'a str,
    outcome: &'a Outcome,
    views: Vec<View>,
    view: usize,
    /// Index into the steps; one past the last step is the state at the end.
    pub at: usize,
}

impl<'a> App<'a> {
    pub fn new(spec: &Spec, lock: &Lock, spend: &'a Spend, outcome: &'a Outcome) -> App<'a> {
        App::with(&spend.name, &spend.expect, outcome, |eval| fragments(spec, lock, eval))
    }

    /// For an input of a transaction that somebody made.
    pub fn of_input(name: &'a str, outcome: &'a Outcome) -> App<'a> { App::with(name, "ok", outcome, decoded) }

    fn with(name: &'a str, expect: &'a str, outcome: &'a Outcome, fragments: impl Fn(&Eval) -> Vec<Fragment>) -> App<'a> {
        let mut views = vec![];
        for (i, eval) in outcome.verdict.evals.iter().enumerate() {
            let title = match (eval.version, i) {
                (SigVersion::Tapscript, _) => "tapscript leaf",
                (SigVersion::WitnessV0, _) => "witness script",
                (SigVersion::Base, 0) => "scriptSig",
                (SigVersion::Base, 1) => "scriptPubKey",
                (SigVersion::Base, _) => "redeem script",
            };
            let mut depth = 0usize;
            let ops = disassemble(&eval.script, |b| outcome.built.labels.get(b).cloned()).into_iter().map(|op| {
                if ["ELSE", "ENDIF"].contains(&op.as_str()) {
                    depth = depth.saturating_sub(1);
                }
                let line = format!("{}{op}", "  ".repeat(depth));
                if ["IF", "NOTIF", "ELSE"].contains(&op.as_str()) {
                    depth += 1;
                }
                line
            });
            views.push(View { title, ops: ops.collect(), fragments: fragments(eval), eval: eval.clone() });
        }
        let view = views.len().saturating_sub(1);
        App { name, expect, outcome, views, view, at: 0 }
    }

    /// Returns false to quit.
    pub fn key(&mut self, key: KeyCode) -> bool {
        let last = self.views.get(self.view).map_or(0, |v| v.eval.steps.len());
        match key {
            KeyCode::Char('q') | KeyCode::Esc => return false,
            KeyCode::Down | KeyCode::Right | KeyCode::Char('j' | 'l') => self.at = (self.at + 1).min(last),
            KeyCode::Up | KeyCode::Left | KeyCode::Char('k' | 'h') => self.at = self.at.saturating_sub(1),
            KeyCode::Home | KeyCode::Char('g') => self.at = 0,
            KeyCode::End | KeyCode::Char('G') => self.at = last,
            KeyCode::Tab if !self.views.is_empty() => {
                self.view = (self.view + 1) % self.views.len();
                self.at = 0;
            }
            _ => {}
        }
        true
    }

    pub fn draw(&self, frame: &mut Frame) {
        let (result, expect) = (self.outcome.result(), self.expect);
        let good = result == expect;
        let mut head = vec![
            Span::from(format!(" {} ", self.name)).bold(),
            Span::from(result.to_string()).fg(if good { Color::Green } else { Color::Red }),
        ];
        if self.outcome.verdict.inferred {
            head.push(" (inferred)".dim());
        }
        if !good {
            head.push(format!("  expected {expect}").into());
        }
        if !self.outcome.built.path.is_empty() {
            head.push(format!("  via {}", self.outcome.built.path).dim());
        }
        let [top, middle, bottom, help] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Min(5),
            Constraint::Length(7),
            Constraint::Length(1),
        ])
        .areas(frame.area());
        frame.render_widget(Line::from(head), top);
        frame.render_widget(" ↑↓ step   Home/End first/last   Tab next script   q quit".dim(), help);
        let Some(view) = self.views.get(self.view) else {
            frame.render_widget(Paragraph::new("no script ran").block(Block::bordered()), middle);
            return;
        };

        let [left, right] = Layout::horizontal([Constraint::Percentage(45), Constraint::Percentage(55)]).areas(middle);
        let steps = &view.eval.steps;
        let step = steps.get(self.at);
        let failed = view.eval.error != 0;
        // At the end of a failed script, keep pointing at the opcode that failed.
        let current = step.or(steps.last().filter(|_| failed)).map(|s| s.pos);
        let lines = view.ops.iter().enumerate().map(|(pos, op)| {
            // Steps are in script order, one per opcode, up to the one that failed.
            let style = match steps.get(pos) {
                Some(s) if failed && pos + 1 == steps.len() && s.exec => Style::new().fg(Color::Red),
                Some(s) if s.exec => Style::new(),
                _ => Style::new().add_modifier(Modifier::DIM),
            };
            let skipped = if steps.get(pos).is_some_and(|s| !s.exec) { "  (skipped)" } else { "" };
            Line::styled(format!("{pos:>3}  {op}{skipped}"), style)
        });
        let title = format!(" {}/{} {}: {} ", self.view + 1, self.views.len(), view.title, self.place(view));
        let list = List::new(lines).block(Block::bordered().title(title)).highlight_symbol("▶ ").highlight_style(Modifier::BOLD);
        frame.render_stateful_widget(list, left, &mut ListState::default().with_selected(current));

        let [stack, alt] = Layout::vertical([Constraint::Percentage(70), Constraint::Percentage(30)]).areas(right);
        let empty = vec![];
        let (items, alt_items) = step.map_or((&view.eval.final_stack, &empty), |s| (&s.stack, &s.altstack));
        frame.render_widget(self.items(items).block(Block::bordered().title(" stack, top first ")), stack);
        frame.render_widget(self.items(alt_items).block(Block::bordered().title(" altstack ")), alt);

        let inside: Vec<_> = view.fragments.iter().filter(|(r, _)| current.is_some_and(|p| r.contains(&p))).collect();
        let mut text: Vec<Line> = inside.iter().map(|(_, f)| Line::from(f.as_str()).dim()).collect();
        if let Some(line) = text.last_mut() {
            *line = Line::from(inside[inside.len() - 1].1.as_str()).bold();
        }
        // The innermost fragments matter most when they do not all fit.
        let text = text.split_off(text.len().saturating_sub(bottom.height.saturating_sub(2) as usize));
        frame.render_widget(Paragraph::new(text).block(Block::bordered().title(" miniscript ")), bottom);
    }

    fn place(&self, view: &View) -> String {
        match (self.at < view.eval.steps.len(), view.eval.error) {
            (true, _) => format!("before step {} of {}", self.at + 1, view.eval.steps.len()),
            (false, 0) => "finished".into(),
            (false, e) => format!("failed with {}", crate::engine::ERRORS.get(e).unwrap_or(&"UNKNOWN_ERROR")),
        }
    }

    fn items(&self, items: &[Vec<u8>]) -> Paragraph<'static> {
        let line = |item: &Vec<u8>| {
            let label = self.outcome.label(item);
            let more = match read_scriptint(item) {
                Ok(n) => format!("  = {n}"),
                Err(_) if item.len() > 8 => format!("  {}", to_hex(item)),
                Err(_) => String::new(),
            };
            Line::from(vec![label.into(), more.dim()])
        };
        Paragraph::new(items.iter().rev().map(line).collect::<Vec<_>>()).wrap(Wrap { trim: false })
    }
}

pub fn run(mut app: App) -> Result<(), String> {
    ratatui::run(|terminal| loop {
        terminal.draw(|frame| app.draw(frame))?;
        if let Event::Key(key) = event::read()? {
            let interrupt = key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL);
            if key.kind != KeyEventKind::Release && (interrupt || !app.key(key.code)) {
                return Ok(());
            }
        }
    })
    .map_err(|e: std::io::Error| e.to_string())
}
