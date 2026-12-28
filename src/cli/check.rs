//! Commands that need nothing but the file: `test`, `fuzz`, `debug` and `snapshot`.

use super::args::Select;
use bitcoin::Amount;
use satkiln::{
    debug::{self, App},
    node::Node,
    search::{self, to_toml, Search},
    send,
    spec::{self, Lock, Never, Outcome, Spec, Spend},
};
use std::{io::IsTerminal, path::{Path, PathBuf}};

pub struct File {
    name: String,
    spec: Spec,
    lock: Lock,
}

impl Select {
    /// All `*.kiln.toml` under the paths, sorted. A path that yields nothing is an error, not a silent pass.
    fn load(&self) -> Result<Vec<File>, String> {
        fn walk(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
            for entry in std::fs::read_dir(dir)? {
                let path = entry?.path();
                let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
                if path.is_dir() && !path.is_symlink() {
                    if !name.starts_with('.') && name != "target" && name != "node_modules" {
                        walk(&path, out)?;
                    }
                } else if name.ends_with(".kiln.toml") {
                    out.push(path);
                }
            }
            Ok(())
        }
        let here = [PathBuf::from(".")];
        let mut found = vec![];
        for path in if self.paths.is_empty() { &here[..] } else { &self.paths } {
            let before = found.len();
            if path.is_dir() {
                walk(path, &mut found).map_err(|e| format!("{}: {e}", path.display()))?;
            } else {
                found.push(path.clone());
            }
            if found.len() == before {
                return Err(format!("no *.kiln.toml files in {}", path.display()));
            }
        }
        found.sort();
        found.dedup();
        let mut files = vec![];
        for path in found {
            let name = path.strip_prefix(".").unwrap_or(&path).display().to_string();
            let spec = Spec::load(&path).map_err(|e| format!("{name}: {e}"))?;
            let lock = spec.lock().map_err(|e| format!("{name}: {e}"))?;
            files.push(File { name, spec, lock });
        }
        if !files.iter().any(|f| self.spends(f).next().is_some() || self.nevers(f).next().is_some()) {
            return Err("the filter matches no test".into());
        }
        Ok(files)
    }

    fn spends<'a>(&'a self, file: &'a File) -> impl Iterator<Item = &'a Spend> {
        file.spec.spend.iter().filter(|s| self.matches(&s.name))
    }

    fn nevers<'a>(&'a self, file: &'a File) -> impl Iterator<Item = &'a Never> {
        file.spec.never.iter().filter(|n| self.matches(&n.name))
    }

    fn matches(&self, name: &str) -> bool { self.filter.as_ref().is_none_or(|f| name.contains(f)) }
}

pub fn run(file: &File, spend: &Spend) -> Result<Outcome, String> {
    spec::run(&file.lock, spend, Amount::from_sat(file.spec.amount))
}

pub fn test(select: &Select, policy: Option<&Path>, verbose: bool, json: bool) -> Result<bool, String> {
    let files = select.load()?;
    let node = policy.map(Node::temporary).transpose()?;
    let (mut passed, mut failed, mut skipped, mut report, mut nevers) = (0, 0, 0, vec![], vec![]);
    for file in &files {
        if !json {
            println!("{}", file.name);
            for w in &file.lock.warnings {
                println!("  warning: Miniscript does not consider this safe: {w}");
            }
        }
        for spend in select.spends(file) {
            let outcome = run(file, spend);
            let mut pass = outcome.as_ref().is_ok_and(|o| o.result() == spend.expect);
            // Only a spend that consensus accepts has a chance with a node.
            let relay = match &node {
                Some(node) if pass && spend.expect == "ok" => {
                    Some(node.policy(&file.lock, spend, Amount::from_sat(file.spec.amount))?)
                }
                _ => None,
            };
            let wanted = spend.policy.as_deref().unwrap_or("ok");
            match &relay {
                Some(Ok(answer)) => pass = if wanted == "ok" { answer == "ok" } else { answer.contains(wanted) },
                Some(Err(_)) => skipped += 1,
                None => {}
            }
            *(if pass { &mut passed } else { &mut failed }) += 1;
            if json {
                let o = outcome.as_ref().ok();
                report.push(serde_json::json!({
                    "file": file.name, "name": spend.name, "pass": pass, "expect": spend.expect,
                    "result": o.map(|o| o.result()), "inferred": o.map(|o| o.verdict.inferred),
                    "policy": relay.as_ref().and_then(|r| r.as_ref().ok()),
                    "policy_skipped": relay.as_ref().and_then(|r| r.as_ref().err()),
                    "error": outcome.as_ref().err(), "path": o.map(|o| &o.built.path),
                    "weight": o.map(|o| o.built.tx.weight().to_wu()), "trace": o.map(|o| o.trace()),
                }));
                continue;
            }
            let mark = if pass { "PASS" } else { "FAIL" };
            let o = match &outcome {
                Err(e) => {
                    println!("  {mark}  {}\n        {e}", spend.name);
                    continue;
                }
                Ok(o) => o,
            };
            let inferred = if o.verdict.inferred { " (inferred)" } else { "" };
            let via = if o.built.path.is_empty() { String::new() } else { format!("  via {}", o.built.path) };
            println!("  {mark}  {}  [{}{inferred}, {} vB]{via}", spend.name, o.result(), o.built.tx.vsize());
            let as_expected = o.result() == spend.expect;
            if !as_expected {
                println!("        expected {}, got {}", spend.expect, o.result());
            }
            if verbose || !as_expected {
                o.trace().iter().for_each(|line| println!("        {line}"));
            }
            match &relay {
                Some(Ok(answer)) if !pass => {
                    println!("        valid by consensus, but the node's answer is `{answer}`; expected `{wanted}`");
                }
                Some(Ok(answer)) if verbose || answer != "ok" => println!("        node: {answer}"),
                Some(Err(why)) => println!("        node not asked: {why}"),
                _ => {}
            }
        }
        for never in select.nevers(file) {
            let found = search::never(&file.spec, &file.lock, never, send::SEARCH_LIMIT)
                .map_err(|e| format!("{}: {}: {e}", file.name, never.name))?;
            let pass = found.is_safe(&file.lock);
            *(if pass { &mut passed } else { &mut failed }) += 1;
            if json {
                nevers.push(serde_json::json!({
                    "file": file.name, "name": never.name, "pass": pass, "tried": found.tried,
                    "finished": found.finished, "attack": found.attack.as_ref().map(|(s, _)| to_toml(s)),
                }));
                continue;
            }
            println!("  {}  {}  [never, {}]", if pass { "PASS" } else { "FAIL" }, never.name, tried(&found, &file.lock));
            show_attack(&found, verbose);
        }
    }
    if json {
        println!("{}", serde_json::json!({ "passed": passed, "failed": failed, "spends": report, "nevers": nevers }));
        return Ok(failed == 0);
    }
    println!("\n{passed} passed, {failed} failed");
    println!("checked: consensus{}", match (&node, skipped) {
        (None, _) => ". Not checked: relay policy (use --policy)".to_string(),
        (Some(_), 0) => ", relay policy, timelocks on a chain".to_string(),
        (Some(_), n) => format!(", relay policy, timelocks on a chain, except {n} the node could not be asked about"),
    });
    Ok(failed == 0)
}

/// What was done to look for an attack, without claiming more than that.
pub fn tried(found: &Search, lock: &Lock) -> String {
    let analysis = if lock.descriptor.is_some() { "Miniscript analysis and " } else { "" };
    let end = if found.finished { "" } else { ", stopped at the limit" };
    format!("{analysis}{} witnesses{end}", found.tried)
}

pub fn show_attack(found: &Search, verbose: bool) {
    let Some((spend, outcome)) = &found.attack else { return };
    println!("        this spend works; add it to the file to look into it:");
    to_toml(spend).lines().for_each(|line| println!("          {line}"));
    if verbose {
        outcome.trace().iter().for_each(|line| println!("        {line}"));
    }
}

pub fn fuzz(select: &Select, limit: usize) -> Result<bool, String> {
    let (mut needed, mut findings, mut spends) = (0, 0, 0);
    for file in &select.load()? {
        println!("{}", file.name);
        for spend in select.spends(file).filter(|s| s.expect == "ok") {
            let show = |e| format!("{}: {}: {e}", file.name, spend.name);
            let result = run(file, spend).map_err(show)?.result();
            if result != "ok" {
                return Err(show(format!("fails with {result}; fix the tests first")));
            }
            spends += 1;
            println!("  {}", spend.name);
            for (what, found) in search::ingredients(&file.spec, &file.lock, spend, limit).map_err(show)? {
                let safe = found.is_safe(&file.lock);
                *(if safe { &mut needed } else { &mut findings }) += 1;
                let verdict = match (&found.attack, safe) {
                    (Some(_), _) => "NOT NEEDED",
                    (None, true) => "needed",
                    (None, false) => "UNKNOWN",
                };
                println!("    {verdict:<10}  {what}  [{}]", tried(&found, &file.lock));
                show_attack(&found, false);
            }
        }
    }
    if spends == 0 {
        return Err("no selected spend is expected to be ok, so there is nothing to take apart".into());
    }
    println!("\n{needed} needed, {findings} not needed or unknown");
    Ok(findings == 0)
}

pub fn named<'a>(spec: &'a Spec, file: &Path, name: &str) -> Result<&'a Spend, String> {
    spec.spend.iter().find(|s| s.name == name).ok_or_else(|| {
        let names: Vec<_> = spec.spend.iter().map(|s| format!("\n  {}", s.name)).collect();
        format!("no spend \"{name}\" in {}; there are:{}", file.display(), names.concat())
    })
}

pub fn debug(path: &Path, name: &str) -> Result<bool, String> {
    let spec = Spec::load(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let (lock, spend) = (spec.lock()?, named(&spec, path, name)?);
    let outcome = spec::run(&lock, spend, Amount::from_sat(spec.amount))?;
    in_terminal(App::new(&spec, &lock, spend, &outcome))
}

pub fn in_terminal(app: App) -> Result<bool, String> {
    if !std::io::stdout().is_terminal() {
        return Err("debug needs a terminal; `satkiln test -v --filter NAME`, or `satkiln run` without --debug, prints the same steps".into());
    }
    debug::run(app).map(|()| true)
}

pub fn snapshot(select: &Select, check: bool, path: &Path) -> Result<bool, String> {
    let mut lines = vec![];
    for file in &select.load()? {
        for spend in select.spends(file).filter(|s| s.expect == "ok") {
            let o = run(file, spend).map_err(|e| format!("{}: {}: {e}", file.name, spend.name))?;
            if !o.verdict.is_ok() {
                return Err(format!("{}: {}: fails with {}; fix the tests first", file.name, spend.name, o.result()));
            }
            lines.push((format!("{}: {}", file.name, spend.name), o.built.tx.weight().to_wu()));
        }
    }
    if !check {
        let text: String = lines.iter().map(|(name, wu)| format!("{wu:>7} WU  {name}\n")).collect();
        std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))?;
        println!("{} weights written to {}", lines.len(), path.display());
        return Ok(true);
    }
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut old: std::collections::BTreeMap<&str, u64> = text
        .lines()
        .map(|l| l.split_once(" WU  ").and_then(|(wu, name)| Some((name, wu.trim().parse().ok()?))))
        .collect::<Option<_>>()
        .ok_or_else(|| format!("{}: not a snapshot file", path.display()))?;
    let mut same = true;
    for (name, now) in &lines {
        let change = match old.remove(name.as_str()) {
            Some(before) if before == *now => continue,
            Some(before) => format!("{before} -> {now} WU ({:+})", *now as i64 - before as i64),
            None => format!("{now} WU, new"),
        };
        println!("{name}: {change}");
        same = false;
    }
    // With a filter or explicit paths, spends outside the selection are not missing.
    if select.filter.is_none() && select.paths.is_empty() {
        for name in old.keys() {
            println!("{name}: gone");
            same = false;
        }
    }
    println!("{}", if same { "weights unchanged" } else { "weights changed; run `satkiln snapshot` to accept" });
    Ok(same)
}
