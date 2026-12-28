//! Script assembly: opcode names as Bitcoin Core prints them, a parser, and a disassembler.

use bitcoin::script::{read_scriptint, write_scriptint, Builder, Instruction, PushBytesBuf};
use bitcoin::{Opcode, Script, ScriptBuf};

/// Core's name for an opcode, without the `OP_` prefix.
pub fn op_name(op: u8) -> String {
    match op {
        0x00 => "0".into(),
        0x4f => "-1".into(),
        0x51..=0x60 => (op - 0x50).to_string(),
        0xb1 => "CHECKLOCKTIMEVERIFY".into(),
        0xb2 => "CHECKSEQUENCEVERIFY".into(),
        _ => Opcode::from(op).to_string().trim_start_matches("OP_").into(),
    }
}

/// Opcode for a name such as `OP_CHECKSIG`, `CHECKSIG`, `CSV`, `OP_1` or `TRUE`.
pub fn op_code(name: &str) -> Option<u8> {
    let bare = name.strip_prefix("OP_").unwrap_or(name);
    match bare {
        "FALSE" => return Some(0x00),
        "TRUE" => return Some(0x51),
        "1NEGATE" => return Some(0x4f),
        "CLTV" => return Some(0xb1),
        "CSV" => return Some(0xb2),
        _ => {}
    }
    // Numbers are opcodes only when spelled OP_n; a bare `5` is a number for the caller to push.
    if bare.parse::<i64>().is_ok() {
        let n = bare.parse::<u8>().ok().filter(|n| *n <= 16 && bare != name)?;
        return Some(if n == 0 { 0 } else { 0x50 + n });
    }
    std::iter::once(0x50).chain(0x61..=0xba).find(|b| op_name(*b) == bare)
}

/// A decimal number, as scripts and witnesses may contain them.
fn number(token: &str) -> Result<Option<i64>, String> {
    match token.parse::<i64>() {
        // Five bytes are the most that any opcode reads as a number.
        Ok(n) if n.unsigned_abs() >= 1 << 39 => Err(format!("`{token}` is too large for a number; write other data as <hex>")),
        n => Ok(n.ok()),
    }
}

/// Witness items written like a script, such as `2 3 <sig:hot> <>`. Numbers become `<hex>`.
pub fn witness_items(text: &str) -> Result<Vec<String>, String> {
    let item = |token: &str| {
        if let Some(n) = number(token)? {
            let mut bytes = [0; 8];
            let length = write_scriptint(&mut bytes, n);
            return Ok(format!("<{}>", to_hex(&bytes[..length])));
        }
        if token.starts_with('<') && token.ends_with('>') {
            return Ok(token.to_string());
        }
        Err(format!("`{token}`: a witness has numbers, <hex>, <sig:key>, <pk:key>, <preimage:name>, or <> for empty"))
    };
    text.split_whitespace().map(item).collect()
}

/// Parse `OP_IF 144 CSV DROP <hex> @hot CHECKSIG ENDIF`, or a whole script as `0x` and hex. `name` resolves
/// `@...` tokens to bytes.
pub fn parse(asm: &str, name: impl Fn(&str) -> Result<Vec<u8>, String>) -> Result<ScriptBuf, String> {
    if asm.trim().starts_with("0x") {
        return from_hex(asm.trim()).map(ScriptBuf::from);
    }
    let mut b = Builder::new();
    for token in asm.split_whitespace() {
        let data = if token.starts_with('@') {
            name(token)?
        } else if let Some(hex) = token.strip_prefix('<').and_then(|t| t.strip_suffix('>')) {
            from_hex(hex)?
        } else if let Some(n) = number(token)? {
            b = b.push_int(n);
            continue;
        } else {
            b = b.push_opcode(op_code(token).ok_or_else(|| format!("unknown opcode `{token}`"))?.into());
            continue;
        };
        b = b.push_slice(PushBytesBuf::try_from(data).map_err(|_| format!("`{token}` is too long to push"))?);
    }
    Ok(b.into_script())
}

/// One string per opcode, so the index matches the tracer's opcode position. `label` may replace
/// pushed data with something readable.
pub fn disassemble(script: &Script, label: impl Fn(&[u8]) -> Option<String>) -> Vec<String> {
    let mut out = vec![];
    for instruction in script.instructions() {
        out.push(match instruction {
            Ok(Instruction::Op(op)) => op_name(op.to_u8()),
            Ok(Instruction::PushBytes(b)) if b.is_empty() => "0".into(),
            Ok(Instruction::PushBytes(b)) => match label(b.as_bytes()) {
                Some(l) => l,
                None => match read_scriptint(b.as_bytes()) {
                    Ok(n) => n.to_string(),
                    Err(_) => format!("<{}>", to_hex(b.as_bytes())),
                },
            },
            Err(e) => {
                out.push(format!("[{e}]"));
                break;
            }
        });
    }
    out
}

pub fn to_hex(bytes: &[u8]) -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() }

pub fn from_hex(s: &str) -> Result<Vec<u8>, String> {
    let digits = s.strip_prefix("0x").unwrap_or(s);
    if !digits.len().is_multiple_of(2) || !digits.is_ascii() {
        return Err(format!("`{s}` is not hex"));
    }
    (0..digits.len()).step_by(2).map(|i| u8::from_str_radix(&digits[i..i + 2], 16)).collect::<Result<_, _>>()
        .map_err(|_| format!("`{s}` is not hex"))
}
