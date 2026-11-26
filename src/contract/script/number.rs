use super::opcode;
#[cfg(not(feature = "std"))]
use crate::alloc_prelude::*;
use crate::primitives::script::Element;

pub fn push_int(script: &mut Vec<u8>, value: u64) {
    if value == 0 {
        script.push(opcode::OP_0);
        return;
    }
    if let Ok(small @ ..=16) = u8::try_from(value) {
        script.push(0x50 + small);
        return;
    }

    let mut bytes = value.to_le_bytes().to_vec();
    while bytes.last() == Some(&0) {
        bytes.pop();
    }
    if bytes.last().is_some_and(|last| last & 0x80 != 0) {
        bytes.push(0);
    }
    script.push(u8::try_from(bytes.len()).expect("u64 script integers use at most 9 bytes"));
    script.extend_from_slice(&bytes);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ScriptItem {
    Opcode,
    Integer(u64),
    OversizedInteger,
    /// A number consensus would refuse as an operand: negative, or not pushed
    /// and encoded minimally.
    NonCanonicalInteger,
}

#[must_use]
fn read_script_int(data: &[u8]) -> u64 {
    let mut bytes = [0u8; 8];
    bytes[..data.len()].copy_from_slice(data);
    u64::from_le_bytes(bytes)
}

/// A push of at most eight bytes, read as Kaspa reads a script number.
fn classify_push(element: &Element<'_>) -> ScriptItem {
    if element.data.len() > 8 {
        ScriptItem::OversizedInteger
    } else if is_minimal_push(element) && is_minimal_non_negative(element.data) {
        ScriptItem::Integer(read_script_int(element.data))
    } else {
        ScriptItem::NonCanonicalInteger
    }
}

/// Whether a push of at most eight bytes uses the opcode consensus requires:
/// `OP_0` for no bytes, `OP_1NEGATE`/`OP_1..=OP_16` for the values they name,
/// and otherwise the direct push of exactly its length.
fn is_minimal_push(element: &Element<'_>) -> bool {
    match element.data {
        [] => element.opcode == opcode::OP_0,
        [1..=16 | 0x81] => false,
        data => usize::from(element.opcode) == data.len(),
    }
}

/// Little-endian sign-magnitude with no redundant high byte, and the sign bit
/// clear. The empty encoding is zero.
fn is_minimal_non_negative(data: &[u8]) -> bool {
    match data {
        [] => true,
        [.., last] if last & 0x80 != 0 => false,
        [.., previous, 0] => previous & 0x80 != 0,
        [0] => false,
        _ => true,
    }
}

/// The element at `position` and the integer it encodes, if any.
pub(super) fn next_script_item(
    script: &[u8],
    position: usize,
) -> Result<(usize, ScriptItem), String> {
    let (element, next) = crate::primitives::script::read_element(script, position)
        .ok_or_else(|| "Truncated script item".to_string())?;
    Ok((next, classify_element(&element)))
}

fn classify_element(element: &Element<'_>) -> ScriptItem {
    match element.opcode {
        _ if element.is_push() => classify_push(element),
        opcode @ opcode::OP_1..=opcode::OP_16 => {
            ScriptItem::Integer(u64::from(opcode - opcode::OP_1 + 1))
        }
        opcode::OP_1NEGATE => ScriptItem::NonCanonicalInteger,
        _ => ScriptItem::Opcode,
    }
}

/// The non-negative integer an element pushes: `OP_0`, `OP_1..=OP_16`, or
/// up to eight little-endian bytes (a trailing zero sign byte is allowed,
/// which a ninth byte needs above `i64::MAX`; dropping it never changes the
/// value). Callers rebuild the script to reject non-minimal encodings.
pub(crate) fn element_integer(element: &Element<'_>) -> Option<u64> {
    match element.opcode {
        _ if element.is_push() => {
            let data = match element.data {
                [value @ .., 0] => value,
                data => data,
            };
            (data.len() <= 8).then(|| read_script_int(data))
        }
        opcode @ opcode::OP_1..=opcode::OP_16 => Some(u64::from(opcode - opcode::OP_1 + 1)),
        _ => None,
    }
}

pub(crate) fn find_preceding_script_integer(
    script: &[u8],
    target_opcode: u8,
) -> Result<Option<u64>, String> {
    let mut position = 0usize;
    let mut previous = ScriptItem::Opcode;
    for _ in 0..script.len() {
        let Some(&current_opcode) = script.get(position) else {
            return Ok(None);
        };
        if current_opcode == target_opcode {
            return match previous {
                ScriptItem::Integer(value) => Ok(Some(value)),
                ScriptItem::OversizedInteger => Err("Script integer exceeds 8 bytes".to_string()),
                ScriptItem::NonCanonicalInteger => {
                    Err("Script integer is negative or not minimally encoded".to_string())
                }
                ScriptItem::Opcode => Ok(None),
            };
        }
        let (next, item) = next_script_item(script, position)?;
        previous = item;
        position = next;
    }
    // Every item is at least one byte, so `script.len()` steps reach the end.
    Ok(None)
}
