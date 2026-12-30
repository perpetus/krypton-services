//! The part of the Protobuf wire encoding that Krypton's records use.
//!
//! Every record has its own reader, so nesting is as deep as its schema and no
//! deeper. Readers see a record only after its envelope was authenticated. They
//! are still strict: a field that may appear once must not appear twice, and a
//! number must fit its type.

use crate::diagnostics::ErrorCode;

const VARINT: u8 = 0;
const FIXED64: u8 = 1;
const LENGTH: u8 = 2;
const FIXED32: u8 = 5;
const MAX_FIELD: u64 = (1 << 29) - 1;
const MAX_VARINT: usize = 10;

/// Builds one record. Fields go out in the order they are written.
#[derive(Default)]
pub struct Writer(Vec<u8>);

impl Writer {
    pub fn new() -> Self {
        Self::default()
    }

    /// For a record with secrets in it. As long as it fits, no part of it is left
    /// behind in memory that the writer outgrew.
    pub fn with_capacity(size: usize) -> Self {
        Self(Vec::with_capacity(size))
    }

    pub fn finish(self) -> Vec<u8> {
        self.0
    }

    /// Zero is the default and takes no space.
    pub fn uint(&mut self, field: u32, value: u64) {
        if value != 0 {
            self.tag(field, VARINT);
            self.varint(value);
        }
    }

    /// Nothing is the default and takes no space.
    pub fn bytes(&mut self, field: u32, value: &[u8]) {
        if !value.is_empty() {
            self.present(field, value);
        }
    }

    /// A value whose presence matters: an optional field or a list element.
    pub fn present(&mut self, field: u32, value: &[u8]) {
        self.tag(field, LENGTH);
        self.varint(value.len() as u64);
        self.0.extend_from_slice(value);
    }

    pub fn message(&mut self, field: u32, write: impl FnOnce(&mut Self)) {
        self.tag(field, LENGTH);
        self.prefixed(write);
    }

    pub fn packed(&mut self, field: u32, values: impl IntoIterator<Item = u64>) {
        let mut values = values.into_iter().peekable();
        if values.peek().is_some() {
            self.tag(field, LENGTH);
            self.prefixed(|list| values.for_each(|value| list.varint(value)));
        }
    }

    fn tag(&mut self, field: u32, wire: u8) {
        self.varint(u64::from(field) << 3 | u64::from(wire));
    }

    fn varint(&mut self, value: u64) {
        let (digits, size) = varint(value);
        self.0.extend_from_slice(&digits[..size]);
    }

    /// The size is known only after the content, so it is inserted in front.
    fn prefixed(&mut self, write: impl FnOnce(&mut Self)) {
        let start = self.0.len();
        write(self);
        let (digits, size) = varint((self.0.len() - start) as u64);
        self.0.splice(start..start, digits[..size].iter().copied());
    }
}

fn varint(mut value: u64) -> ([u8; MAX_VARINT], usize) {
    let mut digits = [0; MAX_VARINT];
    let mut size = 0;
    loop {
        digits[size] = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            return (digits, size + 1);
        }
        digits[size] |= 0x80;
        size += 1;
    }
}

#[derive(Clone, Copy)]
enum Value<'a> {
    Number(u64),
    Bytes(&'a [u8]),
    /// A width that no record uses. Kept so that newer fields can be skipped.
    Fixed,
}

#[derive(Clone, Copy)]
pub struct Field<'a> {
    pub number: u32,
    value: Value<'a>,
}

impl<'a> Field<'a> {
    pub fn uint(self) -> Result<u64, ErrorCode> {
        match self.value {
            Value::Number(value) => Ok(value),
            _ => Err(ErrorCode::ProtoBody),
        }
    }

    pub fn uint32(self) -> Result<u32, ErrorCode> {
        u32::try_from(self.uint()?).map_err(|_| ErrorCode::ProtoBody)
    }

    /// The bytes of a string, byte or message field.
    pub fn bytes(self) -> Result<&'a [u8], ErrorCode> {
        match self.value {
            Value::Bytes(value) => Ok(value),
            _ => Err(ErrorCode::ProtoBody),
        }
    }

    pub fn array<const N: usize>(self) -> Result<[u8; N], ErrorCode> {
        self.bytes()?.try_into().map_err(|_| ErrorCode::ProtoBody)
    }

    /// Appends numbers in either list encoding, up to `maximum` in all.
    pub fn numbers(self, list: &mut Vec<u64>, maximum: usize) -> Result<(), ErrorCode> {
        let mut push = |value| {
            if list.len() == maximum {
                return Err(ErrorCode::ProtoBody);
            }
            list.push(value);
            Ok(())
        };
        match self.value {
            Value::Number(value) => push(value),
            Value::Bytes(mut rest) => {
                while !rest.is_empty() {
                    push(read_varint(&mut rest)?)?;
                }
                Ok(())
            }
            Value::Fixed => Err(ErrorCode::ProtoBody),
        }
    }
}

/// Fills a field that may appear once.
pub fn once<T>(slot: &mut Option<T>, value: T) -> Result<(), ErrorCode> {
    match slot.replace(value) {
        None => Ok(()),
        Some(_) => Err(ErrorCode::ProtoBody),
    }
}

/// A field that every version of the record writes.
pub fn required<T>(slot: Option<T>) -> Result<T, ErrorCode> {
    slot.ok_or(ErrorCode::ProtoBody)
}

/// Appends to a repeated field with room for `maximum` elements.
pub fn push<T>(list: &mut Vec<T>, value: T, maximum: usize) -> Result<(), ErrorCode> {
    if list.len() == maximum {
        return Err(ErrorCode::ProtoBody);
    }
    list.push(value);
    Ok(())
}

/// The fields of one message, in the order they were written. Skip the numbers
/// you don't know: they survive in the original envelope.
pub struct Fields<'a> {
    rest: &'a [u8],
}

impl<'a> Fields<'a> {
    pub fn new(message: &'a [u8]) -> Self {
        Self { rest: message }
    }

    fn read(&mut self) -> Result<Field<'a>, ErrorCode> {
        let tag = read_varint(&mut self.rest)?;
        let number = tag >> 3;
        if number == 0 || number > MAX_FIELD {
            return Err(ErrorCode::ProtoBody);
        }
        let value = match (tag & 7) as u8 {
            VARINT => Value::Number(read_varint(&mut self.rest)?),
            LENGTH => {
                let size = usize::try_from(read_varint(&mut self.rest)?)
                    .map_err(|_| ErrorCode::ProtoBody)?;
                Value::Bytes(take(&mut self.rest, size)?)
            }
            FIXED64 => take(&mut self.rest, 8).map(|_| Value::Fixed)?,
            FIXED32 => take(&mut self.rest, 4).map(|_| Value::Fixed)?,
            _ => return Err(ErrorCode::ProtoBody),
        };
        Ok(Field {
            number: number as u32,
            value,
        })
    }
}

impl<'a> Iterator for Fields<'a> {
    type Item = Result<Field<'a>, ErrorCode>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let field = self.read();
        if field.is_err() {
            self.rest = &[];
        }
        Some(field)
    }
}

fn take<'a>(rest: &mut &'a [u8], size: usize) -> Result<&'a [u8], ErrorCode> {
    let (value, tail) = rest.split_at_checked(size).ok_or(ErrorCode::ProtoBody)?;
    *rest = tail;
    Ok(value)
}

fn read_varint(rest: &mut &[u8]) -> Result<u64, ErrorCode> {
    let mut value = 0;
    for (index, &byte) in rest.iter().enumerate().take(MAX_VARINT) {
        // The tenth byte holds only the top bit of a 64-bit number.
        if index == MAX_VARINT - 1 && byte > 1 {
            break;
        }
        value |= u64::from(byte & 0x7f) << (7 * index);
        if byte & 0x80 == 0 {
            *rest = &rest[index + 1..];
            return Ok(value);
        }
    }
    Err(ErrorCode::ProtoBody)
}
