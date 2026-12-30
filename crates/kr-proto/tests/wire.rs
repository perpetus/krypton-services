//! The strict subset of Protobuf that records use.

use kr_proto::diagnostics::ErrorCode;
use kr_proto::wire::{Field, Fields, Writer, once};

fn all(message: &[u8]) -> Result<Vec<Field<'_>>, ErrorCode> {
    Fields::new(message).collect()
}

fn single(message: &[u8]) -> Field<'_> {
    let fields = all(message).unwrap();
    assert_eq!(fields.len(), 1);
    fields[0]
}

#[test]
fn numbers_come_back() {
    let edges = (0..64).flat_map(|bit| [1 << bit, (1 << bit) - 1, u64::MAX >> bit]);
    for value in edges.filter(|value| *value != 0) {
        let mut record = Writer::new();
        record.uint(3, value);
        let record = record.finish();
        let field = single(&record);
        assert_eq!((field.number, field.uint()), (3, Ok(value)));
        assert_eq!(field.uint32().is_ok(), u32::try_from(value).is_ok());
        assert_eq!(field.bytes(), Err(ErrorCode::ProtoBody));
    }
}

#[test]
fn defaults_take_no_space_unless_presence_matters() {
    let mut record = Writer::new();
    record.uint(1, 0);
    record.bytes(2, b"");
    record.packed(3, []);
    assert!(record.finish().is_empty());
    let mut record = Writer::new();
    record.present(2, b"");
    assert_eq!(single(&record.finish()).bytes(), Ok(&b""[..]));
}

#[test]
fn nested_messages_and_lists_come_back() {
    // Longer than 127 bytes, so that the size in front needs a second byte.
    let text = [7; 300];
    let numbers = [0, 1, 300, u64::MAX];
    let mut record = Writer::new();
    record.message(1, |outer| outer.message(2, |inner| inner.present(3, &text)));
    record.packed(4, numbers);
    record.uint(4, 9);
    let record = record.finish();
    let fields = all(&record).unwrap();
    let outer = single(fields[0].bytes().unwrap());
    assert_eq!(single(outer.bytes().unwrap()).bytes(), Ok(&text[..]));

    // Both list encodings, in one field.
    let mut list = Vec::new();
    for field in &fields[1..] {
        field.numbers(&mut list, 5).unwrap();
    }
    assert_eq!(list, [0, 1, 300, u64::MAX, 9]);
    let mut list = Vec::new();
    assert_eq!(fields[1].numbers(&mut list, 3), Err(ErrorCode::ProtoBody));
}

#[test]
fn malformed_messages_are_refused() {
    let malformed: [&[u8]; 11] = [
        &[0x00, 0x00],       // field zero
        &[0x0b],             // a group starts
        &[0x0c],             // a group ends
        &[0x0e, 0x00],       // no such type
        &[0x08],             // a number is missing
        &[0x08, 0x80],       // a number breaks off
        &[0x0a, 0x02, 0x01], // bytes break off
        &[0x09, 1, 2, 3, 4, 5, 6, 7],
        &[0x0d, 1, 2, 3],
        // More than 64 bits, and more than ten digits.
        &[0x08, 255, 255, 255, 255, 255, 255, 255, 255, 255, 2],
        &[0x08, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 0],
    ];
    for message in malformed {
        assert!(all(message).is_err(), "{message:?}");
    }
    let mut size = vec![0x0a];
    size.extend([255; 9]);
    size.push(1);
    assert!(all(&size).is_err());
}

#[test]
fn fields_of_unused_types_can_be_skipped() {
    let message = [0x09, 1, 2, 3, 4, 5, 6, 7, 8, 0x0d, 1, 2, 3, 4, 0x10, 5];
    let fields = all(&message).unwrap();
    assert_eq!(fields.len(), 3);
    assert!(fields[0].uint().is_err() && fields[1].bytes().is_err());
    assert_eq!(fields[2].uint(), Ok(5));
}

#[test]
fn a_single_field_may_not_repeat() {
    let mut slot = None;
    once(&mut slot, 1).unwrap();
    assert_eq!(once(&mut slot, 1), Err(ErrorCode::ProtoBody));
}

#[test]
fn any_input_is_read_without_a_panic() {
    let mut state = 1_u64;
    for size in 0..4000 {
        let input: Vec<u8> = (0..size % 40)
            .map(|_| {
                state = state.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
                (state >> 33) as u8
            })
            .collect();
        for field in Fields::new(&input).flatten() {
            _ = (field.uint(), field.bytes(), field.array::<4>());
            _ = field.numbers(&mut Vec::new(), 8);
        }
    }
}
