//! Positions in a list, so that moving one entry changes that entry only.

use kr_features::ordered_tree::Position;
use kr_proto::diagnostics::ErrorCode;

pub(crate) fn encode(position: &Position) -> Vec<u8> {
    position
        .digits()
        .iter()
        .flat_map(|digit| digit.to_be_bytes())
        .collect()
}

/// `None` if a newer version wrote something else there.
pub(crate) fn decode(value: &[u8]) -> Option<Position> {
    let (digits, rest) = value.as_chunks::<2>();
    let digits = digits.iter().map(|digit| u16::from_be_bytes(*digit));
    rest.is_empty()
        .then(|| Position::from_digits(digits.collect()).ok())
        .flatten()
}

/// Gives every entry a position that fits the order of the list, and changes as
/// few as possible. Returns the places of those it changed.
pub(crate) fn place(list: &mut [Option<Position>]) -> Result<Vec<usize>, ErrorCode> {
    let kept = in_order(list);
    fill(list, &kept).or_else(|_| fill(list, &vec![false; list.len()]))
}

fn fill(list: &mut [Option<Position>], kept: &[bool]) -> Result<Vec<usize>, ErrorCode> {
    let mut changed = Vec::new();
    let mut last: Option<Position> = None;
    for index in 0..list.len() {
        if !kept[index] {
            let next = (index..list.len()).find(|next| kept[*next]);
            let next = next.and_then(|next| list[next].as_ref());
            list[index] = Some(Position::between(last.as_ref(), next)?);
            changed.push(index);
        }
        last.clone_from(&list[index]);
    }
    Ok(changed)
}

/// Marks the longest series of entries that are already in order.
fn in_order(list: &[Option<Position>]) -> Vec<bool> {
    // For each length, the series that ends lowest, by its last entry.
    let mut ends: Vec<usize> = Vec::new();
    let mut before: Vec<Option<usize>> = vec![None; list.len()];
    for (index, position) in list.iter().enumerate() {
        if position.is_none() {
            continue;
        }
        let length = ends.partition_point(|end| list[*end] < *position);
        before[index] = length.checked_sub(1).map(|length| ends[length]);
        if length == ends.len() {
            ends.push(index);
        } else {
            ends[length] = index;
        }
    }
    let mut kept = vec![false; list.len()];
    let mut next = ends.last().copied();
    while let Some(index) = next {
        kept[index] = true;
        next = before[index];
    }
    kept
}

#[cfg(test)]
mod tests {
    use super::*;

    fn placed(count: usize) -> Vec<Option<Position>> {
        let mut list = vec![None; count];
        assert_eq!(place(&mut list).unwrap().len(), count);
        list
    }

    fn is_sorted(list: &[Option<Position>]) -> bool {
        list.iter().all(Option::is_some) && list.is_sorted_by(|a, b| a < b)
    }

    #[test]
    fn new_entries_fit_between_the_others() {
        let mut list = placed(5);
        assert!(is_sorted(&list));
        for index in [5, 3, 0] {
            list.insert(index, None);
            assert_eq!(place(&mut list).unwrap(), [index]);
            assert!(is_sorted(&list));
        }
    }

    #[test]
    fn a_move_changes_one_entry() {
        for (from, to) in [(0, 9), (9, 0), (2, 6), (6, 2), (3, 4)] {
            let mut list = placed(10);
            let entry = list.remove(from);
            list.insert(to, entry);
            let changed = place(&mut list).unwrap();
            assert!(is_sorted(&list));
            assert_eq!(changed.len(), 1);
        }
    }

    #[test]
    fn equal_positions_are_told_apart() {
        let mut list = placed(3);
        list[1] = list[0].clone();
        list[2] = list[0].clone();
        assert_eq!(place(&mut list).unwrap().len(), 2);
        assert!(is_sorted(&list));
        assert!(place(&mut list).unwrap().is_empty());
    }

    #[test]
    fn a_crowded_list_is_numbered_again() {
        let mut list = vec![
            Some(Position::from_digits(vec![1; 64]).unwrap()),
            None,
            Some(Position::from_digits([vec![1; 63], vec![2]].concat()).unwrap()),
        ];
        assert_eq!(place(&mut list).unwrap(), [0, 1, 2]);
        assert!(is_sorted(&list));
    }

    #[test]
    fn positions_survive_the_trip() {
        for position in placed(300).into_iter().flatten() {
            assert_eq!(decode(&encode(&position)), Some(position));
        }
        for bad in [&[][..], &[1], &[0, 0], &[1, 0, 0, 0], &[1; 130]] {
            assert_eq!(decode(bad), None);
        }
    }
}
