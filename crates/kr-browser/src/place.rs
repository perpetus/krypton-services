//! Where in the folder that the user picked the synced data is.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// The user can pick a folder that holds other things too, such as the root of
/// a cloud drive. Then the data goes into a folder of its own.
const NAME: &str = "Krypton Sync";
/// The first part of every key.
const DATA: &str = "k1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Place {
    pub path: PathBuf,
    pub has_data: bool,
}

/// Finds the data, or where it would go. Creates nothing.
pub fn look(folder: &Path) -> io::Result<Place> {
    let is_empty = fs::read_dir(folder)?.next().is_none();
    let inner = folder.join(NAME);
    let known = [folder, &inner]
        .into_iter()
        .find(|path| path.join(DATA).is_dir());
    let is_ours = is_empty || folder.file_name().is_some_and(|name| name == NAME);
    Ok(Place {
        has_data: known.is_some(),
        path: match known {
            Some(path) => path.to_owned(),
            None if is_ours => folder.to_owned(),
            None => inner,
        },
    })
}
