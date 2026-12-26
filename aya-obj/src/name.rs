//! Names of maps and programs.

use std::{
    borrow::Borrow,
    ffi::{CStr, CString, NulError},
    hash::{Hash, Hasher},
    str::FromStr,
};

/// The name of a map or program in an object file.
///
/// Names come from string tables, whose entries end at the first NUL. A name
/// therefore never contains one, and is available both as a [`str`] and as a
/// [`CStr`] for the kernel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Name(CString);

impl Name {
    /// Creates a name from an entry of an ELF or BTF string table.
    pub(crate) fn from_string_table(entry: &str) -> Self {
        entry
            .parse()
            .expect("string table entries end at the first NUL")
    }

    /// Returns the name as a string slice.
    pub fn as_str(&self) -> &str {
        let Self(name) = self;
        name.to_str().expect("names are created from strings")
    }

    /// Returns the name as a C string.
    pub fn as_c_str(&self) -> &CStr {
        let Self(name) = self;
        name
    }
}

impl FromStr for Name {
    type Err = NulError;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        CString::new(name).map(Self)
    }
}

impl From<Name> for String {
    fn from(Name(name): Name) -> Self {
        name.into_string().expect("names are created from strings")
    }
}

// `Borrow` requires the same hash as `str`, which `CString` doesn't have.
impl Hash for Name {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

impl Borrow<str> for Name {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

#[cfg(test)]
mod tests {
    use super::Name;
    use crate::util::HashMap;

    #[test]
    fn map_lookup_by_str() {
        let names = HashMap::from([(Name::from_string_table("foo"), 1)]);
        assert!(names.contains_key("foo"));
        assert!(!names.contains_key("bar"));
    }
}
