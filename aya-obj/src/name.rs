//! Names in object files.

use std::{
    borrow::Borrow,
    ffi::{CStr, CString},
    fmt,
    hash::{Hash, Hasher},
};

/// Removes the suffix that distinguishes the flavors of a type.
pub(crate) fn flavorless_name(name: &[u8]) -> &[u8] {
    const SEPARATOR: &[u8] = b"___";
    name.windows(SEPARATOR.len())
        .position(|window| window == SEPARATOR)
        .map_or(name, |end| &name[..end])
}

/// Returns `name` escaped, for errors.
pub(crate) fn escape_name(name: &CStr) -> String {
    name.to_bytes().escape_ascii().to_string()
}

/// The name of a map, program, function or section in an object file.
///
/// Names come from string tables, whose entries end at the first NUL. ELF and
/// BTF allow any other byte, so a name isn't necessarily UTF-8.
///
/// Maps keyed by names can be searched by bytes. Names are displayed with
/// [`u8::escape_ascii`], so that different names never look the same.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Name(CString);

impl Name {
    /// Creates a name from an entry of an ELF string table.
    pub(crate) fn from_string_table(entry: &[u8]) -> Self {
        let name = CString::new(entry).expect("string table entries end at the first NUL");
        Self(name)
    }

    /// Returns the name as a C string.
    pub fn as_c_str(&self) -> &CStr {
        let Self(name) = self;
        name
    }

    /// Returns the name without the suffix that distinguishes the flavors of a
    /// type, or `None` if it has none.
    pub(crate) fn flavorless(&self) -> Option<Self> {
        let name = self.to_bytes();
        let essential = flavorless_name(name);
        (essential != name).then(|| Self::from_string_table(essential))
    }

    /// Returns the name without its terminating NUL.
    pub fn to_bytes(&self) -> &[u8] {
        let Self(name) = self;
        name.to_bytes()
    }
}

impl From<CString> for Name {
    fn from(name: CString) -> Self {
        Self(name)
    }
}

impl From<&CStr> for Name {
    fn from(name: &CStr) -> Self {
        Self(name.to_owned())
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.to_bytes().escape_ascii().fmt(f)
    }
}

// `Borrow` requires the same hash as `[u8]`, which `CString` doesn't have.
impl Hash for Name {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.to_bytes().hash(state);
    }
}

impl Borrow<[u8]> for Name {
    fn borrow(&self) -> &[u8] {
        self.to_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::Name;
    use crate::util::HashMap;

    #[test]
    fn map_lookup_by_bytes() {
        let names = HashMap::from([(Name::from(c"foo\xff"), 1)]);
        assert!(names.contains_key(b"foo\xff".as_slice()));
        assert!(!names.contains_key(b"foo".as_slice()));
    }
}
