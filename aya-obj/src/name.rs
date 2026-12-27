//! Names in object files.

use std::{
    borrow::Borrow,
    ffi::{CStr, CString},
    fmt,
    hash::{Hash, Hasher},
};

/// Removes the suffix that distinguishes the flavors of a type.
///
/// The suffix starts at the last three underscores that have another character
/// on each side, as in libbpf [1].
///
/// [1]: https://github.com/torvalds/linux/blob/7d0a66e4b/tools/lib/bpf/libbpf.c#L5614-L5636
pub(crate) fn flavorless_name(name: &[u8]) -> &[u8] {
    name.windows(5)
        .rposition(|window| {
            matches!(window, [before, b'_', b'_', b'_', after] if *before != b'_' && *after != b'_')
        })
        .map_or(name, |before| &name[..=before])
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
    use rstest::rstest;

    use super::{Name, flavorless_name};
    use crate::util::HashMap;

    #[rstest]
    #[case::none(b"foo", b"foo")]
    #[case::one(b"foo___v2", b"foo")]
    #[case::last(b"foo___bar___v2", b"foo___bar")]
    #[case::four_underscores(b"foo____bar", b"foo____bar")]
    #[case::no_name(b"___v2", b"___v2")]
    #[case::no_flavor(b"foo___", b"foo___")]
    #[case::shortest(b"a___b", b"a")]
    fn flavorless(#[case] name: &[u8], #[case] expected: &[u8]) {
        assert_eq!(flavorless_name(name), expected);
    }

    #[test]
    fn map_lookup_by_bytes() {
        let names = HashMap::from([(Name::from(c"foo\xff"), 1)]);
        assert!(names.contains_key(b"foo\xff".as_slice()));
        assert!(!names.contains_key(b"foo".as_slice()));
    }
}
