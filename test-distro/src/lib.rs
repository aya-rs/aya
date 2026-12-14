use std::path::Path;

use anyhow::Context as _;

#[derive(Clone, Copy)]
pub enum Compression {
    None,
    Gzip,
    Xz,
    Zstd,
}

/// Splits a kernel module's file name into the module name and the
/// compression of its contents, or returns `None` if the file is not a kernel
/// module.
pub fn parse_module_file_name(file_name: &str) -> Option<(&str, Compression)> {
    let (name, compression) = match file_name.rsplit_once('.') {
        Some((name, "gz")) => (name, Compression::Gzip),
        Some((name, "xz")) => (name, Compression::Xz),
        Some((name, "zst")) => (name, Compression::Zstd),
        _ => (file_name, Compression::None),
    };
    name.strip_suffix(".ko").map(|name| (name, compression))
}

/// The VM stores kernel modules directly in `/lib/modules`.
pub fn resolve_modules_dir() -> anyhow::Result<&'static str> {
    let modules_dir = "/lib/modules";
    let stat = std::fs::metadata(modules_dir).with_context(|| format!("stat(): {modules_dir}"))?;
    anyhow::ensure!(stat.is_dir(), "{modules_dir} is not a directory");
    Ok(modules_dir)
}

pub fn read_to_end(path: &Path, compression: Compression) -> anyhow::Result<Vec<u8>> {
    use std::io::Read as _;

    let mut f = std::fs::File::open(path).context("open()")?;

    let mut contents = Vec::new();

    match compression {
        #[expect(
            clippy::verbose_file_reads,
            reason = "https://github.com/rust-lang/rust-clippy/issues/8051"
        )]
        Compression::None => f.read_to_end(&mut contents),
        Compression::Gzip => {
            reserve_decompressed_capacity(&mut contents, &f)?;
            flate2::read::GzDecoder::new(f).read_to_end(&mut contents)
        }
        Compression::Xz => {
            cfg_select! {
                feature = "xz2" => {
                    reserve_decompressed_capacity(&mut contents, &f)?;
                    xz2::read::XzDecoder::new(f).read_to_end(&mut contents)
                }
                _ => anyhow::bail!("cannot read {} without xz2 feature", path.display()),
            }
        }
        Compression::Zstd => {
            cfg_select! {
                feature = "zstd" => {
                    reserve_decompressed_capacity(&mut contents, &f)?;
                    zstd::stream::read::Decoder::new(f)
                        .context("zstd decoder")?
                        .read_to_end(&mut contents)
                }
                _ => anyhow::bail!("cannot read {} without zstd feature", path.display()),
            }
        }
    }
    .context("read_to_end()")?;

    Ok(contents)
}

fn reserve_decompressed_capacity(
    contents: &mut Vec<u8>,
    file: &std::fs::File,
) -> anyhow::Result<()> {
    let stat = file.metadata().context("metadata()")?;
    let len = usize::try_from(stat.len())
        .ok()
        .and_then(|len| len.checked_mul(2))
        .ok_or_else(|| anyhow::anyhow!("2 * {stat:?}.len() is too large to fit in a usize"))?;
    contents.reserve(len);
    Ok(())
}
