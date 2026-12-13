#![expect(clippy::print_stdout, reason = "xtask is a CLI tool")]
#![expect(clippy::use_debug, reason = "debug output aids troubleshooting")]

use std::{
    collections::HashSet,
    ffi::{OsStr, OsString},
    fmt::{Debug, Display},
    fs, io,
    path::{self, Path, PathBuf},
};

use anyhow::{Context as _, Result, anyhow, bail};
use futures::future;

pub(crate) struct KernelPackage {
    pub(crate) base: PathBuf,
    pub(crate) kernel_image: PathBuf,
    pub(crate) config: PathBuf,
    pub(crate) modules_dir: PathBuf,
    pub(crate) system_map: PathBuf,
}

#[derive(Default)]
pub(crate) struct KernelPackageContents {
    pub(crate) kernel_images: Vec<PathBuf>,
    pub(crate) configs: Vec<PathBuf>,
    pub(crate) modules_dirs: Vec<PathBuf>,
    pub(crate) system_maps: Vec<PathBuf>,
}

impl KernelPackageContents {
    pub(crate) fn into_package(self, base: PathBuf) -> Result<KernelPackage> {
        let Self {
            kernel_images,
            configs,
            modules_dirs,
            system_maps,
        } = self;
        let kernel_image =
            one(kernel_images).with_context(|| format!("kernel image for {}", base.display()))?;
        let config = one(configs).with_context(|| format!("config for {}", base.display()))?;
        let modules_dir = one(modules_dirs)
            .with_context(|| format!("modules directory for {}", base.display()))?;
        let system_map =
            one(system_maps).with_context(|| format!("System.map for {}", base.display()))?;
        Ok(KernelPackage {
            base,
            kernel_image,
            config,
            modules_dir,
            system_map,
        })
    }
}

// Require exactly one match; zero or multiple matches mean the package layout
// or filename rules are not precise enough.
fn one<T: Debug>(items: Vec<T>) -> Result<T> {
    <[T; 1]>::try_from(items)
        .map(|[item]| item)
        .map_err(|items| anyhow!("expected [{}], got {items:?}", std::any::type_name::<T>()))
}

pub(crate) fn first_component_after<'a>(path: &'a Path, prefix: &str) -> Option<&'a OsStr> {
    let path = path.strip_prefix(prefix).ok()?;
    match path.components().next()? {
        path::Component::Normal(name) => Some(name),
        _ => None,
    }
}

// Keep each CI cache key from accumulating old packages as versions move
// forward. Locally, this means reusing the same cache dir for separate runs of
// the same architecture only keeps the most recent run.
pub(crate) fn prune_download_dir<'a>(
    output_dir: &Path,
    archives: impl IntoIterator<Item = &'a PathBuf>,
) -> Result<()> {
    let mut keep = HashSet::new();
    for archive in archives {
        let file_name = archive
            .file_name()
            .ok_or_else(|| anyhow!("{} missing filename", archive.display()))?;
        let mut etag_file_name = OsString::from(file_name);
        etag_file_name.push(".etag");
        keep.insert(archive.with_file_name(etag_file_name));
        keep.insert(archive.clone());
    }

    for entry in fs::read_dir(output_dir)
        .with_context(|| format!("failed to read {}", output_dir.display()))?
    {
        let entry = entry.with_context(|| format!("failed to read {}", output_dir.display()))?;
        let path = entry.path();
        if path.is_file() && !keep.contains(&path) {
            fs::remove_file(&path)
                .with_context(|| format!("failed to remove {}", path.display()))?;
        }
    }
    Ok(())
}

pub(crate) enum Disposition<T> {
    Skip,
    Unpack(T),
}

// Unpacks the entries of `archive` that `select` picks into `dest`, recording
// the destination paths of entries whose disposition names a list.
pub(crate) fn unpack_tar<R, L, S, F>(
    mut archive: tar::Archive<R>,
    label: L,
    dest: &Path,
    mut state: S,
    mut select: F,
) -> Result<S>
where
    R: io::Read,
    L: Display,
    F: for<'state> FnMut(
        &'state mut S,
        &Path,
        tar::EntryType,
    ) -> Disposition<Option<&'state mut Vec<PathBuf>>>,
{
    fs::create_dir_all(dest).with_context(|| format!("failed to create {}", dest.display()))?;

    let start = std::time::Instant::now();
    let entries = archive
        .entries()
        .with_context(|| format!("({label}).entries()"))?;
    for (i, entry) in entries.enumerate() {
        let mut entry = entry.with_context(|| format!("({label}).entries()[{i}]"))?;
        let path = entry
            .path()
            .with_context(|| format!("({label}).entries()[{i}].path()"))?;
        let entry_type = entry.header().entry_type();
        let selected = match select(&mut state, path.as_ref(), entry_type) {
            Disposition::Skip => continue,
            Disposition::Unpack(selected) => selected,
        };
        if let Some(selected) = selected {
            println!("{label}[{}] in {:?}", path.display(), start.elapsed());
            selected.push(dest.join(path));
        }
        let unpacked = entry
            .unpack_in(dest)
            .with_context(|| format!("({label})[{i}].unpack_in({})", dest.display()))?;
        if !unpacked {
            bail!(
                "({label})[{i}].unpack_in({}) extracted outside destination",
                dest.display(),
            );
        }
    }
    println!("{label} in {:?}", start.elapsed());
    Ok(state)
}

pub(crate) async fn unpack_kernel_packages<A: Send + 'static>(
    archives: Vec<A>,
    extraction_root: &Path,
    unpack: fn(A, &Path, usize) -> Result<KernelPackage>,
) -> Result<Vec<KernelPackage>> {
    // Unpacking decompresses every package, so keep it off the async runtime.
    future::try_join_all(archives.into_iter().enumerate().map(|(index, archive)| {
        let extraction_root = extraction_root.to_owned();
        async move {
            tokio::task::spawn_blocking(move || unpack(archive, &extraction_root, index))
                .await
                .unwrap_or_else(|error| std::panic::resume_unwind(error.into_panic()))
        }
    }))
    .await
}
