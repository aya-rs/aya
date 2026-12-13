#![allow(clippy::print_stdout, reason = "xtask is a CLI tool")]
#![allow(clippy::use_debug, reason = "debug output aids troubleshooting")]

use std::{
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    fs::{self, File},
    io::{self, Read as _, Seek as _, SeekFrom},
    os::unix::ffi::{OsStrExt as _, OsStringExt as _},
    path::{Path, PathBuf},
};

use anyhow::{Context as _, Result, anyhow, bail};
use clap::ValueEnum;
use futures::future;

use crate::{
    http::{HttpClient, directory_listing_urls, url_file_name},
    kernel_package::{
        Disposition, KernelPackage, KernelPackageContents, first_component_after,
        prune_download_dir, unpack_kernel_packages, unpack_tar,
    },
};

// Ubuntu documents the Mainline archive as per-tag release directories
// containing generic/lowlatency kernel .deb packages.
// https://wiki.ubuntu.com/Kernel/MainlineBuilds
const UBUNTU_MAINLINE_URL: &str = "https://kernel.ubuntu.com/mainline/";

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum KernelArchitecture {
    Amd64,
    Arm64,
    Armhf,
}

impl KernelArchitecture {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Amd64 => "amd64",
            Self::Arm64 => "arm64",
            Self::Armhf => "armhf",
        }
    }

    // Ubuntu Mainline publishes armhf images as linux-image packages.
    const fn image_package_prefix(self) -> &'static str {
        match self {
            Self::Amd64 | Self::Arm64 => "linux-image-unsigned-",
            Self::Armhf => "linux-image-",
        }
    }
}

struct UbuntuMainlineKernelUrls {
    base: String,
    image: String,
    modules: String,
}

async fn ubuntu_mainline_kernel_urls(
    client: &HttpClient,
    mainline_html: &str,
    version: &str,
    architecture: KernelArchitecture,
) -> Result<UbuntuMainlineKernelUrls> {
    const MAX_MAINLINE_BUILD_CANDIDATES: usize = 10;

    // For a line such as 6.6, select the newest v6.6.y build that has
    // packages for the requested architecture. Ubuntu may publish newer
    // release directories while architecture artifacts are still missing.
    // Check only a bounded number of recent builds so an unavailable LTS line
    // fails instead of degrading indefinitely.
    let mut mainline_versions = directory_listing_urls(mainline_html, UBUNTU_MAINLINE_URL)
        .filter_map(|url| {
            let name = url_file_name(url.as_ref()).ok()?;
            let patch = name.strip_prefix(&format!("v{version}."))?;
            if !patch.chars().all(|char| char.is_ascii_digit()) {
                return None;
            }
            Some((patch.parse::<u64>().ok()?, name.to_owned()))
        })
        .collect::<Vec<_>>();
    mainline_versions.sort_by_key(|(patch, _)| *patch);

    let image_package_prefix = architecture.image_package_prefix();
    let architecture = architecture.as_str();
    let mut skipped = Vec::new();
    for (_, mainline_version) in mainline_versions
        .into_iter()
        .rev()
        .take(MAX_MAINLINE_BUILD_CANDIDATES)
    {
        let release_url = format!("{UBUNTU_MAINLINE_URL}{mainline_version}/");
        let release_html = client
            .get_text(&release_url)
            .await
            .with_context(|| format!("failed to list Ubuntu Mainline release at {release_url}"))?;

        // Ubuntu stores each release under an architecture directory, for
        // example https://kernel.ubuntu.com/mainline/v6.6.100/amd64/.
        let base_url = format!("{release_url}{architecture}/");
        if !directory_listing_urls(&release_html, &release_url).any(|url| url.as_ref() == base_url)
        {
            skipped.push(format!("{mainline_version} missing {architecture}/"));
            continue;
        }

        let packages_html = client
            .get_text(&base_url)
            .await
            .with_context(|| format!("failed to list Ubuntu Mainline packages at {base_url}"))?;

        // Pair the image with the generic modules package for config,
        // System.map, and the module tree from the same release.
        let image_prefix = format!(
            "{image_package_prefix}{}-",
            mainline_version.trim_start_matches('v')
        );
        let modules_prefix = format!(
            "linux-modules-{}-",
            mainline_version.trim_start_matches('v')
        );

        let mut image_matches = Vec::new();
        let mut modules_matches = Vec::new();
        let package_suffix = format!("_{architecture}.deb");
        for url in directory_listing_urls(&packages_html, &base_url) {
            let Ok(file_name) = url_file_name(url.as_ref()) else {
                continue;
            };
            let Some((package_name, _)) = file_name.split_once('_') else {
                continue;
            };
            // Ubuntu Mainline documents generic and lowlatency kernel packages.
            // The VM runner uses generic image and modules packages together.
            // https://wiki.ubuntu.com/Kernel/MainlineBuilds
            if !package_name.ends_with("-generic") || !file_name.ends_with(&package_suffix) {
                continue;
            }

            if package_name.starts_with(&image_prefix) {
                image_matches.push(url);
            } else if package_name.starts_with(&modules_prefix) {
                modules_matches.push(url);
            }
        }

        let image = match image_matches.as_slice() {
            [url] => url.clone().into_owned(),
            [] => {
                skipped.push(format!("{mainline_version} missing generic image package"));
                continue;
            }
            urls => bail!("ambiguous Ubuntu Mainline packages matching {image_prefix}: {urls:?}"),
        };
        let modules = match modules_matches.as_slice() {
            [url] => url.clone().into_owned(),
            [] => {
                skipped.push(format!(
                    "{mainline_version} missing generic modules package"
                ));
                continue;
            }
            urls => bail!("ambiguous Ubuntu Mainline packages matching {modules_prefix}: {urls:?}"),
        };

        let image_file_name = url_file_name(&image)?;
        let (image_package_name, _) = image_file_name
            .split_once('_')
            .ok_or_else(|| anyhow!("unexpected Ubuntu Mainline image package URL: {image}"))?;
        let base = image_package_name
            .strip_prefix(image_package_prefix)
            .ok_or_else(|| anyhow!("unexpected Ubuntu Mainline image package URL: {image}"))?
            .to_owned();

        if !skipped.is_empty() {
            println!(
                "selected Ubuntu Mainline {mainline_version} for {version} {architecture}; skipped newer incomplete builds: {}",
                skipped.join(", ")
            );
        }

        return Ok(UbuntuMainlineKernelUrls {
            base,
            image,
            modules,
        });
    }

    bail!(
        "failed to find Ubuntu Mainline build for {version} {architecture}; skipped candidates: {}",
        skipped.join(", ")
    )
}

struct UbuntuMainlineKernelArchives {
    base: String,
    image: PathBuf,
    modules: PathBuf,
}

async fn download_ubuntu_mainline_kernel_archive(
    client: &HttpClient,
    mainline_html: &str,
    output_dir: &Path,
    architecture: KernelArchitecture,
    version: &str,
) -> Result<UbuntuMainlineKernelArchives> {
    let urls = ubuntu_mainline_kernel_urls(client, mainline_html, version, architecture)
        .await
        .with_context(|| format!("failed to resolve Ubuntu Mainline kernel {version}"))?;
    // ETag caching still revalidates each package over the network, so VM
    // runs require network access even when these files already exist.
    let (image, modules) = future::try_join(
        client.download_to_dir(&urls.image, output_dir),
        client.download_to_dir(&urls.modules, output_dir),
    )
    .await?;
    Ok(UbuntuMainlineKernelArchives {
        base: urls.base,
        image,
        modules,
    })
}

async fn download_ubuntu_mainline_kernel_archives(
    client: &HttpClient,
    cache_dir: &Path,
    architecture: KernelArchitecture,
    versions: &BTreeSet<String>,
) -> Result<Vec<UbuntuMainlineKernelArchives>> {
    let output_dir = cache_dir
        .join("ubuntu-mainline-kernels")
        .join(architecture.as_str());
    fs::create_dir_all(&output_dir)
        .with_context(|| format!("failed to create {}", output_dir.display()))?;

    // Every requested kernel series uses the same release index. Fetch it once
    // so resolving multiple series does not repeat this network dependency.
    let mainline_html = client
        .get_text(UBUNTU_MAINLINE_URL)
        .await
        .context("failed to list Ubuntu Mainline releases")?;
    let archives = future::try_join_all(versions.iter().map(|version| {
        download_ubuntu_mainline_kernel_archive(
            client,
            &mainline_html,
            &output_dir,
            architecture,
            version,
        )
    }))
    .await?;
    prune_download_dir(
        &output_dir,
        archives
            .iter()
            .flat_map(|UbuntuMainlineKernelArchives { image, modules, .. }| [image, modules]),
    )?;
    Ok(archives)
}

fn with_deb<S, F>(archive: &Path, dest: &Path, mut state: S, mut select: F) -> Result<S>
where
    F: for<'state> FnMut(
        &'state mut S,
        &Path,
        tar::EntryType,
    ) -> Disposition<Option<&'state mut Vec<PathBuf>>>,
{
    // deb(5): .deb files are ar archives, with installable files in data.tar.*.
    // https://manpages.debian.org/unstable/dpkg-dev/deb.5.en.html
    let archive_reader = File::open(archive)
        .with_context(|| format!("failed to open the deb package {}", archive.display()))?;
    let mut archive_reader = ar::Archive::new(archive_reader);
    // `ar` entries are borrowed from the reader, so the reader cannot
    // implement `Iterator` until iterator associated types can borrow `self`.
    // https://github.com/mdsteele/rust-ar/issues/15
    let mut data_tar_entries = 0;
    while let Some(entry) = archive_reader.next_entry() {
        let entry = entry.with_context(|| format!("({}).next_entry()", archive.display()))?;
        let data_archive = match std::str::from_utf8(entry.header().identifier()) {
            Ok(data_archive) => data_archive.to_string(),
            Err(std::str::Utf8Error { .. }) => continue,
        };
        let entry_reader: Box<dyn io::Read> = match data_archive.as_str() {
            "data.tar" => Box::new(entry),
            "data.tar.xz" => Box::new(xz2::read::XzDecoder::new(entry)),
            "data.tar.zst" => Box::new(
                zstd::stream::read::Decoder::new(entry)
                    .with_context(|| format!("zstd decoder for {}", archive.display()))?,
            ),
            _ => continue,
        };
        data_tar_entries += 1;
        state = unpack_tar(
            tar::Archive::new(entry_reader),
            format_args!("{}/{data_archive}", archive.display()),
            dest,
            state,
            &mut select,
        )?;
    }
    if data_tar_entries != 1 {
        bail!(
            "{} has {data_tar_entries} data.tar entries, expected exactly one",
            archive.display()
        );
    }
    Ok(state)
}

// PE/COFF stores the PE header file offset at 0x3c, and the COFF
// header after the PE signature contains the machine type.
// https://learn.microsoft.com/en-us/windows/win32/debug/pe-format
const PE_HEADER_OFFSET_OFFSET: u64 = 0x3c;
const PE_HEADER_SIGNATURE: &[u8; 4] = b"PE\0\0";
const PE_MACHINE_AARCH64: u16 = 0xaa64;
// EFI zboot is present in the current Ubuntu Mainline 6.1/6.6/6.12/6.18 LTS
// arm64 kernels we cover, and these fields have the same layout across those
// lines. Older 5.10/5.15 arm64 kernels do not carry this header; those fail the
// zimg check below and continue using the original kernel image.
// https://github.com/torvalds/linux/blob/7d0a66e4b/drivers/firmware/efi/libstub/zboot-header.S#L14-L30
const EFI_ZBOOT_MAGIC_OFFSET: usize = 0x04;
const EFI_ZBOOT_MAGIC: &[u8; 4] = b"zimg";
const EFI_ZBOOT_PAYLOAD_OFFSET_OFFSET: usize = 0x08;
const EFI_ZBOOT_PAYLOAD_SIZE_OFFSET: usize = 0x0c;
const EFI_ZBOOT_COMPRESSION_OFFSET: usize = 0x18;
const EFI_ZBOOT_COMPRESSION_LEN: usize = 0x20;
// arm64 Image header magic:
// https://github.com/torvalds/linux/blob/7d0a66e4b/arch/arm64/include/asm/image.h#L6-L43
const ARM64_IMAGE_MAGIC_OFFSET: usize = 0x38;
const ARM64_IMAGE_MAGIC: &[u8; 4] = b"ARMd";

fn read_exact_or_eof(file: &mut File, buf: &mut [u8]) -> Result<bool> {
    match file.read_exact(buf) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(error) => Err(error).context("failed to read kernel image header"),
    }
}

#[expect(
    clippy::little_endian_bytes,
    reason = "PE/COFF header fields are defined as little-endian"
)]
fn is_aarch64_pe_image(path: &Path) -> Result<bool> {
    let mut file =
        File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut mz = [0; 2];
    if !read_exact_or_eof(&mut file, &mut mz)? || mz != *b"MZ" {
        return Ok(false);
    }

    file.seek(SeekFrom::Start(PE_HEADER_OFFSET_OFFSET))?;
    let mut pe_offset = [0; 4];
    if !read_exact_or_eof(&mut file, &mut pe_offset)? {
        return Ok(false);
    }
    let pe_offset = u32::from_le_bytes(pe_offset);

    file.seek(SeekFrom::Start(u64::from(pe_offset)))?;
    let mut pe_header = [0; 6];
    if !read_exact_or_eof(&mut file, &mut pe_header)? {
        return Ok(false);
    }

    Ok(
        &pe_header[..PE_HEADER_SIGNATURE.len()] == PE_HEADER_SIGNATURE
            && u16::from_le_bytes([pe_header[4], pe_header[5]]) == PE_MACHINE_AARCH64,
    )
}

// Parsed subset of the EFI zboot header fields we need.
// https://github.com/torvalds/linux/blob/7d0a66e4b/drivers/firmware/efi/libstub/zboot-header.S#L14-L30
struct EfiZbootHeader<'a> {
    compression: &'a str,
    payload_offset: usize,
    payload: &'a [u8],
}

#[expect(
    clippy::little_endian_bytes,
    reason = "EFI zboot header fields are defined as little-endian"
)]
fn read_le_u32(image: &[u8], offset: usize, field: &str) -> Result<u32> {
    let bytes = image
        .get(offset..offset + size_of::<u32>())
        .with_context(|| format!("EFI zboot header missing {field}"))?;
    Ok(u32::from_le_bytes(
        bytes.try_into().expect("slice length was checked above"),
    ))
}

fn parse_efi_zboot_header(image: &[u8]) -> Result<Option<EfiZbootHeader<'_>>> {
    if image.get(EFI_ZBOOT_MAGIC_OFFSET..EFI_ZBOOT_MAGIC_OFFSET + EFI_ZBOOT_MAGIC.len())
        != Some(EFI_ZBOOT_MAGIC.as_slice())
    {
        return Ok(None);
    }

    let payload_offset = read_le_u32(image, EFI_ZBOOT_PAYLOAD_OFFSET_OFFSET, "payload offset")?;
    let payload_size = read_le_u32(image, EFI_ZBOOT_PAYLOAD_SIZE_OFFSET, "payload size")?;
    let payload_offset =
        usize::try_from(payload_offset).context("payload offset overflows usize")?;
    let payload_size = usize::try_from(payload_size).context("payload size overflows usize")?;
    let payload_end = payload_offset
        .checked_add(payload_size)
        .context("EFI zboot payload range overflows usize")?;
    let payload = image
        .get(payload_offset..payload_end)
        .with_context(|| format!("EFI zboot payload range {payload_offset}..{payload_end}"))?;

    let compression_bytes = image
        .get(EFI_ZBOOT_COMPRESSION_OFFSET..EFI_ZBOOT_COMPRESSION_OFFSET + EFI_ZBOOT_COMPRESSION_LEN)
        .context("EFI zboot header missing compression type")?;
    let compression_len = compression_bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(compression_bytes.len());
    let compression = std::str::from_utf8(&compression_bytes[..compression_len])
        .context("EFI zboot compression type is not valid UTF-8")?;

    Ok(Some(EfiZbootHeader {
        compression,
        payload_offset,
        payload,
    }))
}

fn maybe_extract_qemu_arm64_image(kernel_image: &Path) -> Result<PathBuf> {
    // Keep this workaround narrow: QEMU -kernel handles x86/amd64 PE/COFF
    // bzImage files, but not the arm64 EFI zboot form handled below.
    if !is_aarch64_pe_image(kernel_image)? {
        return Ok(kernel_image.to_path_buf());
    }

    // Recent Ubuntu Mainline arm64 packages may ship /boot/vmlinuz-* as an
    // EFI zboot PE/COFF image. QEMU's -kernel path is not a full EFI boot
    // path, and the QEMU versions used by CI fail before the kernel starts
    // when that EFI zboot image uses zstd compression:
    //
    //   unable to handle EFI zboot image with "zstd" compression
    //
    // The VM runner still wants to use the simple -kernel path, so extract the
    // embedded raw arm64 Image and pass that to QEMU instead.
    let image = fs::read(kernel_image)
        .with_context(|| format!("failed to read {}", kernel_image.display()))?;
    let Some(zboot_header) = parse_efi_zboot_header(&image)? else {
        return Ok(kernel_image.to_path_buf());
    };
    if zboot_header.compression != "zstd" {
        bail!(
            "unsupported EFI zboot compression {:?} in {}",
            zboot_header.compression,
            kernel_image.display()
        );
    }

    let mut decoder = zstd::stream::read::Decoder::new(io::Cursor::new(zboot_header.payload))
        .context("failed to create zstd decoder for EFI zboot payload")?
        .single_frame();
    let mut decompressed = Vec::new();
    decoder.read_to_end(&mut decompressed).with_context(|| {
        format!(
            "failed to decompress EFI zboot payload from {}",
            kernel_image.display()
        )
    })?;
    if decompressed
        .get(ARM64_IMAGE_MAGIC_OFFSET..ARM64_IMAGE_MAGIC_OFFSET + ARM64_IMAGE_MAGIC.len())
        != Some(ARM64_IMAGE_MAGIC.as_slice())
    {
        bail!(
            "decompressed EFI zboot payload from {} is not a raw arm64 Image",
            kernel_image.display()
        );
    }

    let file_name = kernel_image.file_name().ok_or_else(|| {
        anyhow!(
            "kernel image path missing filename: {}",
            kernel_image.display()
        )
    })?;
    let file_name = file_name.as_encoded_bytes();
    let image_name = if let Some(version) = file_name.strip_prefix(b"vmlinuz-") {
        let mut image_name = b"Image-".to_vec();
        image_name.extend_from_slice(version);
        OsString::from_vec(image_name)
    } else {
        let mut image_name = OsString::from("Image-");
        image_name.push(OsStr::from_bytes(file_name));
        image_name
    };
    let output = kernel_image.with_file_name(image_name);
    fs::write(&output, decompressed)
        .with_context(|| format!("failed to write extracted arm64 Image {}", output.display()))?;
    println!(
        "extracted {} from {} EFI zboot zstd payload at offset {}",
        output.display(),
        kernel_image.display(),
        zboot_header.payload_offset
    );
    Ok(output)
}

fn unpack_ubuntu_mainline_image_package(
    archive: &Path,
    dest: &Path,
    contents: KernelPackageContents,
) -> Result<KernelPackageContents> {
    with_deb(
        archive,
        dest,
        contents,
        |KernelPackageContents {
             kernel_images,
             configs: _,
             modules_dirs: _,
             system_maps: _,
         },
         path,
         entry_type| {
            if !entry_type.is_file() {
                return Disposition::Skip;
            }

            if let Some(name) = first_component_after(path, "./boot/") {
                let name = name.as_encoded_bytes();
                if name.starts_with(b"vmlinuz-") {
                    return Disposition::Unpack(Some(kernel_images));
                }
            }

            Disposition::Skip
        },
    )
}

fn unpack_ubuntu_mainline_modules_package(
    archive: &Path,
    dest: &Path,
    contents: KernelPackageContents,
) -> Result<KernelPackageContents> {
    // Ubuntu Mainline linux-modules packages carry config, System.map, and
    // the module tree. Newer packages moved modules from /lib/modules to
    // /usr/lib/modules, so support both package layouts.
    // https://wiki.ubuntu.com/Kernel/MainlineBuilds
    with_deb(
        archive,
        dest,
        contents,
        |KernelPackageContents {
             kernel_images: _,
             configs,
             modules_dirs,
             system_maps,
         },
         path,
         entry_type| {
            for modules_dir in ["./lib/modules/", "./usr/lib/modules/"] {
                if let Ok(path) = path.strip_prefix(modules_dir) {
                    return Disposition::Unpack((path.iter().count() == 1).then_some(modules_dirs));
                }
            }

            if !entry_type.is_file() {
                return Disposition::Skip;
            }

            if let Some(name) = first_component_after(path, "./boot/") {
                let name = name.as_encoded_bytes();
                if name.starts_with(b"config-") {
                    return Disposition::Unpack(Some(configs));
                } else if name.starts_with(b"System.map-") {
                    return Disposition::Unpack(Some(system_maps));
                }
            }

            Disposition::Skip
        },
    )
}

fn unpack_ubuntu_mainline_kernel_package(
    UbuntuMainlineKernelArchives {
        base,
        image,
        modules,
    }: UbuntuMainlineKernelArchives,
    extraction_root: &Path,
    index: usize,
) -> Result<KernelPackage> {
    let base = PathBuf::from(base);

    // Ubuntu Mainline generic kernels are assembled from two packages:
    // The image package provides vmlinuz; linux-modules provides config,
    // System.map, and modules.
    let contents = unpack_ubuntu_mainline_image_package(
        &image,
        &extraction_root.join(format!("kernel-archive-{index}-image")),
        KernelPackageContents::default(),
    )
    .with_context(|| format!("failed to unpack image package for {}", base.display()))?;
    let contents = unpack_ubuntu_mainline_modules_package(
        &modules,
        &extraction_root.join(format!("kernel-archive-{index}-modules")),
        contents,
    )
    .with_context(|| format!("failed to unpack modules package for {}", base.display()))?;

    let mut package = contents.into_package(base)?;
    package.kernel_image = maybe_extract_qemu_arm64_image(&package.kernel_image)?;
    Ok(package)
}

pub(crate) async fn download_ubuntu_mainline_kernel_packages(
    client: &HttpClient,
    cache_dir: &Path,
    extraction_root: &Path,
    architecture: KernelArchitecture,
    versions: &BTreeSet<String>,
) -> Result<Vec<KernelPackage>> {
    let archives =
        download_ubuntu_mainline_kernel_archives(client, cache_dir, architecture, versions).await?;
    unpack_kernel_packages(
        archives,
        extraction_root,
        unpack_ubuntu_mainline_kernel_package,
    )
    .await
}
