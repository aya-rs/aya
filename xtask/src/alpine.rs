use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    path::{Path, PathBuf},
};

use anyhow::{Context as _, Result, bail};
use futures::{StreamExt as _, future, stream};

use crate::{
    http::{HttpClient, directory_listing_urls, url_file_name},
    kernel_package::{
        Disposition, KernelPackage, KernelPackageContents, first_component_after,
        prune_download_dir, unpack_kernel_packages, unpack_tar,
    },
};

// Ubuntu Mainline does not build i386 kernels, e.g.
// https://kernel.ubuntu.com/mainline/v6.6/ lists amd64, arm64, armhf, ppc64el
// and s390x. Alpine Linux builds its linux-lts package for x86 (32-bit), and
// each release branch's package carries a single kernel version:
// https://github.com/alpinelinux/aports/blob/ddfaf891b/main/linux-lts/APKBUILD#L3-L5
// https://github.com/alpinelinux/aports/blob/ddfaf891b/main/linux-lts/APKBUILD#L69
const ALPINE_URL: &str = "https://dl-cdn.alpinelinux.org/alpine/";

// Branch listings are read newest first until every requested line is found.
// Fetching a few ahead overlaps their latency; fetching them all at once would
// also download the listings of branches older than the oldest one needed,
// each several hundred kilobytes.
const BRANCH_LISTING_CONCURRENCY: usize = 4;

/// Returns the linux-lts package URL for each requested kernel line, taken
/// from the newest release branch that carries it.
async fn alpine_kernel_urls<'a>(
    client: &HttpClient,
    versions: &'a BTreeSet<String>,
) -> Result<BTreeMap<&'a str, String>> {
    let index = client
        .get_text(ALPINE_URL)
        .await
        .context("failed to list Alpine releases")?;
    // Release branches are vMAJOR.MINOR directories. edge is a rolling
    // development branch, so leave it out.
    let mut branches = directory_listing_urls(&index, ALPINE_URL)
        .filter_map(|url| {
            let name = url_file_name(url.as_ref()).ok()?;
            let (major, minor) = name.strip_prefix('v')?.split_once('.')?;
            let release = (major.parse::<u64>().ok()?, minor.parse::<u64>().ok()?);
            Some((release, format!("{}/main/x86/", url.trim_end_matches('/'))))
        })
        .collect::<Vec<_>>();
    branches.sort_by_key(|(release, _)| Reverse(*release));

    let mut listings = stream::iter(branches)
        .map(async |(_, packages_url)| {
            client
                .get_text(&packages_url)
                .await
                .with_context(|| format!("failed to list Alpine packages at {packages_url}"))
                .map(|html| (packages_url, html))
        })
        .buffered(BRANCH_LISTING_CONCURRENCY);
    let mut urls = BTreeMap::new();
    while urls.len() < versions.len()
        && let Some(listing) = listings.next().await
    {
        let (packages_url, html) = listing?;
        for url in directory_listing_urls(&html, &packages_url) {
            let Ok(file_name) = url_file_name(url.as_ref()) else {
                continue;
            };
            // abuild names packages NAME-PKGVER-rPKGREL.apk, e.g.
            // linux-lts-6.12.121-r0.apk:
            // https://github.com/alpinelinux/abuild/blob/599058a2b/abuild.in#L1156
            // https://github.com/alpinelinux/abuild/blob/599058a2b/abuild.in#L1757-L1759
            let Some(kernel_version) = file_name
                .strip_prefix("linux-lts-")
                .and_then(|version| version.strip_suffix(".apk"))
                .and_then(|version| version.rsplit_once("-r"))
                .map(|(kernel_version, _)| kernel_version)
            else {
                continue;
            };
            let Some((line, patch)) = kernel_version.rsplit_once('.') else {
                continue;
            };
            if patch.chars().all(|char| char.is_ascii_digit())
                && let Some(version) = versions.get(line)
            {
                urls.entry(version.as_str())
                    .or_insert_with(|| url.into_owned());
            }
        }
    }

    let missing = versions
        .iter()
        .map(String::as_str)
        .filter(|version| !urls.contains_key(version))
        .collect::<Vec<_>>();
    if !missing.is_empty() {
        bail!(
            "failed to find Alpine x86 linux-lts packages for {}",
            missing.join(", ")
        );
    }
    Ok(urls)
}

struct AlpineKernelArchive {
    base: PathBuf,
    apk: PathBuf,
}

fn unpack_alpine_kernel_package(
    AlpineKernelArchive { base, apk }: AlpineKernelArchive,
    extraction_root: &Path,
    index: usize,
) -> Result<KernelPackage> {
    // An apk is a concatenation of gzip streams, each holding a tar segment:
    // the signature and the control data, with their end-of-archive blocks
    // cut, then the package files. Decompressed, they read as one tar archive.
    // https://github.com/alpinelinux/abuild/blob/599058a2b/abuild.in#L1781-L1796
    // https://github.com/alpinelinux/abuild/blob/599058a2b/abuild-sign.in#L39-L41
    // https://github.com/alpinelinux/abuild/blob/599058a2b/abuild-tar.c#L119
    let reader = File::open(&apk)
        .with_context(|| format!("failed to open the apk package {}", apk.display()))?;
    let contents = unpack_tar(
        tar::Archive::new(flate2::read::MultiGzDecoder::new(reader)),
        apk.display(),
        &extraction_root.join(format!("kernel-archive-{index}")),
        KernelPackageContents::default(),
        |KernelPackageContents {
             kernel_images,
             configs,
             modules_dirs,
             system_maps,
         },
         path,
         entry_type| {
            if let Ok(path) = path.strip_prefix("lib/modules/") {
                return Disposition::Unpack((path.iter().count() == 1).then_some(modules_dirs));
            }

            if !entry_type.is_file() {
                return Disposition::Skip;
            }

            if let Some(name) = first_component_after(path, "boot/") {
                let name = name.as_encoded_bytes();
                if name.starts_with(b"vmlinuz-") {
                    return Disposition::Unpack(Some(kernel_images));
                } else if name.starts_with(b"config-") {
                    return Disposition::Unpack(Some(configs));
                } else if name.starts_with(b"System.map-") {
                    return Disposition::Unpack(Some(system_maps));
                }
            }

            Disposition::Skip
        },
    )
    .with_context(|| format!("failed to unpack {}", base.display()))?;
    contents.into_package(base)
}

pub(crate) async fn download_alpine_kernel_packages(
    client: &HttpClient,
    cache_dir: &Path,
    extraction_root: &Path,
    versions: &BTreeSet<String>,
) -> Result<Vec<KernelPackage>> {
    let output_dir = cache_dir.join("alpine-kernels").join("x86");
    fs::create_dir_all(&output_dir)
        .with_context(|| format!("failed to create {}", output_dir.display()))?;

    let urls = alpine_kernel_urls(client, versions).await?;
    // ETag caching still revalidates each package over the network, so VM
    // runs require network access even when these files already exist.
    let archives = future::try_join_all(urls.into_values().map(async |url| {
        let apk = client.download_to_dir(&url, &output_dir).await?;
        let file_name = url_file_name(&url)?;
        let base = file_name.trim_end_matches(".apk").into();
        anyhow::Ok(AlpineKernelArchive { base, apk })
    }))
    .await?;
    prune_download_dir(
        &output_dir,
        archives
            .iter()
            .map(|AlpineKernelArchive { base: _, apk }| apk),
    )?;
    unpack_kernel_packages(archives, extraction_root, unpack_alpine_kernel_package).await
}
