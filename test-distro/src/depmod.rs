//! depmod is used to build the modules.alias file to assist with loading
//! kernel modules.
//!
//! This implementation is incredibly naive and is only designed to work within
//! the constraints of the test environment. Not for production use.

use std::{
    io::BufWriter,
    path::{Path, PathBuf},
};

use anyhow::{Context as _, anyhow};
use clap::Parser;
use object::{Object as _, ObjectSection as _, Section};
use test_distro::{Compression, read_to_end, resolve_modules_dir};
use walkdir::WalkDir;

#[derive(Parser)]
struct Args {
    #[clap(long, short)]
    base_dir: Option<PathBuf>,
}

fn main() -> anyhow::Result<()> {
    let Args { base_dir } = Parser::parse();

    let modules_dir = if let Some(base_dir) = base_dir.as_deref() {
        base_dir
    } else {
        let modules_dir = resolve_modules_dir().context("failed to resolve modules dir")?;
        Path::new(modules_dir)
    };

    let modules_alias = modules_dir.join("modules.alias");
    let f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&modules_alias)
        .with_context(|| format!("failed to open: {}", modules_alias.display()))?;
    let mut output = BufWriter::new(&f);
    for entry in WalkDir::new(modules_dir) {
        let entry = entry.context("failed to read entry in walkdir")?;
        #[expect(clippy::filetype_is_file, reason = "only regular files can be modules")]
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();

        let module_name = path
            .file_name()
            .ok_or_else(|| anyhow!("{} does not have a file name", path.display()))?
            .to_str()
            .ok_or_else(|| anyhow!("{} is not valid utf-8", path.display()))?;

        let (module_name, compression) = match module_name.rsplit_once('.') {
            Some((module_name, "gz")) => (module_name, Compression::Gzip),
            Some((module_name, "xz")) => (module_name, Compression::Xz),
            Some((module_name, "zst")) => (module_name, Compression::Zstd),
            _ => (module_name, Compression::None),
        };

        let Some(module_name) = module_name.strip_suffix(".ko") else {
            // Not a kernel module
            continue;
        };

        let contents = read_to_end(path, compression)
            .with_context(|| format!("read_to_end({})", path.display()))?;

        read_aliases_from_module(&contents, module_name, &mut output)
            .with_context(|| format!("failed to read aliases from module {}", path.display()))?;
    }
    Ok(())
}

fn read_aliases_from_module(
    contents: &[u8],
    module_name: &str,
    output: &mut impl std::io::Write,
) -> Result<(), anyhow::Error> {
    let obj = object::read::File::parse(contents).context("failed to parse")?;

    let section = (|| -> anyhow::Result<Option<Section<'_, '_, &[u8]>>> {
        for s in obj.sections() {
            let name = s
                .name_bytes()
                .with_context(|| format!("failed to get name of section idx {}", s.index()))?;
            if name == b".modinfo" {
                return Ok(Some(s));
            }
        }
        Ok(None)
    })()?;
    let section = section.context("failed to find .modinfo section")?;
    let data = section
        .data()
        .context("failed to get modinfo section data")?;

    write_aliases_from_modinfo(data, module_name, output);
    Ok(())
}

#[expect(clippy::print_stderr, reason = "depmod reports the aliases it skips")]
fn write_aliases_from_modinfo(data: &[u8], module_name: &str, output: &mut impl std::io::Write) {
    for entry in data.split(|byte| *byte == 0) {
        let Some(alias) = entry.strip_prefix(b"alias=") else {
            continue;
        };
        // Aliases are not necessarily UTF-8. modpost formats a
        // platform_device_id's name with "%s", so a name that fills
        // PLATFORM_NAME_SIZE has no NUL terminator and its alias runs into the
        // driver_data that follows, which an i386 module stores as a
        // relocation addend:
        // https://github.com/torvalds/linux/blob/7d0a66e4b/scripts/mod/file2alias.c#L931-L936
        // https://github.com/torvalds/linux/blob/2c85ebc57/include/linux/mod_devicetable.h#L583-L589
        // https://github.com/torvalds/linux/blob/2c85ebc57/sound/soc/intel/boards/sof_da7219_max98373.c#L437-L440
        // https://github.com/torvalds/linux/blob/7d0a66e4b/arch/x86/kernel/module.c#L63-L66
        // modprobe only takes UTF-8 names, so it can never match such an alias.
        match std::str::from_utf8(alias) {
            Ok(alias) => writeln!(output, "alias {alias} {module_name}").expect("write"),
            Err(std::str::Utf8Error { .. }) => eprintln!(
                "skipping non-UTF-8 alias {} of {module_name}",
                alias.escape_ascii()
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::write_aliases_from_modinfo;

    #[test]
    fn write_aliases_from_modinfo_extracts_multiple_aliases() {
        let modinfo =
            b"description=test module\0alias=net-sch-clsact\0alias=net-sch-ingress\0name=sch_ingress\0";
        let mut output = Vec::new();

        write_aliases_from_modinfo(modinfo, "sch_ingress", &mut output);

        let output = String::from_utf8(output).unwrap();
        assert_eq!(
            output,
            "alias net-sch-clsact sch_ingress\nalias net-sch-ingress sch_ingress\n",
        );
    }

    #[test]
    fn write_aliases_from_modinfo_skips_non_utf8_aliases() {
        let modinfo = b"description=\xff\0alias=platform:\xff\0alias=platform:ok\0";
        let mut output = Vec::new();

        write_aliases_from_modinfo(modinfo, "m", &mut output);

        assert_eq!(output, b"alias platform:ok m\n");
    }
}
