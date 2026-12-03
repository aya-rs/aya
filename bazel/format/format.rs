//! Run the pinned Buildifier without a shell.

use std::{
    env,
    ffi::{OsStr, OsString},
    fs, io,
    path::PathBuf,
    process::{Command, ExitCode},
};

use runfiles::{Runfiles, rlocation};

fn argument(args: &mut impl Iterator<Item = OsString>, name: &str) -> io::Result<OsString> {
    args.next()
        .ok_or_else(|| io::Error::other(format!("missing {name}")))
}

fn directory(variable: &str) -> io::Result<PathBuf> {
    env::var_os(variable)
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::other(format!("bazel run must set {variable}")))
}

fn buildifier(tool: impl AsRef<OsStr>) -> Command {
    let mut command = Command::new(tool);
    command.arg("-config=off");
    command
}

fn main() -> io::Result<ExitCode> {
    let mut args = env::args_os().skip(1);
    let mode = argument(&mut args, "mode")?;
    let tool = argument(&mut args, "Buildifier executable")?;
    let mut command;
    let stamp = if mode == OsStr::new("check") {
        let stamp = argument(&mut args, "check output")?;
        command = buildifier(tool);
        command.args(["-mode=check", "-lint=warn"]).args(args);
        Some(stamp)
    } else if mode == OsStr::new("fix") {
        let manifest = argument(&mut args, "source manifest")?;
        let runfiles = Runfiles::create().map_err(io::Error::other)?;
        let resolve = |name: &OsStr| {
            rlocation!(runfiles, name)
                .ok_or_else(|| io::Error::other(format!("missing runfile {name:?}")))
        };
        let sources = fs::read_to_string(resolve(&manifest)?)?;
        let workspace = directory("BUILD_WORKSPACE_DIRECTORY")?;
        let cwd = directory("BUILD_WORKING_DIRECTORY")?;
        let mut scopes = args
            .map(|arg| cwd.join(arg).canonicalize())
            .collect::<io::Result<Vec<_>>>()?;
        if scopes.is_empty() {
            scopes.push(cwd.canonicalize()?);
        }

        // The manifest is relative to the workspace, including when bazel run
        // was invoked in a subdirectory. Edit those files in the checkout.
        let workspace = workspace.canonicalize()?;
        let files: Vec<_> = sources
            .lines()
            .map(|source| workspace.join(source))
            .filter(|file| scopes.iter().any(|scope| file.starts_with(scope)))
            .collect();
        if files.is_empty() {
            return Ok(ExitCode::SUCCESS);
        }
        command = buildifier(resolve(&tool)?);
        command.args(["-mode=fix", "-lint=fix"]).args(files);
        None
    } else {
        return Err(io::Error::other(format!("unknown format mode {mode:?}")));
    };
    if !command.status()?.success() {
        return Ok(ExitCode::FAILURE);
    }
    if let Some(stamp) = stamp {
        fs::write(stamp, [])?;
    }
    Ok(ExitCode::SUCCESS)
}
