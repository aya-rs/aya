"""Run the pinned Buildifier on its execution platform."""

_BUILDIFIER_TOOLCHAIN = "@buildifier_prebuilt//buildifier:toolchain"

def _raw_buildifier_impl(ctx):
    return [DefaultInfo(files = depset([ctx.toolchains[_BUILDIFIER_TOOLCHAIN]._tool]))]

raw_buildifier = rule(
    implementation = _raw_buildifier_impl,
    toolchains = [_BUILDIFIER_TOOLCHAIN],
)

def _buildifier_check_impl(ctx):
    buildifier = ctx.exec_groups["format"].toolchains[_BUILDIFIER_TOOLCHAIN]._tool
    stamp = ctx.actions.declare_file(ctx.label.name + ".ok")
    args = ctx.actions.args()
    args.add("check")
    args.add(buildifier)
    args.add(stamp)
    args.add_all(ctx.files.srcs)
    ctx.actions.run(
        mnemonic = "BuildifierCheck",
        executable = ctx.executable._runner,
        arguments = [args],
        inputs = ctx.files.srcs,
        tools = [buildifier],
        outputs = [stamp],
        progress_message = "Checking Starlark formatting for %{label}",
        exec_group = "format",
    )
    return [DefaultInfo(files = depset([stamp]))]

buildifier_check = rule(
    implementation = _buildifier_check_impl,
    attrs = {
        "srcs": attr.label_list(allow_files = True, mandatory = True),
        "_runner": attr.label(
            default = "//bazel/format:format",
            executable = True,
            cfg = config.exec(exec_group = "format"),
        ),
    },
    exec_groups = {"format": exec_group(toolchains = [_BUILDIFIER_TOOLCHAIN])},
)

def _format_sources_impl(ctx):
    manifest = ctx.actions.declare_file(ctx.label.name + ".txt")
    paths = [file.short_path for file in ctx.files.srcs]
    ctx.actions.write(manifest, "\n".join(paths) + "\n")
    return [DefaultInfo(files = depset([manifest]))]

format_sources = rule(
    implementation = _format_sources_impl,
    attrs = {"srcs": attr.label_list(allow_files = True, mandatory = True)},
)
