"""Collect Starlark formatter inputs across Bazel package boundaries."""

# Parent packages use this fixed target name to collect each child.
# buildifier: disable=unnamed-macro
def starlark_sources():
    """Expose this package's Starlark files and its immediate subpackages' files."""
    package = native.package_name()
    prefix = "//" + (package + "/" if package else "")
    native.filegroup(
        name = "starlark_sources",
        srcs = native.glob([
            "**/*.MODULE.bazel",
            "**/*.axl",
            "**/*.bzl",
            "**/*.star",
            "**/BUCK",
            "**/BUILD",
            "**/BUILD.bazel",
            "**/MODULE.bazel",
            "**/REPO.bazel",
            "**/Tiltfile",
            "**/WORKSPACE",
            "**/WORKSPACE.bazel",
        ], allow_empty = True) + [
            prefix + child + ":starlark_sources"
            for child in native.subpackages(include = ["**"], allow_empty = True)
        ],
        visibility = ["//:__subpackages__"],
    )
