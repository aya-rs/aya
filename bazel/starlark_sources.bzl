"""Collect Starlark formatter inputs across Bazel package boundaries."""

def starlark_sources(name = "starlark_sources"):
    """Expose this package's Starlark files and its immediate subpackages' files.

    Args:
        name: Filegroup name used throughout the package tree.
    """
    package = native.package_name()
    prefix = "//" + (package + "/" if package else "")

    # Bazel's globber can report the ignored bazel-<workspace> output symlink
    # as a package because its target contains the root BUILD file.
    children = native.subpackages(
        include = ["**"],
        exclude = [] if package else ["bazel-*"],
        allow_empty = True,
    )
    native.filegroup(
        name = name,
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
            prefix + child + ":" + name
            for child in children
        ],
        visibility = ["//:__subpackages__"],
    )
