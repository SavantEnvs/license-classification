# Releasing

This page is for the maintainers of license-classification.

A release is a tag. First set the version in `pyproject.toml` and the default of the `image` input in `action.yml` to
the same version, because CI fails when they differ, and merge that change. Then push the tag `v<version>` on the
merged commit. The release workflow checks that the tag names the package version, runs the ScanCode tests in the
image, and pushes the image to `ghcr.io/savantenvs/license-classification` with the tags `<version>` and
`<major>.<minor>`.

GitHub publishes a new package as private, and a package does not inherit the visibility of its repository. After the
first release, make the package public once, under "Change visibility" in the package's settings, so that workflows
can pull the image without credentials. A public package cannot be made private again.
